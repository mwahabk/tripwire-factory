"""In-process reference model of the stage-2 service (just enough for world_2.World)."""
from __future__ import annotations

import time

import world_2

BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


class FakeService2:
    def __init__(self, choose, mode="v2"):
        self.choose, self.mode = choose, mode
        self.plan_times = []

    def close(self):
        pass

    def reset(self, body):
        self.dep = {d["deployment_id"]: {"criticality": d["criticality"],
                                         "windows": frozenset(d["windows"]), "packages": {},
                                         "texts": {}} for d in body["deployments"]}
        self.releases, self.adv, self.open = {}, {}, {}
        self.yanked = set()      # (pkg, key)
        self.freezes = {}
        self.accepted = 0

    def _k(self, eco, text):
        return world_2.order(eco, text)

    def _recompute(self, dep_id):
        d = self.dep[dep_id]
        held = set()
        for aid, a in self.adv.items():
            v = d["packages"].get(a["key"])
            if v is not None and any((lo is None or v >= lo) and (hi is None or v < hi)
                                     for lo, hi in a["ranges"]):
                held.add(aid)
        cur = {k[1] for k in self.open if k[0] == dep_id}
        for aid in cur - held:
            del self.open[(dep_id, aid)]
        for aid in held - cur:
            self.open[(dep_id, aid)] = self._day

    def post(self, path, token, body, key):
        self._day = body["day"]
        self.accepted = max(self.accepted, body["day"])
        eco = body.get("ecosystem", "plain")
        if path == "/releases":
            pkg = (eco, body["package"])
            lst = self.releases.setdefault(pkg, [])
            lst.append((self._k(eco, body["version"]), body["version"]))
            lst.sort(key=lambda x: x[0])
            return 201, {}
        if path == "/yanks":
            self.yanked.add(((eco, body["package"]), self._k(eco, body["version"])))
            return 200, {}
        if path == "/freezes":
            self.freezes.setdefault(body["deployment_id"], []).append((body["from"], body["until"]))
            return 201, {}
        if path == "/advisories":
            rs = [(self._k(eco, r["introduced"]) if r["introduced"] else None,
                   self._k(eco, r["fixed"]) if r["fixed"] else None) for r in body["ranges"]]
            a = {"key": (eco, body["package"]), "severity": body["severity"],
                 "likelihood": body["likelihood"], "published_day": body["day"],
                 "exploited_day": None, "ranges": rs}
            self.adv[body["advisory_id"]] = a
            for dep_id, d in self.dep.items():
                if a["key"] in d["packages"]:
                    self._recompute(dep_id)
            return 201, {}
        if path.endswith("/exploited"):
            self.adv[path.split("/")[2]]["exploited_day"] = body["day"]
            return 200, {}
        if path.endswith("/scans"):
            dep_id = path.split("/")[2]
            d = self.dep[dep_id]
            d["packages"] = {}
            d["texts"] = {}
            for p in body["packages"]:
                k = (p.get("ecosystem", "plain"), p["package"])
                d["packages"][k] = self._k(k[0], p["version"])
                d["texts"][k] = p["version"]
            self._recompute(dep_id)
            return 200, {}
        if path.endswith("/changes"):
            d = self.dep[path.split("/")[2]]
            if "criticality" in body:
                d["criticality"] = body["criticality"]
            if "windows" in body:
                d["windows"] = frozenset(body["windows"])
            return 200, {}
        if path == "/tokens":
            return 200, {}
        if path == "/plans":
            day = body["day"]
            rel = {p: [(k, t) for k, t in lst if (p, k) not in self.yanked]
                   for p, lst in self.releases.items()}
            frozen = frozenset(d for d, fs in self.freezes.items()
                               if any(a <= day <= b for a, b in fs))
            future = {d: [f for f in fs if f[1] >= day] for d, fs in self.freezes.items()}
            deps = {k: {"criticality": v["criticality"], "windows": v["windows"],
                        "packages": v["packages"]} for k, v in self.dep.items()}
            t = time.perf_counter()
            ups = self.choose(day, body["slots"], deps, rel, self.adv, dict(self.open),
                              frozen, future)
            self.plan_times.append(time.perf_counter() - t)
            return 201, {"plan": {"day": day, "slots": body["slots"],
                                  "upgrades": [{"deployment_id": d, "ecosystem": p[0],
                                                "package": p[1], "version": txt}
                                               for d, p, txt in sorted(ups)]}}
        raise KeyError(path)

    def get(self, path, token, **params):
        assert path == "/exposures"
        rows = []
        for (d, a), opened in sorted(self.open.items()):
            adv = self.adv[a]
            due = opened + next(n for f, n in BANDS if adv["severity"] >= f)
            eco, pkg = adv["key"]
            rows.append({"deployment_id": d, "advisory_id": a, "ecosystem": eco, "package": pkg,
                         "version": self.dep[d]["texts"][adv["key"]], "opened_day": opened,
                         "fix_by": due, "exploited": adv["exploited_day"] is not None,
                         "overdue": self.accepted > due})
        after = params.get("after")
        if after:
            k = tuple(after.split("/"))
            rows = [r for r in rows if (r["deployment_id"], r["advisory_id"]) > k]
        lim = params.get("limit", 100)
        return {"exposures": rows[:lim], "has_more": len(rows) > lim}
