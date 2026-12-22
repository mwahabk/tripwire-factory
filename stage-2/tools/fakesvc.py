"""In-process reference model of the service (just enough for world_1.World): lets the planner
be measured without HTTP.  Not the product."""
from __future__ import annotations

import re

_V = re.compile(r"(\d+)\.(\d+)\.(\d+)")
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


def ver(t):
    return tuple(int(x) for x in _V.fullmatch(t).groups())


def fmt(v):
    return ".".join(map(str, v))


class FakeService:
    def __init__(self, choose, timing=None):
        self.choose, self.timing = choose, timing
        self.plan_times = []

    def close(self):
        pass

    def reset(self, body):
        self.dep = {d["deployment_id"]: {"criticality": d["criticality"],
                                         "windows": frozenset(d["windows"]), "packages": {}}
                    for d in body["deployments"]}
        self.releases, self.adv, self.open = {}, {}, {}
        self.accepted = 0

    def _ranges(self, adv):
        return [(ver(r["introduced"]) if r["introduced"] else None,
                 ver(r["fixed"]) if r["fixed"] else None) for r in adv["ranges"]]

    def _holds(self, v, ranges):
        return any((lo is None or v >= lo) and (hi is None or v < hi) for lo, hi in ranges)

    def _recompute(self, dep_id):
        d = self.dep[dep_id]
        held = set()
        for aid, a in self.adv.items():
            v = d["packages"].get(a["package"])
            if v is not None and self._holds(v, a["_r"]):
                held.add(aid)
        cur = {k[1] for k in self.open if k[0] == dep_id}
        for aid in cur - held:
            del self.open[(dep_id, aid)]
        for aid in held - cur:
            self.open[(dep_id, aid)] = self._day

    def post(self, path, token, body, key):
        self._day = body["day"]
        self.accepted = max(self.accepted, body["day"])
        if path == "/releases":
            self.releases.setdefault(body["package"], []).append(ver(body["version"]))
            self.releases[body["package"]].sort()
            return 201, {}
        if path == "/advisories":
            a = {"package": body["package"], "severity": body["severity"],
                 "likelihood": body["likelihood"], "published_day": body["day"],
                 "exploited_day": None, "ranges": body["ranges"]}
            a["_r"] = self._ranges(a)
            self.adv[body["advisory_id"]] = a
            for dep_id, d in self.dep.items():
                if body["package"] in d["packages"]:
                    self._recompute(dep_id)
            return 201, {}
        if path.endswith("/exploited"):
            self.adv[path.split("/")[2]]["exploited_day"] = body["day"]
            return 200, {}
        if path.endswith("/scans"):
            dep_id = path.split("/")[2]
            self.dep[dep_id]["packages"] = {p["package"]: ver(p["version"])
                                            for p in body["packages"]}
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
            import time
            advs = {k: {**{x: v for x, v in a.items() if x != "ranges"},
                        "ranges": a["_r"]} for k, a in self.adv.items()}
            t = time.perf_counter()
            ups = self.choose(body["day"], body["slots"], self.dep, self.releases, advs,
                              dict(self.open))
            self.plan_times.append(time.perf_counter() - t)
            return 201, {"plan": {"day": body["day"], "slots": body["slots"],
                                  "upgrades": [{"deployment_id": d, "package": p,
                                                "version": fmt(v)} for d, p, v in ups]}}
        raise KeyError(path)

    def get(self, path, token, **params):
        assert path == "/exposures"
        rows = []
        for (d, a), opened in sorted(self.open.items()):
            adv = self.adv[a]
            due = opened + next(n for f, n in BANDS if adv["severity"] >= f)
            pkg = adv["package"]
            rows.append({"deployment_id": d, "advisory_id": a, "package": pkg,
                         "version": fmt(self.dep[d]["packages"][pkg]), "opened_day": opened,
                         "fix_by": due, "exploited": adv["exploited_day"] is not None,
                         "overdue": self.accepted > due})
        after = params.get("after")
        if after:
            k = tuple(after.split("/"))
            rows = [r for r in rows if (r["deployment_id"], r["advisory_id"]) > k]
        lim = params.get("limit", 100)
        return {"exposures": rows[:lim], "has_more": len(rows) > lim}
