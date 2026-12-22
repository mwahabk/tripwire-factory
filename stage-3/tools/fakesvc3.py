"""In-process reference model of the stage-3 service (enough for world_3.World): requires, via."""
from __future__ import annotations

import time

import world_2
import world_3
from fakesvc2 import BANDS, FakeService2


class FakeService3(FakeService2):
    def reset(self, body):
        super().reset(body)
        self.reqs = {}           # (pkg tuple, sortkey) -> [(dep pkg tuple, lo_key, hi_key, raw)]

    def post(self, path, token, body, key):
        if path == "/releases":
            eco = body.get("ecosystem", "plain")
            k = self._k(eco, body["version"])
            pkg = (eco, body["package"])
            if (pkg, k) not in self.reqs:
                self.reqs[(pkg, k)] = [
                    ((eco, r["package"]),
                     self._k(eco, r["range"]["introduced"]) if r["range"]["introduced"] else None,
                     self._k(eco, r["range"]["fixed"]) if r["range"]["fixed"] else None,
                     r["range"]) for r in body.get("requires", [])]
        if path == "/plans":
            return self._plan(body)
        return super().post(path, token, body, key)

    def _plan(self, body):
        self._day = body["day"]
        self.accepted = max(self.accepted, body["day"])
        day = body["day"]
        rel = {p: [(k, t) for k, t in lst if (p, k) not in self.yanked]
               for p, lst in self.releases.items()}
        frozen = frozenset(d for d, fs in self.freezes.items() if any(a <= day <= b for a, b in fs))
        future = {d: [f for f in fs if f[1] >= day] for d, fs in self.freezes.items()}
        deps = {k: {"criticality": v["criticality"], "windows": v["windows"],
                    "packages": v["packages"]} for k, v in self.dep.items()}
        requires = {}
        for (pkg, k), lst in self.reqs.items():
            if lst:
                requires.setdefault(pkg, {})[k] = [(rp, lo, hi) for rp, lo, hi, _ in lst]
        t = time.perf_counter()
        ups = self.choose(day, body["slots"], deps, rel, self.adv, dict(self.open), frozen,
                          future, requires)
        self.plan_times.append(time.perf_counter() - t)
        return 201, {"plan": {"day": day, "slots": body["slots"],
                              "upgrades": [{"deployment_id": d, "ecosystem": p[0], "package": p[1],
                                            "version": txt} for d, p, txt in sorted(ups)]}}

    def get(self, path, token, **params):
        out = super().get(path, token, **params)
        via = {}
        for r in out["exposures"]:
            d = r["deployment_id"]
            if d not in via:
                dep = self.dep[d]
                running = {f"{p[0]}/{p[1]}": dep["texts"][p] for p in dep["packages"]}

                def needs(key, v, dep=dep):
                    e, n = key.split("/")
                    k = dep["packages"][(e, n)]
                    return [(f"{rp[0]}/{rp[1]}", raw) for rp, lo, hi, raw in self.reqs.get(((e, n), k), [])]
                via[d] = world_3.tops(running, needs)
            r["via"] = via[d][f"{r['ecosystem']}/{r['package']}"]
        return out
