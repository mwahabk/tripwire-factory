"""Measure planner policies on world_1 quarters, in-process.
usage: python sim.py [--seeds 0-39] [--large] [--policy planner|baseline|both]"""
from __future__ import annotations

import argparse
import importlib
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "app"))
sys.path.insert(0, os.environ.get("WORLD_DIR", "/mnt/c/df/starfield-buildathon-2026/challenges/exposure/test"))
import world_1  # noqa: E402
from fakesvc import FakeService  # noqa: E402


def run(seed, choose, large):
    q = world_1.make_quarter(seed, **(world_1.largest() if large else {}))
    svc = FakeService(choose)
    w = world_1.World(q, svc)
    w.play()
    return w.result.loss, max(svc.plan_times or [0])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", default="0-39")
    ap.add_argument("--large", action="store_true")
    ap.add_argument("--policies", default="baseline,planner")
    ap.add_argument("--set", action="append", default=[])
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()
    lo, hi = (int(x) for x in a.seeds.split("-"))
    import planner as _pl
    for kv in a.set:
        k, v = kv.split("=")
        setattr(_pl, k, int(v) if float(v).is_integer() else float(v))
    pols = {}
    for name in a.policies.split(","):
        mod = importlib.import_module("baseline" if name == "baseline" else name)
        pols[name] = mod.choose_upgrades
    tot = {n: 0 for n in pols}
    ratios, worst = [], 0
    for seed in range(lo, hi + 1):
        res = {n: run(seed, f, a.large) for n, f in pols.items()}
        for n in pols:
            tot[n] += res[n][0]
            worst = max(worst, res[n][1])
        names = list(pols)
        r = res[names[-1]][0] / max(1, res[names[0]][0])
        ratios.append(r)
        if not a.quiet: print(seed, {n: res[n][0] for n in pols}, f"ratio {r:.3f}", flush=True)
    print("TOTAL", tot, "mean ratio %.4f worst ratio %.4f" % (sum(ratios) / len(ratios), max(ratios)),
          "max plan s %.3f" % worst)


main()
