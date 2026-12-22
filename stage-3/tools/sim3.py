"""Measure stage-2 planner policies on world_2 quarters, in-process.
usage: python sim2.py [--seeds 0-39] [--large] [--policies baseline2,planner]"""
from __future__ import annotations

import argparse
import importlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "app"))
sys.path.insert(0, os.environ.get(
    "WORLD_DIR", "/mnt/c/df/starfield-buildathon-2026/challenges/exposure/test"))
import world_3  # noqa: E402
from fakesvc3 import FakeService3  # noqa: E402


def run(seed, choose, large, profile="standard"):
    q = world_3.make_quarter(seed, profile=profile, **(world_3.largest(profile) if large else {}))
    svc = FakeService3(choose)
    w = world_3.World(q, svc)
    w.play()
    return w.result.loss, max(svc.plan_times or [0])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", default="0-19")
    ap.add_argument("--large", action="store_true")
    ap.add_argument("--policies", default="baseline2,planner")
    ap.add_argument("--set", action="append", default=[])
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--profile", default="standard")
    a = ap.parse_args()
    lo, hi = (int(x) for x in a.seeds.split("-"))
    import planner as _pl
    for kv in a.set:
        k, v = kv.split("=")
        setattr(_pl, k, int(v) if float(v).is_integer() else float(v))
    pols = {n: importlib.import_module(n).choose_upgrades for n in a.policies.split(",")}
    tot = {n: 0 for n in pols}
    ratios, worst = [], 0
    names = list(pols)
    for seed in range(lo, hi + 1):
        res = {n: run(seed, f, a.large, a.profile) for n, f in pols.items()}
        for n in pols:
            tot[n] += res[n][0]
            worst = max(worst, res[n][1])
        r = res[names[-1]][0] / max(1, res[names[0]][0])
        ratios.append(r)
        if not a.quiet:
            print(seed, {n: res[n][0] for n in pols}, f"ratio {r:.3f}", flush=True)
    print("TOTAL", tot, "mean ratio %.4f worst ratio %.4f" % (sum(ratios) / len(ratios), max(ratios)),
          "max plan s %.3f" % worst)


main()
