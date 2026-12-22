"""Rule 3/4 property fuzz for planner.choose_upgrades (independent oracle)."""
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import planner  # noqa: E402


def inr(v, rs):
    return any((lo is None or v >= lo) and (hi is None or v < hi) for lo, hi in rs)


def make(rng):
    pk = [f"p{i}" for i in range(rng.randint(1, 5))]
    rel = {p: sorted({(rng.randint(0, 2), rng.randint(0, 3), rng.randint(0, 3))
                      for _ in range(rng.randint(0, 8))}) for p in pk}
    deps = {}
    for i in range(rng.randint(0, 8)):
        run = {}
        for p in pk:
            if rel[p] and rng.random() < .7:
                run[p] = rng.choice(rel[p])
        deps[f"d{i}"] = {"criticality": rng.randint(1, 5),
                         "windows": frozenset(rng.sample(range(7), rng.randint(1, 7))),
                         "packages": run}
    adv = {}
    for i in range(rng.randint(0, 8)):
        p = rng.choice(pk)
        rs = []
        for _ in range(rng.randint(1, 3)):
            a = rng.choice(rel[p]) if rel[p] and rng.random() < .8 else None
            b = rng.choice(rel[p]) if rel[p] and rng.random() < .8 else None
            if a and b and a >= b:
                a, b = (b, a) if a != b else (None, b)
            rs.append((a, b))
        day = rng.randint(0, 20)
        adv[f"a{i}"] = {"package": p, "ranges": rs, "severity": rng.randint(0, 100),
                        "likelihood": rng.randint(0, 1000), "published_day": rng.randint(0, 5),
                        "exploited_day": rng.choice([None, None, rng.randint(0, 25)])}
    op = {}
    for d, dep in deps.items():
        for a, x in adv.items():
            v = dep["packages"].get(x["package"])
            if v is not None and inr(v, x["ranges"]):
                op[(d, a)] = rng.randint(0, 10)
    return rng.randint(0, 30), rng.choice([0, 1, 2, 3, 10, 100]), deps, rel, adv, op


def test_rules():
    for seed in range(3000):
        rng = random.Random(seed)
        day, slots, deps, rel, adv, op = make(rng)
        out = planner.choose_upgrades(day, slots, deps, rel, adv, op)
        assert len(out) <= slots
        seen = set()
        for d, p, v in out:
            assert (d, p) not in seen
            seen.add((d, p))
            assert day % 7 in deps[d]["windows"]
            assert p in deps[d]["packages"] and v in rel[p] and v > deps[d]["packages"][p]
        if len(out) < slots:
            for (d, a) in op:
                x, dep = adv[a], deps[d]
                p = x["package"]
                if day % 7 in dep["windows"] and (d, p) not in seen:
                    assert not any(v > dep["packages"][p] and not inr(v, x["ranges"])
                                   for v in rel[p]), seed
