"""Rule 3/4 (slot-counted) property fuzz for planner v2, with an independent oracle."""
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import planner  # noqa: E402


def inr(v, rs):
    return any((lo is None or v >= lo) and (hi is None or v < hi) for lo, hi in rs)


def make(rng):
    pk = [(rng.choice(["plain", "wren", "heron"]), f"p{i}") for i in range(rng.randint(1, 5))]
    pk = sorted(set(pk))
    rel = {}
    for p in pk:
        keys = sorted({(rng.randint(0, 2), rng.randint(0, 3)) for _ in range(rng.randint(0, 8))})
        rel[p] = [(k, f"{k[0]}.{k[1]}" + rng.choice(["", ".0"])) for k in keys]
        if keys and rng.random() < .3:                    # a second spelling of one version
            k = rng.choice(keys)
            rel[p].insert(rel[p].index(next(x for x in rel[p] if x[0] == k)) + 1, (k, f"{k[0]}.{k[1]}.x"))
    deps = {}
    for i in range(rng.randint(0, 10)):
        run = {p: rng.choice(rel[p])[0] for p in pk if rel[p] and rng.random() < .8}
        deps[f"d{i}"] = {"criticality": rng.randint(1, 5),
                         "windows": frozenset(rng.sample(range(7), rng.randint(1, 7))),
                         "packages": run}
    adv = {}
    for i in range(rng.randint(0, 8)):
        p = rng.choice(pk)
        ks = [k for k, _ in rel[p]]
        rs = []
        for _ in range(rng.randint(1, 3)):
            a = rng.choice(ks) if ks and rng.random() < .8 else None
            b = rng.choice(ks) if ks and rng.random() < .8 else None
            if a is not None and b is not None and a >= b:
                a, b = (b, a) if a != b else (None, b)
            rs.append((a, b))
        adv[f"a{i}"] = {"key": p, "ranges": rs, "severity": rng.randint(0, 100),
                        "likelihood": rng.randint(0, 1000), "published_day": rng.randint(0, 5),
                        "exploited_day": rng.choice([None, None, rng.randint(0, 25)])}
    op = {}
    for d, dep in deps.items():
        for a, x in adv.items():
            v = dep["packages"].get(x["key"])
            if v is not None and inr(v, x["ranges"]):
                op[(d, a)] = rng.randint(0, 10)
    day = rng.randint(0, 30)
    frozen = frozenset(d for d in deps if rng.random() < .2)
    ff = {d: [(day + 1, day + 3)] for d in deps if rng.random() < .2}
    return day, rng.choice([0, 1, 2, 3, 5, 10, 100]), deps, rel, adv, op, frozen, ff


def cost(out):
    return len({(p, v) for _, p, v in out if p[0] != "plain"}) + sum(
        p[0] == "plain" for _, p, _ in out)


def test_rules():
    for seed in range(4000):
        rng = random.Random(seed)
        day, slots, deps, rel, adv, op, frozen, ff = make(rng)
        out = planner.choose_upgrades(day, slots, deps, rel, adv, op, frozen, ff)
        keyof = {}
        for p, lst in rel.items():
            for k, t in lst:
                keyof.setdefault((p, t), k)
        seen = set()
        taken = set()
        for d, p, t in out:
            assert (d, p) not in seen
            seen.add((d, p))
            assert d not in frozen and day % 7 in deps[d]["windows"]
            assert p in deps[d]["packages"] and (p, t) in keyof
            assert keyof[(p, t)] > deps[d]["packages"][p]
            # names the earliest-released text of the version class
            assert t == next(x for k, x in rel[p] if k == keyof[(p, t)])
        assert cost(out) <= slots, seed
        if cost(out) < slots:
            for (d, a) in op:
                x, dep = adv[a], deps[d]
                p = x["key"]
                if d in frozen or day % 7 not in dep["windows"] or (d, p) in seen:
                    continue
                assert not any(k > dep["packages"][p] and not inr(k, x["ranges"])
                               for k, _ in rel[p]), seed
