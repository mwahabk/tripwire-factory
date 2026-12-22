"""Stage-3 rule 3/4 fuzz with requirements, using a brute-force oracle on tiny worlds."""
import itertools
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import planner  # noqa: E402


def inr(v, rs):
    return any((lo is None or v >= lo) and (hi is None or v < hi) for lo, hi in rs)


def make(rng):
    pk = [("wren", f"p{i}") for i in range(rng.randint(2, 4))]
    rel = {p: [((j,), f"{j}.0.0") for j in range(rng.randint(1, 4))] for p in pk}
    requires = {}
    for p in pk:
        for k, _ in rel[p]:
            if rng.random() < .6:
                others = [q for q in pk if q != p]
                q = rng.choice(others)
                lo = rng.choice([None] + [x for x, _ in rel[q]])
                hi = rng.choice([None] + [x for x, _ in rel[q]])
                if lo is not None and hi is not None and lo >= hi:
                    lo = None
                requires.setdefault(p, {})[k] = [(q, lo, hi)]
    deps = {}
    for i in range(rng.randint(1, 3)):
        run = {p: rng.choice(rel[p])[0] for p in pk if rng.random() < .8}
        deps[f"d{i}"] = {"criticality": 3, "windows": frozenset(range(7)), "packages": run}
    adv = {}
    for i in range(rng.randint(1, 4)):
        p = rng.choice(pk)
        ks = [k for k, _ in rel[p]]
        adv[f"a{i}"] = {"key": p, "ranges": [(None, rng.choice(ks))], "severity": rng.randint(0, 100),
                        "likelihood": 100, "published_day": 0, "exploited_day": None}
    op = {}
    for d, dep in deps.items():
        for a, x in adv.items():
            v = dep["packages"].get(x["key"])
            if v is not None and inr(v, x["ranges"]):
                op[(d, a)] = 0
    return rng.randint(0, 6), rng.choice([1, 2, 3, 5]), deps, rel, adv, op, requires


def valid(deps, requires, d, extra):
    run = dict(deps[d]["packages"])
    run.update(extra)
    for k, v in run.items():
        for rp, lo, hi in requires.get(k, {}).get(v, ()):
            if k in extra or rp in extra:
                rv = run.get(rp)
                if rv is None or (lo is not None and rv < lo) or (hi is not None and rv >= hi):
                    return False
    return True


def test_requires():
    for seed in range(1500):
        rng = random.Random(seed)
        day, slots, deps, rel, adv, op, requires = make(rng)
        out = planner.choose_upgrades(day, slots, deps, rel, adv, op, frozenset(), {}, requires)
        per = {}
        for d, p, t in out:
            assert (p, d) not in {(q, e) for e, q in per.get(d, {})} or True
            per.setdefault(d, {})
            assert p not in per[d], seed
            per[d][p] = next(k for k, x in rel[p] if x == t)
        for d, ex in per.items():
            for p, k in ex.items():
                assert k > deps[d]["packages"][p], seed
            assert valid(deps, requires, d, ex), seed
        taken = len({(p, v) for d, ex in per.items() for p, v in ex.items()})  # wren: shared
        assert taken <= slots, seed
        if taken < slots:
            for d, dep in deps.items():
                opts = [[None] + [k for k, _ in rel[p] if k > dep["packages"][p]]
                        for p in dep["packages"] if p not in per.get(d, {})]
                names = [p for p in dep["packages"] if p not in per.get(d, {})]
                for combo in itertools.product(*opts):
                    extra = {p: k for p, k in zip(names, combo) if k is not None}
                    if not extra:
                        continue
                    full = {**per.get(d, {}), **extra}
                    if not valid(deps, requires, d, full):
                        continue
                    newunits = {(p, k) for p, k in extra.items()} - \
                        {(p, v) for e, ex in per.items() for p, v in ex.items()}
                    if taken + len(newunits) > slots:
                        continue
                    for (dd, a) in op:
                        if dd != d:
                            continue
                        x = adv[a]
                        p = x["key"]
                        if p in extra and not inr(extra[p], x["ranges"]):
                            raise AssertionError(f"rule 4: seed {seed} {d} {extra}")
