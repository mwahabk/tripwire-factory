import sys, time, random, hashlib
sys.path.insert(0, sys.argv[1])
import planner
eco = sys.argv[2] if len(sys.argv) > 2 else "heron"
rng = random.Random(1)
P = 30
pk = [(eco, f"p{i}") for i in range(P)]
rel = {p: [((1, j), f"1.{j}") for j in range(100)] for p in pk}
deps = {f"d{i:03}": {"criticality": rng.randint(1, 5), "windows": frozenset(range(7)),
                     "packages": {p: (1, rng.randrange(100)) for p in pk}} for i in range(300)}
adv = {}
for k in range(600):
    p = pk[k % P]
    off = rng.randrange(2)
    rs = [(((1, 2 * i + off)), (1, 2 * i + 1 + off)) for i in range(10)]
    adv[f"a{k:03}"] = {"key": p, "ranges": rs, "severity": rng.randint(0, 100),
                       "likelihood": rng.randint(0, 1000), "published_day": 0,
                       "exploited_day": rng.choice([None, 5])}
op = {}
for d, dep in deps.items():
    for a, x in adv.items():
        v = dep["packages"][x["key"]]
        if any(lo <= v < hi for lo, hi in x["ranges"]):
            op[(d, a)] = 0
print(len(op), "open")
t = time.perf_counter()
out = planner.choose_upgrades(10, 1000, deps, rel, adv, op, frozenset(), {})
print(len(out), "upgrades", len({(p, v) for _, p, v in out}), "slots %.3fs" % (time.perf_counter() - t))
