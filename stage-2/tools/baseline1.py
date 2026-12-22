"""The unmodified stage-1 planner behind an adapter (ignores shared slots, so it spends one slot
per upgrade; frozen deployments are dropped)."""
import planner_s1


def choose_upgrades(day, slots, deployments, releases, advisories, open_exposures,
                    frozen=frozenset(), future_freezes=None):
    deps = {d: v for d, v in deployments.items() if d not in frozen}
    rel = {p: [k for k, _ in lst] for p, lst in releases.items()}
    text = {(p, k): t for p, lst in reversed([(p, l) for p, l in releases.items()])
            for k, t in reversed(lst)}
    adv = {a: {**x, "package": x["key"]} for a, x in advisories.items()}
    oe = {k: v for k, v in open_exposures.items() if k[0] in deps}
    out = planner_s1.choose_upgrades(day, slots, deps, rel, adv, oe)
    return [(d, p, text[(p, v)]) for d, p, v in out]
