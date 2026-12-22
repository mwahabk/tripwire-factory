"""Stage-2 starting policy (spec 'A starting policy') and the unmodified stage-1 planner via an
adapter, same interface as planner.choose_upgrades (v2)."""
from __future__ import annotations

BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


def _in(v, ranges):
    return any((lo is None or v >= lo) and (hi is None or v < hi) for lo, hi in ranges)


def choose_upgrades(day, slots, deployments, releases, advisories, open_exposures,
                    frozen=frozenset(), future_freezes=None):
    items = []
    for (dep_id, aid), opened in open_exposures.items():
        dep, adv = deployments[dep_id], advisories[aid]
        if dep_id in frozen or day % 7 not in dep["windows"]:
            continue
        pkg = adv["key"]
        running = dep["packages"][pkg]
        due = opened + next(d for f, d in BANDS if adv["severity"] >= f)
        w = dep["criticality"] * adv["severity"]
        ex = adv["exploited_day"]
        if ex is not None and ex <= day:
            w *= 10
        if day > due:
            w *= 5
        items.append((-w, dep_id, aid, pkg, running))
    items.sort()
    out, seen, slotset = [], set(), set()
    for _, dep_id, aid, pkg, running in items:
        if (dep_id, pkg) in seen:
            continue
        adv = advisories[aid]
        # oldest newer released version outside every range of the advisory, within slots
        chosen = None
        seen_key = None
        for key, text in releases.get(pkg, ()):
            if key <= running or _in(key, adv["ranges"]):
                continue
            slot = None if pkg[0] == "plain" else (pkg, key)
            cost = 0 if slot is not None and slot in slotset else 1
            if len(slotset) + cost > slots:
                continue
            chosen = (key, text, slot)
            break
        if chosen is None:
            continue
        key, text, slot = chosen
        seen.add((dep_id, pkg))
        if slot is None:
            slotset.add(("plain", dep_id, pkg))
        else:
            slotset.add(slot)
        out.append((dep_id, pkg, text))
    return out
