"""The spec 14 starting policy, same interface as planner.choose_upgrades."""
from __future__ import annotations

BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


def _in(v, ranges):
    return any((lo is None or v >= lo) and (hi is None or v < hi) for lo, hi in ranges)


def choose_upgrades(day, slots, deployments, releases, advisories, open_exposures):
    items = []
    for (dep_id, aid), opened in open_exposures.items():
        dep, adv = deployments[dep_id], advisories[aid]
        if day % 7 not in dep["windows"]:
            continue
        pkg = adv["package"]
        running = dep["packages"][pkg]
        cands = [v for v in releases.get(pkg, ()) if v > running and not _in(v, adv["ranges"])]
        if not cands:
            continue
        due = opened + next(d for f, d in BANDS if adv["severity"] >= f)
        w = dep["criticality"] * adv["severity"]
        ex = adv["exploited_day"]
        if ex is not None and ex <= day:
            w *= 10
        if day > due:
            w *= 5
        items.append((-w, dep_id, aid, pkg, cands[0]))
    items.sort()
    out, seen = [], set()
    for _, dep_id, aid, pkg, v in items:
        if len(out) >= slots:
            break
        if (dep_id, pkg) in seen:
            continue
        seen.add((dep_id, pkg))
        out.append((dep_id, pkg, v))
    return out
