"""Plan policy: which upgrades go on a day's plan.  Pure, deterministic, no I/O.

choose_upgrades(day, slots, deployments, releases, advisories, open_exposures)
  -> [(deployment_id, package, version_tuple)]

Rules (spec 1.3, 1.4): only windowed deployments, only packages run, only released strictly
newer versions, <= slots upgrades, <= 1 per (deployment, package); fewer than slots only when no
further allowed upgrade would close an open exposure.
"""
from __future__ import annotations

import math

# --- tunables (module-level constants only) -------------------------------------------------
EXPLOIT_MEAN_DAYS = 10.0   # mean days from publication to exploitation, given it happens
EXTRA_HORIZON = 7          # days added to the gap to the deployment's next window
GAP_WEIGHT = 0.5
EXPLOIT_MULT = 10
OVERDUE_MULT = 5
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


def _in_ranges(v, ranges):
    for lo, hi in ranges:
        if (lo is None or v >= lo) and (hi is None or v < hi):
            return True
    return False


def _fix_by(opened, severity):
    for floor, days in BANDS:
        if severity >= floor:
            return opened + days
    return opened + 180


def _gap(windows, day):
    """Days from `day` to the deployment's next window strictly after `day` (1..7)."""
    for g in range(1, 8):
        if (day + g) % 7 in windows:
            return g
    return 7


def _exploit_probs(adv, day, horizon):
    """Expected exploit multiplier minus 1... returns list p[t] = P(exploited by day+t)."""
    ex = adv["exploited_day"]
    if ex is not None and ex <= day:
        return [1.0] * horizon
    like = adv["likelihood"] / 1000.0
    a = day - adv["published_day"]
    if a < 0:
        a = 0
    s_a = math.exp(-a / EXPLOIT_MEAN_DAYS)
    denom = (1.0 - like) + like * s_a
    if denom <= 0:
        return [0.0] * horizon
    out = []
    for t in range(horizon):
        s_t = math.exp(-(a + t) / EXPLOIT_MEAN_DAYS)
        out.append(like * (s_a - s_t) / denom)
    return out


def _stream_value(crit, adv, opened, day, horizon, probs):
    """Expected sum of weights over days day..day+horizon-1 if exposure stays open."""
    sev = adv["severity"]
    due = _fix_by(opened, sev)
    total = 0.0
    for t in range(horizon):
        d = day + t
        m = 1.0 + (EXPLOIT_MULT - 1) * probs[t]
        if d > due:
            m *= OVERDUE_MULT
        total += crit * sev * m
    return total


def choose_upgrades(day, slots, deployments, releases, advisories, open_exposures):
    if slots <= 0 or not deployments:
        return []
    by_pkg = {}
    for aid, adv in advisories.items():
        by_pkg.setdefault(adv["package"], []).append(aid)
    # group open exposures by (deployment, package) for windowed deployments
    groups = {}
    for (dep_id, aid), opened in open_exposures.items():
        dep = deployments.get(dep_id)
        adv = advisories.get(aid)
        if dep is None or adv is None or (day % 7) not in dep["windows"]:
            continue
        pkg = adv["package"]
        if pkg not in dep["packages"]:
            continue
        groups.setdefault((dep_id, pkg), []).append((aid, opened))
    prob_cache = {}
    scored = []
    for (dep_id, pkg), exps in groups.items():
        dep = deployments[dep_id]
        running = dep["packages"][pkg]
        newer = [v for v in releases.get(pkg, ()) if v > running]
        if not newer:
            continue
        horizon = max(1, int(round(GAP_WEIGHT * _gap(dep["windows"], day))) + int(EXTRA_HORIZON))
        crit = dep["criticality"]
        exp_ids = {aid for aid, _ in exps}

        def adv_probs(aid):
            k = (aid, horizon)
            if k not in prob_cache:
                prob_cache[k] = _exploit_probs(advisories[aid], day, horizon)
            return prob_cache[k]

        stream = {aid: _stream_value(crit, advisories[aid], opened, day, horizon, adv_probs(aid))
                  for aid, opened in exps}
        others = [aid for aid in by_pkg.get(pkg, ()) if aid not in exp_ids]
        best = None
        for v in newer:
            closed = 0.0
            nclosed = 0
            for aid in exp_ids:
                if not _in_ranges(v, advisories[aid]["ranges"]):
                    closed += stream[aid]
                    nclosed += 1
            if nclosed == 0:
                continue
            opened_cost = 0.0
            for aid in others:
                if _in_ranges(v, advisories[aid]["ranges"]):
                    opened_cost += _stream_value(crit, advisories[aid], day, day, horizon,
                                                 adv_probs(aid))
            net = closed - opened_cost
            # prefer higher net, then newer version (fewer future exposures)
            key = (net, v)
            if best is None or key > best[0]:
                best = (key, v)
        if best is not None:
            scored.append((-best[0][0], dep_id, pkg, best[1]))
    scored.sort()
    return [(d, p, v) for _, d, p, v in scored[:slots]]
