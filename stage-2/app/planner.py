"""Plan policy v2 (stage 2).  Pure, deterministic, no I/O.

choose_upgrades(day, slots, deployments, releases, advisories, open_exposures,
                frozen=frozenset(), future_freezes=None)
  -> [(deployment_id, (ecosystem, package), version_text)]

Package keys are (ecosystem, package) tuples; versions are opaque sort keys (equal key = same
version).  releases: {pkg: ascending [(sortkey, text)]} (yanked already removed; for equal keys
the earliest-released text first).  Slot accounting (spec stage 2): upgrades of one non-plain
package to one version share a slot; every plain upgrade takes its own slot.
"""
from __future__ import annotations

import heapq
import math
from bisect import bisect_right

# --- tunables (module-level constants only) -------------------------------------------------
EXPLOIT_MEAN_DAYS = 10.0
EXTRA_HORIZON = 7
GAP_WEIGHT = 0.5
EXPLOIT_MULT = 10
OVERDUE_MULT = 5
MAX_GAP = 21
PROACTIVE = 1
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


def _gap(windows, day, freezes):
    """Days from `day` to the next day (after `day`) the deployment may be upgraded."""
    for g in range(1, MAX_GAP + 1):
        d = day + g
        if d % 7 in windows:
            for lo, hi in freezes:
                if lo <= d <= hi:
                    break
            else:
                return g
    return MAX_GAP


def _exploit_probs(adv, day, horizon):
    ex = adv["exploited_day"]
    if ex is not None and ex <= day:
        return [1.0] * horizon
    like = adv["likelihood"] / 1000.0
    a = max(0, day - adv["published_day"])
    s_a = math.exp(-a / EXPLOIT_MEAN_DAYS)
    denom = (1.0 - like) + like * s_a
    if denom <= 0:
        return [0.0] * horizon
    return [like * (s_a - math.exp(-(a + t) / EXPLOIT_MEAN_DAYS)) / denom
            for t in range(horizon)]


def _unit_stream(adv, opened, day, horizon, probs):
    """Expected sum over day..day+horizon-1 of severity*multipliers (per unit criticality)."""
    sev = adv["severity"]
    due = _fix_by(opened, sev)
    total = 0.0
    for t in range(horizon):
        m = 1.0 + (EXPLOIT_MULT - 1) * probs[t]
        if day + t > due:
            m *= OVERDUE_MULT
        total += sev * m
    return total


def choose_upgrades(day, slots, deployments, releases, advisories, open_exposures,
                    frozen=frozenset(), future_freezes=None):
    if slots <= 0 or not deployments:
        return []
    future_freezes = future_freezes or {}
    by_pkg = {}
    for aid, adv in advisories.items():
        by_pkg.setdefault(adv["key"], []).append(aid)
    pkg_info = {}

    def classes_of(pkg):
        got = pkg_info.get(pkg)
        if got is None:
            bounds = set()
            for aid in by_pkg.get(pkg, ()):
                for lo, hi in advisories[aid]["ranges"]:
                    if lo is not None:
                        bounds.add(lo)
                    if hi is not None:
                        bounds.add(hi)
            got = pkg_info[pkg] = (sorted(bounds), {})
        return got

    def cover_of(pkg, v):
        bounds, covers = classes_of(pkg)
        cls = bisect_right(bounds, v)
        c = covers.get(cls)
        if c is None:
            c = frozenset(aid for aid in by_pkg.get(pkg, ())
                          if _in_ranges(v, advisories[aid]["ranges"]))
            covers[cls] = c
        return cls, c

    groups = {}
    for (dep_id, aid), opened in open_exposures.items():
        dep = deployments.get(dep_id)
        adv = advisories.get(aid)
        if dep is None or adv is None or dep_id in frozen or (day % 7) not in dep["windows"]:
            continue
        pkg = adv["key"]
        if pkg not in dep["packages"]:
            continue
        groups.setdefault((dep_id, pkg), []).append((aid, opened))

    prob_cache = {}
    unit_cache = {}

    def unit(aid, opened, horizon):
        k = (aid, opened, horizon)
        u = unit_cache.get(k)
        if u is None:
            pk = (aid, horizon)
            pr = prob_cache.get(pk)
            if pr is None:
                pr = prob_cache[pk] = _exploit_probs(advisories[aid], day, horizon)
            u = unit_cache[k] = _unit_stream(advisories[aid], opened, day, horizon, pr)
        return u

    # deduplicated releases per package: [(key, text)] ascending, first text per key
    rel_cache = {}

    def rels(pkg):
        r = rel_cache.get(pkg)
        if r is None:
            r = []
            for key, text in releases.get(pkg, ()):
                if not r or r[-1][0] != key:
                    r.append((key, text))
            rel_cache[pkg] = r
        return r

    # candidates per group: {cls: (net, key, text)} for versions that close >= 1 exposure
    cands = {}
    for (dep_id, pkg), exps in groups.items():
        dep = deployments[dep_id]
        running = dep["packages"][pkg]
        rel = rels(pkg)
        if not rel or rel[-1][0] <= running:
            continue
        keys_only = [k for k, _ in rel]
        start = bisect_right(keys_only, running)
        fz = future_freezes.get(dep_id, ())
        horizon = max(1, int(round(GAP_WEIGHT * _gap(dep["windows"], day, fz)))
                      + int(EXTRA_HORIZON))
        crit = dep["criticality"]
        stream = {aid: crit * unit(aid, opened, horizon) for aid, opened in exps}
        total = sum(stream.values())
        nexp = len(stream)
        seen = {}
        for idx in range(len(rel) - 1, start - 1, -1):
            v, text = rel[idx]
            cls, cover = cover_of(pkg, v)
            if cls in seen:
                continue
            hit = 0
            hit_sum = 0.0
            opened_cost = 0.0
            for aid in cover:
                if aid in stream:
                    hit += 1
                    hit_sum += stream[aid]
                else:
                    opened_cost += crit * unit(aid, day, horizon)
            if hit == nexp:
                seen[cls] = None
                continue
            seen[cls] = ((total - hit_sum) - opened_cost, v, text)
        c = {k: x for k, x in seen.items() if x is not None}
        if c:
            cands[(dep_id, pkg)] = c

    # ---- selection ----------------------------------------------------------------------
    chosen = []            # (dep_id, pkg, text)
    used = 0
    heap = []
    pools = {}             # non-plain pkg -> {dep_id: cands}
    picked_cls = {}        # non-plain pkg -> {cls: text} versions already taking a slot
    picked_key = {}        # (pkg, cls) -> sort key
    stamp = {}

    for (dep_id, pkg), c in cands.items():
        if pkg[0] == "plain":
            cls, (net, v, text) = max(c.items(), key=lambda kv: (kv[1][0], kv[1][1]))
            heapq.heappush(heap, (-net, 0, pkg, dep_id, 0, cls, text, v))
        else:
            pools.setdefault(pkg, {})[dep_id] = c

    def best_for(pkg):
        pool = pools[pkg]
        agg = {}
        done = picked_cls.get(pkg, ())
        for dep_id, c in pool.items():
            for cls, (net, v, text) in c.items():
                if cls in done:
                    continue
                e = agg.get(cls)
                if e is None:
                    agg[cls] = e = [0.0, None, v, text]   # positive sum, best single, key, text
                if net > 0:
                    e[0] += net
                if e[1] is None or net > e[1]:
                    e[1] = net
        best = None
        if not agg:
            return None
        for cls, (pos, single, v, text) in agg.items():
            benefit = pos if pos > 0 else single
            k = (benefit, v)
            if best is None or k > best[0]:
                best = (k, cls, text)
        return best

    for pkg in sorted(pools):
        stamp[pkg] = 0
        b = best_for(pkg)
        if b is not None:
            heapq.heappush(heap, (-b[0][0], 1, pkg, "", 0, b[1], b[2], b[0][1]))

    while heap and used < slots:
        negb, kind, pkg, dep_id, st, cls, text, v = heapq.heappop(heap)
        if kind == 0:
            chosen.append((dep_id, pkg, text))
            used += 1
            continue
        if st != stamp[pkg]:
            continue
        pool = pools[pkg]
        members = [d for d in sorted(pool) if cls in pool[d] and pool[d][cls][0] > 0]
        if not members:
            members = [max((d for d in sorted(pool) if cls in pool[d]),
                           key=lambda d: pool[d][cls][0])]
        for d in members:
            chosen.append((d, pkg, text))
            del pool[d]
        picked_cls.setdefault(pkg, {})[cls] = text
        picked_key[(pkg, cls)] = v
        used += 1
        if pool:
            stamp[pkg] += 1
            b = best_for(pkg)
            if b is not None:
                heapq.heappush(heap, (-b[0][0], 1, pkg, "", stamp[pkg], b[1], b[2], b[0][1]))
    # rule 4: slots left over -> every remaining deployment that can still close an exposure
    # by joining an already-slotted (package, version) does so, at no extra slot cost
    if used < slots:
        for pkg in sorted(pools):
            pool = pools[pkg]
            for d in sorted(pool):
                opts = [(pool[d][c][0], pool[d][c][1], c) for c in pool[d]
                        if c in picked_cls.get(pkg, ())]
                if opts:
                    net, _, cls = max(opts, key=lambda o: (o[0], o[1]))
                    chosen.append((d, pkg, picked_cls[pkg][cls]))
    if PROACTIVE and picked_cls:
        assigned = {(d, p) for d, p, _ in chosen}
        for pkg in sorted(picked_cls):
            for cls in sorted(picked_cls[pkg]):
                v = picked_key[(pkg, cls)]
                if cover_of(pkg, v)[1]:
                    continue
                for d in sorted(deployments):
                    dep = deployments[d]
                    run = dep['packages'].get(pkg)
                    if (run is None or run >= v or d in frozen or (d, pkg) in assigned
                            or day % 7 not in dep['windows']):
                        continue
                    assigned.add((d, pkg))
                    chosen.append((d, pkg, picked_cls[pkg][cls]))
    return chosen
