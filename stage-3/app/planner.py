"""Plan policy v2 (stage 2).  Pure, deterministic, no I/O.

choose_upgrades(day, slots, deployments, releases, advisories, open_exposures,
                frozen=frozenset(), future_freezes=None)
  -> [(deployment_id, (ecosystem, package), version_text)]

requires: {(eco, pkg): {sortkey: [(required_pkg_key, lo_sortkey|None, hi_sortkey|None), ...]}}
  (a (key, (lo, hi)) pair is accepted too).  An entry lists what the release of that version
  requires; a requirement holds when the deployment runs the package at lo <= v < hi.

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
BUNDLE_NODES = 1500
FALLBACK_NODES = 2500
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
                    frozen=frozenset(), future_freezes=None, requires=None):
    if slots <= 0 or not deployments:
        return []
    future_freezes = future_freezes or {}
    requires = requires or {}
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

    # ---- requirements (rule 3, third sentence) ------------------------------------------
    rev_cache = {}

    def rev_of(dep_id):
        """{required pkg: [(holder, lo, hi)]} over what the deployment runs now."""
        r = rev_cache.get(dep_id)
        if r is None:
            r = {}
            for key, v in deployments[dep_id]["packages"].items():
                rq = requires.get(key)
                if rq:
                    for e in rq.get(v, ()):
                        lo, hi = (e[1], e[2]) if len(e) == 3 else e[1]
                        r.setdefault(e[0], []).append((key, lo, hi))
            rev_cache[dep_id] = r
        return r

    def broken(dep_id, extra):
        """First violated requirement after `extra` ({pkg: key}) is applied together, or None."""
        base = deployments[dep_id]["packages"]
        for key, v in extra.items():                  # requirements of upgraded packages
            rq = requires.get(key)
            if rq:
                for e in rq.get(v, ()):
                    rp = e[0]
                    lo, hi = (e[1], e[2]) if len(e) == 3 else e[1]
                    rv = extra.get(rp, base.get(rp))
                    if rv is None or (lo is not None and rv < lo) or (hi is not None and rv >= hi):
                        return key, rp, lo, hi
        rev = rev_of(dep_id)
        for rp in extra:                              # requirements on upgraded packages
            for holder, lo, hi in rev.get(rp, ()):
                if holder in extra:
                    continue
                rv = extra[rp]
                if (lo is not None and rv < lo) or (hi is not None and rv >= hi):
                    return holder, rp, lo, hi
        return None

    nodes = [0]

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

    ginfo = {}
    cands = {}
    nocand = []
    for (dep_id, pkg), exps in sorted(groups.items()):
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
        ginfo[(dep_id, pkg)] = (stream, total, nexp, crit, horizon)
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
            if requires and broken(dep_id, {pkg: v}) is not None:
                continue
            seen[cls] = ((total - hit_sum) - opened_cost, v, text)
        c = {k: x for k, x in seen.items() if x is not None}
        if c:
            cands[(dep_id, pkg)] = c
        else:
            nocand.append((dep_id, pkg))

    # ---- selection ----------------------------------------------------------------------
    chosen = []            # (dep_id, pkg, text)
    units = set()          # slot units taken
    dep_set = {}           # dep_id -> {pkg: key} chosen so far
    heap = []
    pools = {}
    picked_cls = {}
    picked_key = {}
    stamp = {}
    bundles = {}
    counter = [0]

    def add(d, pkg, key, text):
        chosen.append((d, pkg, text))
        dep_set.setdefault(d, {})[pkg] = key
        units.add((pkg, key) if pkg[0] != "plain" else (pkg, d))

    def ok_with(d, pkg, key):
        """Whether adding d's upgrade pkg->key to what is already chosen for d keeps rule 3."""
        cur = dep_set.get(d)
        if cur is not None and pkg in cur:
            return False
        if not requires:
            return True
        if cur is None:
            return broken(d, {pkg: key}) is None
        return broken(d, {**cur, pkg: key}) is None

    def extra_cost(items, d):
        n = 0
        seen_u = set()
        for pkg, key in items:
            u = (pkg, key) if pkg[0] != "plain" else (pkg, d)
            if u not in units and u not in seen_u:
                seen_u.add(u)
                n += 1
        return n

    def find_set(d, pkg, targets, budget, max_nodes):
        """A set {pkg: (key, text)} of upgrades of deployment d, including pkg moved to one of
        `targets` [(key, text)], that keeps every requirement holding (together with what is
        already chosen for d) and whose extra slot cost is <= budget; or None."""
        running = deployments[d]["packages"]
        base = {p: k for p, (k, _) in ((p, (k, None)) for p, k in dep_set.get(d, {}).items())}
        seen_s = set()

        def newer(package, chosen_):
            if package in chosen_ or package in base or package not in running:
                return []
            return [(k, t) for k, t in reversed(rels(package)) if k > running[package]]

        def search(chosen_):
            sig = frozenset((p, kt[0]) for p, kt in chosen_.items())
            if sig in seen_s:
                return None
            seen_s.add(sig)
            nodes[0] += 1
            if nodes[0] > max_nodes:
                return None
            items = [(p, kt[0]) for p, kt in chosen_.items()]
            if extra_cost(items, d) > budget:
                return None
            problem = broken(d, {**base, **{p: kt[0] for p, kt in chosen_.items()}})
            if problem is None:
                return chosen_
            holder, rp, lo, hi = problem
            opts = []
            for k, t in newer(rp, chosen_):
                if (lo is None or k >= lo) and (hi is None or k < hi):
                    opts.append((rp, (k, t)))
            for k, t in newer(holder, chosen_):
                opts.append((holder, (k, t)))
            for p, kt in opts:
                got = search({**chosen_, p: kt})
                if got:
                    return got
            return None

        for kt in targets:
            got = search({pkg: kt})
            if got:
                return got
            if nodes[0] > max_nodes:
                return None
        return None

    for (dep_id, pkg), c in cands.items():
        if pkg[0] == "plain":
            cls, (net, v, text) = max(c.items(), key=lambda kv: (kv[1][0], kv[1][1]))
            heapq.heappush(heap, (-net, 0, pkg, dep_id, 0, cls, text, v))
        else:
            pools.setdefault(pkg, {})[dep_id] = c

    def closing_targets(dep_id, pkg, limit):
        """Newest-first closing (key, text) targets of the group: every released newer version
        outside all ranges that cover an open exposure of it."""
        stream, total, nexp, crit, horizon = ginfo[(dep_id, pkg)]
        running = deployments[dep_id]["packages"][pkg]
        out = []
        for k, t in reversed(rels(pkg)):
            if k <= running:
                break
            cls, cover = cover_of(pkg, k)
            hit = sum(1 for aid in cover if aid in stream)
            if hit == nexp:
                continue
            out.append((k, t))
            if len(out) >= limit:
                break
        return out

    def net_at(dep_id, pkg, v):
        stream, total, nexp, crit, horizon = ginfo[(dep_id, pkg)]
        cls, cover = cover_of(pkg, v)
        hit_sum = 0.0
        opened_cost = 0.0
        for aid in cover:
            if aid in stream:
                hit_sum += stream[aid]
            else:
                opened_cost += crit * unit(aid, day, horizon)
        return (total - hit_sum) - opened_cost

    # bundle options for groups with no valid single closing upgrade
    for dep_id, pkg in nocand:
        if nodes[0] > BUNDLE_NODES:
            break
        tg = closing_targets(dep_id, pkg, 12)
        if not tg:
            continue
        got = find_set(dep_id, pkg, tg, slots, BUNDLE_NODES)
        if not got:
            continue
        net = net_at(dep_id, pkg, got[pkg][0])
        items = [(p, kt[0]) for p, kt in got.items()]
        cost = max(1, extra_cost(items, dep_id))
        counter[0] += 1
        bundles[counter[0]] = (dep_id, pkg, got)
        heapq.heappush(heap, (-(net / cost), 2, ("", ""), dep_id, counter[0], 0, "", None))

    aggs = {}

    def build_agg(pkg):
        agg = {}
        for dep_id, c in pools[pkg].items():
            for cls, (net, v, text) in c.items():
                e = agg.get(cls)
                if e is None:
                    agg[cls] = e = [0.0, v, text, {}]      # pos sum, key, text, {dep: net}
                e[3][dep_id] = net
                if net > 0:
                    e[0] += net
        aggs[pkg] = agg

    def drop_dep(pkg, d):
        agg = aggs[pkg]
        for cls, (net, v, text) in pools[pkg][d].items():
            e = agg[cls]
            del e[3][d]
            if net > 0:
                e[0] -= net

    def best_for(pkg):
        done = picked_cls.get(pkg, ())
        best = None
        for cls, e in aggs[pkg].items():
            if cls in done or not e[3]:
                continue
            benefit = e[0] if e[0] > 1e-9 else max(e[3].values())
            k = (benefit, e[1])
            if best is None or k > best[0]:
                best = (k, cls, e[2])
        return best

    pool_order = {pkg: sorted(pools[pkg]) for pkg in pools}
    for pkg in pools:
        build_agg(pkg)
    for pkg in sorted(pools):
        stamp[pkg] = 0
        b = best_for(pkg)
        if b is not None:
            heapq.heappush(heap, (-b[0][0], 1, pkg, "", 0, b[1], b[2], b[0][1]))

    while heap and len(units) < slots:
        negb, kind, pkg, dep_id, st, cls, text, v = heapq.heappop(heap)
        if kind == 0:
            if ok_with(dep_id, pkg, v):
                add(dep_id, pkg, v, text)
            continue
        if kind == 2:
            d, p, got = bundles.pop(st)
            if dep_set.get(d):
                continue          # the deployment already has upgrades; skip (fallback may retry)
            items = [(q, kt[0]) for q, kt in got.items()]
            if extra_cost(items, d) > slots - len(units):
                continue
            if broken(d, {q: kt[0] for q, kt in got.items()}) is not None:
                continue
            for q, kt in sorted(got.items()):
                add(d, q, kt[0], kt[1])
            continue
        if st != stamp[pkg]:
            continue
        pool = pools[pkg]
        def can(d):
            return (cls in pool[d] and deployments[d]["packages"][pkg] < v
                    and ok_with(d, pkg, v))

        order = [d for d in pool_order[pkg] if d in pool]
        members = [d for d in order if can(d) and pool[d][cls][0] > 0]
        if not members:
            ms = [d for d in order if can(d)]
            if ms:
                members = [max(ms, key=lambda d: pool[d][cls][0])]
        if members:
            for d in members:
                add(d, pkg, v, text)
                drop_dep(pkg, d)
                del pool[d]
            picked_cls.setdefault(pkg, {})[cls] = text
            picked_key[(pkg, cls)] = v
        else:
            picked_cls.setdefault(pkg, {})[cls] = text      # nobody can take it: skip class
            picked_key[(pkg, cls)] = v
        if pool:
            stamp[pkg] += 1
            b = best_for(pkg)
            if b is not None:
                heapq.heappush(heap, (-b[0][0], 1, pkg, "", stamp[pkg], b[1], b[2], b[0][1]))

    # rule 4: slots left over
    if len(units) < slots:
        for pkg in sorted(pools):
            pool = pools[pkg]
            for d in sorted(pool):
                opts = [(pool[d][c][0], picked_key[(pkg, c)], c) for c in pool[d]
                        if c in picked_cls.get(pkg, ())
                        and deployments[d]["packages"][pkg] < picked_key[(pkg, c)]
                        and ok_with(d, pkg, picked_key[(pkg, c)])]
                if opts:
                    net, k, cls = max(opts, key=lambda o: (o[0], o[1]))
                    add(d, pkg, k, picked_cls[pkg][cls])
    # exact fallback: any set of one deployment's upgrades that fits and closes an exposure
    if len(units) < slots and requires:
        assigned = {(d, p) for d, p, _ in chosen}
        order_g = sorted(ginfo)
        again = True
        passes = 0
        while again and len(units) < slots and passes < 2:
            passes += 1
            again = False
            for (dep_id, pkg) in order_g:
                if (dep_id, pkg) in assigned:
                    continue
                if dep_set.get(dep_id) and pkg in dep_set[dep_id]:
                    continue
                if nodes[0] > BUNDLE_NODES + FALLBACK_NODES:
                    break
                tg = closing_targets(dep_id, pkg, 99)
                got = find_set(dep_id, pkg, tg, slots - len(units), nodes[0] + 200)
                if got:
                    for q, kt in sorted(got.items()):
                        add(dep_id, q, kt[0], kt[1])
                        assigned.add((dep_id, q))
                    again = True
                    if len(units) >= slots:
                        break
        # (one or two passes are enough: each pass walks every group once)
    if PROACTIVE and picked_cls and not requires:
        assigned = {(d, p) for d, p, _ in chosen}
        for pkg in sorted(picked_cls):
            for cls in sorted(picked_cls[pkg]):
                v = picked_key[(pkg, cls)]
                if cover_of(pkg, v)[1]:
                    continue
                for d in sorted(deployments):
                    dep = deployments[d]
                    run = dep["packages"].get(pkg)
                    if (run is None or run >= v or d in frozen or (d, pkg) in assigned
                            or day % 7 not in dep["windows"]):
                        continue
                    assigned.add((d, pkg))
                    chosen.append((d, pkg, picked_cls[pkg][cls]))
    return chosen
