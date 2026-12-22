"""The starting policy of the specification (stage 1 section 14, as stage 2 words it), used when
planner.py does not offer the stage-2 interface. Pure, deterministic, no I/O.

choose_upgrades(day, slots, deployments, releases, advisories, open_exposures, frozen)
  -> [(deployment_id, (ecosystem, package), version_text)]

A package is (ecosystem, name); versions are compared through opaque sort keys; `releases` is
{package: ascending [(key, text)]} without yanked releases."""
from .versions import in_ranges

BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


def _fix_by(opened, severity):
    for floor, days in BANDS:
        if severity >= floor:
            return opened + days
    return opened + 180


def choose_upgrades(day, slots, deployments, releases, advisories, open_exposures,
                    frozen=frozenset()):  # pylint: disable=too-many-locals
    """Rank open exposures by weight, then take the oldest closing version that fits."""
    rows = []
    for (dep_id, adv_id), opened in open_exposures.items():
        dep = deployments[dep_id]
        if dep_id in frozen or day % 7 not in dep["windows"]:
            continue
        adv = advisories[adv_id]
        pkg = adv["key"]
        running = dep["packages"].get(pkg)
        if running is None:
            continue
        closers = [(k, t) for k, t in releases.get(pkg, ())
                   if k > running and not in_ranges(k, adv["ranges"])]
        if not closers:
            continue
        exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= day
        weight = (dep["criticality"] * adv["severity"] * (10 if exploited else 1)
                  * (5 if day > _fix_by(opened, adv["severity"]) else 1))
        rows.append((-weight, dep_id, adv_id, pkg, closers))
    rows.sort(key=lambda r: r[:3])
    chosen, shared, cost = {}, set(), 0
    for _, dep_id, _, pkg, closers in rows:
        if (dep_id, pkg) in chosen:
            continue
        for key, text in closers:
            price = 0 if pkg[0] != "plain" and (pkg, key) in shared else 1
            if cost + price <= slots:
                chosen[(dep_id, pkg)] = text
                shared.add((pkg, key))
                cost += price
                break
    return [(d, p, t) for (d, p), t in chosen.items()]
