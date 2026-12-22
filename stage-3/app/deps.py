"""Requirements between packages of a deployment (stage 3, "Requirements" and "Plans")."""
from .versions import in_range


def set_valid(running, new, requires):
    """Whether, after a deployment's upgrades `new` ({pkg: key}) are carried out together on
    what it runs ({pkg: key}), every requirement of an upgraded package holds and so does every
    requirement on an upgraded package. `requires` is {pkg: {key: [(pkg, lo, hi)]}}. A
    requirement holds when the required package is run at a key inside its range."""
    after = dict(running)
    after.update(new)
    for pkg in new:
        for need, lo, hi in requires.get(pkg, {}).get(after[pkg], ()):
            if need not in after or not in_range(after[need], (lo, hi)):
                return False
    for pkg, key in after.items():
        for need, lo, hi in requires.get(pkg, {}).get(key, ()):
            if need in new and not in_range(after[need], (lo, hi)):
                return False
    return True


def graph(packages, rel_req):
    """(reverse edges, required set) of what a deployment runs: `packages` is
    {pkg: (key, text)}; an edge P -> Q when P's release lists Q and Q is run."""
    reverse, required = {}, set()
    for pkg, (key, _) in packages.items():
        for need, _, _ in rel_req.get(pkg, {}).get(key, ()):
            if need in packages and need != pkg:
                reverse.setdefault(need, []).append(pkg)
                required.add(need)
    return reverse, required


def via(packages, rel_req, target, cached=None):
    """Names of the top-level packages that reach `target`, in package order."""
    reverse, required = cached or graph(packages, rel_req)
    seen, todo = {target}, [target]
    while todo:
        for parent in reverse.get(todo.pop(), ()):
            if parent not in seen:
                seen.add(parent)
                todo.append(parent)
    return [p[1] for p in sorted(seen) if p not in required]
