"""The service's state and the one place that changes it.

Everything a request changes goes through State.apply(op). An op is a plain JSON-able dict that
holds every value already decided (a plan's upgrades included), so replaying the journal gives
the same state. A package is the pair (ecosystem, name); a version is kept as its sort key (to
compare) and as the text it was written with (to show)."""
import bisect

from . import validate as v
from . import deps
from .versions import in_ranges, sortkey

FORMAT = "exposure-state-3"
FORMAT_2 = "exposure-state-2"
FORMAT_1 = "exposure-state-1"
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))
ROLES = ("feed", "scanner", "ops")
KEYS_1 = ("format", "highest_day", "teams", "roles", "tokens_seen", "deployments", "releases",
          "advisories", "exposures", "plans", "idempotency")
KEYS_2 = KEYS_1 + ("yanks", "freezes")
KEYS_3 = KEYS_2 + ("floor", "history")


def fix_by_day(opened_day, severity):
    """Spec section 9."""
    for floor, days in BANDS:
        if severity >= floor:
            return opened_day + days
    return opened_day + 180


def scope_of(who):
    """The idempotency scope of a caller: its role, or its team."""
    return "team:" + who[1] if who[0] == "team" else who[0]


class State:  # pylint: disable=too-many-instance-attributes,too-many-public-methods
    """All service state. Not thread safe: the service holds one lock around it."""

    def __init__(self):
        self.teams = {}            # team_id -> token
        self.roles = {}            # role -> token
        self.owner = {}            # token -> ("feed"|"scanner"|"ops", None) or ("team", id)
        self.seen = set()          # every token ever held
        self.deployments = {}      # id -> dict; packages: {(eco, name): (key, text)}
        self.rel_keys = {}         # (eco, name) -> ascending list of version keys
        self.rel_text = {}         # (eco, name) -> {key: text as released}
        self.release_log = []      # (eco, name, text, day, requires texts) in arrival order
        self.rel_req = {}          # (eco, name) -> {key: [((eco, name), lo, hi)]}
        self.scan_hist = {}        # deployment id -> [(day, {pkg: (key, text)})]
        self.setting_hist = {}     # deployment id -> [(day, criticality, windows)]
        self.closed_exp = []       # (key, exposure record) of exposures that closed
        self.floor = 0             # as_of below this is unknown (after an import)
        self.yanked = set()        # ((eco, name), key)
        self.yank_log = []         # (eco, name, text, day)
        self.freezes = {}          # deployment id -> [(from, until)]
        self.freeze_log = []       # (deployment id, from, until, day)
        self.advisories = {}       # id -> dict
        self.by_package = {}       # (eco, name) -> [advisory ids]
        self.pkg_deps = {}         # (eco, name) -> set of deployment ids running it
        self.exp = {}              # (deployment, advisory) -> dict
        self.dep_exp = {}          # deployment -> {advisory: dict}
        self.plans = {}            # day -> plan dict
        self.highest = 0
        self.idem = {}             # (scope, key) -> (path, canonical body, status, response)
        self._sorted = None

    # ---- construction ------------------------------------------------------------------

    @classmethod
    def from_reset(cls, body):
        """A fresh state from a validated reset body (see validate_reset)."""
        self = cls()
        for team in body["teams"]:
            self.teams[team["team_id"]] = team["token"]
        for role in ROLES:
            self.roles[role] = body[role + "_token"]
        for dep in body["deployments"]:
            self.deployments[dep["deployment_id"]] = {
                "team_id": dep["team_id"], "criticality": dep["criticality"],
                "windows": list(dep["windows"]), "packages": {}, "last_scan_day": None}
            self.setting_hist[dep["deployment_id"]] = [(0, dep["criticality"], list(dep["windows"]))]
        self._index_tokens()
        self.seen = set(self.owner)
        return self

    def _index_tokens(self):
        self.owner = {}
        for team_id, token in self.teams.items():
            self.owner[token] = ("team", team_id)
        for role, token in self.roles.items():
            self.owner[token] = (role, None)

    # ---- reading -----------------------------------------------------------------------

    def deployment_record(self, dep_id, packages=None, **changes):
        """The deployment as the API shows it, with optional replaced fields."""
        dep = dict(self.deployments[dep_id], **changes)
        running = dep["packages"] if packages is None else packages
        return {"deployment_id": dep_id, "team_id": dep["team_id"],
                "criticality": dep["criticality"], "windows": list(dep["windows"]),
                "packages": [{"ecosystem": p[0], "package": p[1], "version": running[p][1]}
                             for p in sorted(running)],
                "last_scan_day": dep["last_scan_day"]}

    @staticmethod
    def advisory_record(adv, **changes):
        """The advisory as the API shows it."""
        adv = dict(adv, **changes)
        return {"advisory_id": adv["advisory_id"], "ecosystem": adv["key"][0],
                "package": adv["key"][1], "ranges": [dict(r) for r in adv["range_texts"]],
                "severity": adv["severity"], "likelihood": adv["likelihood"],
                "published_day": adv["published_day"], "exploited_day": adv["exploited_day"]}

    def packages_at(self, dep_id, day):
        """What the deployment ran at the end of `day`: the latest scan up to then."""
        found = None
        for when, packages in self.scan_hist.get(dep_id, ()):
            if when <= day:
                found = (when, packages)
        return found

    def setting_at(self, dep_id, day):
        """(criticality, windows) of the deployment at the end of `day`."""
        found = None
        for when, crit, windows in self.setting_hist[dep_id]:
            if when <= day:
                found = (crit, windows)
        return found

    def exposure_record(self, key, exp, as_of=None, cache=None):
        """One exposure as the API shows it, now or as it stood at the end of day `as_of`."""
        adv = self.advisories[key[1]]
        day = self.highest if as_of is None else as_of
        if as_of is None:
            text, packages = exp["version"], self.deployments[key[0]]["packages"]
        else:
            text = [t for d, t in exp["vers"] if d <= as_of][-1]
            scan = self.packages_at(key[0], as_of)
            packages = scan[1] if scan else {}
        cache = {} if cache is None else cache
        token = (key[0], as_of)
        if token not in cache:
            cache[token] = deps.graph(packages, self.rel_req)
        exploited = adv["exploited_day"] is not None and (as_of is None or adv["exploited_day"] <= as_of)
        return {"deployment_id": key[0], "advisory_id": key[1], "ecosystem": exp["package"][0],
                "package": exp["package"][1], "version": text,
                "opened_day": exp["opened_day"], "fix_by": exp["fix_by"],
                "exploited": exploited, "overdue": day > exp["fix_by"],
                "via": deps.via(packages, self.rel_req, exp["package"], cache[token])}

    def open_at(self, as_of):
        """[(key, record)] of the exposures open at the end of day `as_of`, unsorted."""
        found = [(k, e) for k, e in self.exp.items() if e["opened_day"] <= as_of]
        found += [(k, e) for k, e in self.closed_exp
                  if e["opened_day"] <= as_of < e["closed"]]
        return found

    def summary_at(self, as_of):
        """The summary as the fleet stood at the end of day `as_of`."""
        overdue = exploited = risk = count = 0
        for key, exp in self.open_at(as_of):
            adv = self.advisories[key[1]]
            is_exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= as_of
            late = as_of > exp["fix_by"]
            crit = self.setting_at(key[0], as_of)[0]
            count += 1
            overdue += late
            exploited += is_exploited
            risk += crit * adv["severity"] * (10 if is_exploited else 1) * (5 if late else 1)
        return {"day": as_of, "open_exposures": count, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}

    def sorted_keys(self):
        """All open exposure keys in (deployment_id, advisory_id) order."""
        if self._sorted is None:
            self._sorted = sorted(self.exp)
        return self._sorted

    def weight(self, key, exp, day):
        """Spec section 11."""
        adv = self.advisories[key[1]]
        exploited = adv["exploited_day"] is not None and adv["exploited_day"] <= day
        return (self.deployments[key[0]]["criticality"] * adv["severity"]
                * (10 if exploited else 1) * (5 if day > exp["fix_by"] else 1))

    def summary(self):
        """Spec section 11."""
        day = self.highest
        overdue = exploited = risk = 0
        for key, exp in self.exp.items():
            overdue += day > exp["fix_by"]
            exploited += self.advisories[key[1]]["exploited_day"] is not None
            risk += self.weight(key, exp, day)
        return {"day": day, "open_exposures": len(self.exp), "overdue": overdue,
                "exploited_open": exploited, "risk": risk}

    def frozen_on(self, day):
        """The deployments frozen on `day`."""
        return frozenset(d for d, spans in self.freezes.items()
                         if any(a <= day <= b for a, b in spans))

    def released(self, pkg, key):
        """Whether the version with this key of the package was released."""
        return key in self.rel_text.get(pkg, ())

    # ---- changing ----------------------------------------------------------------------

    def apply(self, op):  # pylint: disable=too-many-branches
        """Carry out one decided op. Never fails for an op the service itself produced."""
        kind = op["t"]
        if "day" in op:
            self.highest = max(self.highest, op["day"])
        if kind == "release":
            eco, name = op.get("ecosystem", "plain"), op["package"]
            key = sortkey(eco, op["version"])
            pkg = (eco, name)
            bisect.insort(self.rel_keys.setdefault(pkg, []), key)
            self.rel_text.setdefault(pkg, {})[key] = op["version"]
            texts = op.get("requires", [])
            self.release_log.append((eco, name, op["version"], op["day"], texts))
            if texts:
                self.rel_req.setdefault(pkg, {})[key] = [
                    ((eco, r["package"]),
                     None if r["range"]["introduced"] is None else sortkey(eco, r["range"]["introduced"]),
                     None if r["range"]["fixed"] is None else sortkey(eco, r["range"]["fixed"]))
                    for r in texts]
        elif kind == "yank":
            eco, name = op.get("ecosystem", "plain"), op["package"]
            self.yanked.add(((eco, name), sortkey(eco, op["version"])))
            self.yank_log.append((eco, name, op["version"], op["day"]))
        elif kind == "freeze":
            self.freezes.setdefault(op["deployment_id"], []).append((op["from"], op["until"]))
            self.freeze_log.append((op["deployment_id"], op["from"], op["until"], op["day"]))
        elif kind == "advisory":
            self._advise(op)
        elif kind == "exploit":
            self.advisories[op["id"]]["exploited_day"] = op["day"]
        elif kind == "scan":
            self._scan(op)
        elif kind == "change":
            dep = self.deployments[op["dep"]]
            if "criticality" in op:
                dep["criticality"] = op["criticality"]
            if "windows" in op:
                dep["windows"] = list(op["windows"])
            self.setting_hist[op["dep"]].append((op["day"], dep["criticality"], list(dep["windows"])))
        elif kind == "token":
            self._token(op)
        elif kind == "plan":
            self.plans[op["day"]] = {
                "day": op["day"], "slots": op["slots"],
                "upgrades": [dict(u, ecosystem=u.get("ecosystem", "plain")) for u in op["upgrades"]]}
        else:
            raise ValueError("unknown op %r" % kind)

    def _token(self, op):
        if op["role"] is not None:
            self.roles[op["role"]] = op["token"]
        else:
            self.teams[op["team_id"]] = op["token"]
        self.seen.add(op["token"])
        self._index_tokens()

    def _advise(self, op):
        eco = op.get("ecosystem", "plain")
        pairs = [(None if r["introduced"] is None else sortkey(eco, r["introduced"]),
                  None if r["fixed"] is None else sortkey(eco, r["fixed"]))
                 for r in op["ranges"]]
        adv = {"advisory_id": op["advisory_id"], "key": (eco, op["package"]),
               "range_texts": op["ranges"], "ranges": pairs, "severity": op["severity"],
               "likelihood": op["likelihood"], "published_day": op["day"],
               "exploited_day": None}
        self.advisories[adv["advisory_id"]] = adv
        self.by_package.setdefault(adv["key"], []).append(adv["advisory_id"])
        for dep_id in self.pkg_deps.get(adv["key"], ()):
            key, text = self.deployments[dep_id]["packages"][adv["key"]]
            if in_ranges(key, pairs):
                self._open(dep_id, adv, text, op["day"])

    def _open(self, dep_id, adv, text, day):
        exp = {"package": adv["key"], "version": text, "opened_day": day,
               "fix_by": fix_by_day(day, adv["severity"]), "closed": None,
               "vers": [(day, text)]}
        self.exp[(dep_id, adv["advisory_id"])] = exp
        self.dep_exp.setdefault(dep_id, {})[adv["advisory_id"]] = exp
        self._sorted = None

    def _scan(self, op):
        dep_id = op["dep"]
        dep = self.deployments[dep_id]
        new = {}
        for one in op["packages"]:
            eco, name, text = one if len(one) == 3 else ("plain",) + tuple(one)
            new[(eco, name)] = (sortkey(eco, text), text)
        for pkg in dep["packages"]:
            if pkg not in new:
                self.pkg_deps[pkg].discard(dep_id)
        for pkg in new:
            self.pkg_deps.setdefault(pkg, set()).add(dep_id)
        dep["packages"], dep["last_scan_day"] = new, op["day"]
        self.scan_hist.setdefault(dep_id, []).append((op["day"], dict(new)))
        holding = {}
        for pkg, (key, text) in new.items():
            for adv_id in self.by_package.get(pkg, ()):
                if in_ranges(key, self.advisories[adv_id]["ranges"]):
                    holding[adv_id] = text
        current = self.dep_exp.setdefault(dep_id, {})
        for adv_id in [a for a in current if a not in holding]:
            gone = current.pop(adv_id)
            gone["closed"] = op["day"]
            self.closed_exp.append(((dep_id, adv_id), gone))
            del self.exp[(dep_id, adv_id)]
            self._sorted = None
        for adv_id, text in holding.items():
            if adv_id in current:
                if current[adv_id]["version"] != text:
                    current[adv_id]["vers"].append((op["day"], text))
                current[adv_id]["version"] = text
            else:
                self._open(dep_id, self.advisories[adv_id], text, op["day"])

    # ---- export and import -------------------------------------------------------------

    def export(self):
        """The whole state as one JSON-able document."""
        return {
            "format": FORMAT, "highest_day": self.highest,
            "teams": [{"team_id": t, "token": k} for t, k in self.teams.items()],
            "roles": dict(self.roles), "tokens_seen": sorted(self.seen),
            "deployments": [self.deployment_record(d) for d in self.deployments],
            "releases": [{"ecosystem": e, "package": p, "version": t, "day": d, "requires": r}
                         for e, p, t, d, r in self.release_log],
            "yanks": [{"ecosystem": e, "package": p, "version": t, "day": d}
                      for e, p, t, d in self.yank_log],
            "freezes": [{"deployment_id": d, "from": a, "until": b, "day": n}
                        for d, a, b, n in self.freeze_log],
            "advisories": [self.advisory_record(a) for a in self.advisories.values()],
            "exposures": [{"deployment_id": k[0], "advisory_id": k[1], "ecosystem": e["package"][0],
                           "package": e["package"][1], "version": e["version"],
                           "opened_day": e["opened_day"], "fix_by": e["fix_by"],
                           "vers": [list(x) for x in e["vers"]]}
                          for k, e in sorted(self.exp.items())],
            "plans": [self.plans[d] for d in sorted(self.plans)],
            "idempotency": [{"role": k[0], "key": k[1], "path": r[0], "body": r[1],
                             "status": r[2], "response": r[3]} for k, r in self.idem.items()],
            "floor": self.floor,
            "history": {
                "scans": {d: [[day, [[p[0], p[1], t] for p, (_, t) in sorted(pk.items())]]
                              for day, pk in h] for d, h in self.scan_hist.items()},
                "settings": {d: [[day, c, list(w)] for day, c, w in h]
                             for d, h in self.setting_hist.items()},
                "closed": [{"deployment_id": k[0], "advisory_id": k[1],
                            "ecosystem": e["package"][0], "package": e["package"][1],
                            "opened_day": e["opened_day"], "fix_by": e["fix_by"],
                            "closed_day": e["closed"], "vers": [list(x) for x in e["vers"]]}
                           for k, e in self.closed_exp]},
        }

    @classmethod
    def from_export(cls, doc):
        """Rebuild a state from an export document of this stage or of stage 1. Raises
        ValueError if it is not one."""
        try:
            return cls._from_export(cls._upgrade(doc))
        except (KeyError, TypeError, AttributeError, IndexError, v.ApiError) as err:
            raise ValueError("not an export document: %r" % (err,)) from None

    @staticmethod
    def _upgrade(doc):
        """An older document as a stage-3 one: stage 1's packages are all `plain`, stage 2's
        releases require nothing and its history is unknown before its highest day."""
        if not isinstance(doc, dict):
            raise ValueError("not an export document")
        if doc.get("format") == FORMAT_1:
            if set(doc) != set(KEYS_1):
                raise ValueError("not an export document")
            for name in KEYS_1[2:]:
                if not isinstance(doc[name], dict if name == "roles" else list):
                    raise ValueError("%s has the wrong type" % name)
            plain = {"ecosystem": "plain"}
            out = dict(doc, format=FORMAT_2, yanks=[], freezes=[])
            for name in ("releases", "advisories", "exposures"):
                out[name] = [dict(one, **plain) for one in doc[name]]
            out["deployments"] = [dict(d, packages=[dict(p, **plain) for p in d["packages"]])
                                  for d in doc["deployments"]]
            out["plans"] = [dict(p, upgrades=[dict(u, **plain) for u in p["upgrades"]])
                            for p in doc["plans"]]
            doc = out
        if doc.get("format") == FORMAT_2:
            if set(doc) != set(KEYS_2):
                raise ValueError("not an export document")
            for name in KEYS_2[2:]:
                if not isinstance(doc[name], dict if name == "roles" else list):
                    raise ValueError("%s has the wrong type" % name)
            return dict(doc, format=FORMAT, floor=doc["highest_day"], history=None,
                        releases=[dict(r, requires=[]) for r in doc["releases"]],
                        exposures=[dict(e, vers=[[e["opened_day"], e["version"]]])
                                   for e in doc["exposures"]])
        return doc

    def _history(self, hist):
        """Scan, setting and closed-exposure history from a document, or its default."""
        if hist is None:
            for dep_id, dep in self.deployments.items():
                if dep["packages"] or dep["last_scan_day"] is not None:
                    self.scan_hist[dep_id] = [(dep["last_scan_day"] or 0, dict(dep["packages"]))]
                self.setting_hist[dep_id] = [(0, dep["criticality"], list(dep["windows"]))]
            return
        v.obj(hist, ("scans", "settings", "closed"))
        for dep_id, rows in hist["scans"].items():
            if dep_id not in self.deployments:
                raise ValueError("history of an unknown deployment")
            made = []
            for day, packages in rows:
                found = {}
                for eco, name, text in packages:
                    found[(v.ecosystem(eco), v.package_name(name))] = (v.version(text, eco), text)
                made.append((v.day(day), found))
            self.scan_hist[dep_id] = made
        for dep_id in self.deployments:
            rows = hist["settings"][dep_id]
            self.setting_hist[dep_id] = [(v.day(d), v.criticality(c), v.windows(w))
                                         for d, c, w in rows]
            if not rows:
                raise ValueError("a deployment without settings")
        for one in hist["closed"]:
            v.obj(one, ("deployment_id", "advisory_id", "ecosystem", "package", "opened_day",
                        "fix_by", "closed_day", "vers"))
            self.closed_exp.append(((one["deployment_id"], one["advisory_id"]), {
                "package": (v.ecosystem(one["ecosystem"]), one["package"]), "version": None,
                "opened_day": v.day(one["opened_day"]), "fix_by": v.day(one["fix_by"]),
                "closed": v.day(one["closed_day"]), "vers": [(v.day(d), t) for d, t in one["vers"]]}))
            if one["deployment_id"] not in self.deployments or one["advisory_id"] not in self.advisories:
                raise ValueError("a closed exposure of an unknown deployment or advisory")

    @classmethod
    def _from_export(cls, doc):  # pylint: disable=too-many-locals,too-many-branches,too-many-statements
        if doc.get("format") != FORMAT or set(doc) != set(KEYS_3):
            raise ValueError("not an export document")
        if not isinstance(doc["history"], (dict, type(None))):
            raise ValueError("history has the wrong type")
        for name in KEYS_2[2:]:
            if not isinstance(doc[name], dict if name == "roles" else list):
                raise ValueError("%s has the wrong type" % name)
        self = cls()
        highest = v.day(doc["highest_day"])
        for team in doc["teams"]:
            v.obj(team, ("team_id", "token"))
            self.teams[v.ident(team["team_id"], "team_id")] = v.token_text(team["token"])
        v.obj(doc["roles"], ROLES)
        for role in ROLES:
            self.roles[role] = v.token_text(doc["roles"][role])
        self._index_tokens()
        if len(self.owner) != len(self.teams) + len(ROLES):
            raise ValueError("tokens are not unique")
        self.seen = {v.token_text(t) for t in doc["tokens_seen"]}
        if not set(self.owner) <= self.seen:
            raise ValueError("a held token was never seen")
        for rel in doc["releases"]:
            v.obj(rel, ("ecosystem", "package", "version", "day", "requires"))
            eco, name = v.ecosystem(rel["ecosystem"]), v.package_name(rel["package"])
            requires_texts, _ = v.requires(rel["requires"], eco, name)
            key = v.version(rel["version"], eco)
            if key in self.rel_text.get((eco, name), ()):
                raise ValueError("a version released twice")
            self.apply({"t": "release", "ecosystem": eco, "package": name,
                        "version": rel["version"], "day": v.day(rel["day"]),
                        "requires": requires_texts})
        for one in doc["yanks"]:
            v.obj(one, ("ecosystem", "package", "version", "day"))
            eco, name = v.ecosystem(one["ecosystem"]), v.package_name(one["package"])
            key = v.version(one["version"], eco)
            if self.rel_text.get((eco, name), {}).get(key) != one["version"] \
                    or ((eco, name), key) in self.yanked:
                raise ValueError("a yank of an unreleased or yanked version")
            self.apply({"t": "yank", "ecosystem": eco, "package": name,
                        "version": one["version"], "day": v.day(one["day"])})
        for dep in doc["deployments"]:
            v.obj(dep, ("deployment_id", "team_id", "criticality", "windows", "packages",
                        "last_scan_day"))
            dep_id = v.ident(dep["deployment_id"], "deployment_id")
            if dep_id in self.deployments or dep["team_id"] not in self.teams:
                raise ValueError("bad deployment")
            last = dep["last_scan_day"]
            if last is not None:
                v.day(last)
            running = {}
            for one in dep["packages"]:
                v.obj(one, ("ecosystem", "package", "version"))
                eco, name = v.ecosystem(one["ecosystem"]), v.package_name(one["package"])
                key = v.version(one["version"], eco)
                if not self.released((eco, name), key) or (eco, name) in running:
                    raise ValueError("a deployment runs an unreleased version")
                running[(eco, name)] = (key, one["version"])
            self.deployments[dep_id] = {
                "team_id": dep["team_id"], "criticality": v.criticality(dep["criticality"]),
                "windows": v.windows(dep["windows"]), "packages": running,
                "last_scan_day": last}
            for pkg in running:
                self.pkg_deps.setdefault(pkg, set()).add(dep_id)
        for adv in doc["advisories"]:
            v.obj(adv, ("advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood",
                        "published_day", "exploited_day"))
            eco = v.ecosystem(adv["ecosystem"])
            texts, pairs = v.ranges(adv["ranges"], eco)
            exploited = adv["exploited_day"]
            if exploited is not None:
                v.day(exploited)
            record = {"advisory_id": v.ident(adv["advisory_id"], "advisory_id"),
                      "key": (eco, v.package_name(adv["package"])), "range_texts": texts,
                      "ranges": pairs, "severity": v.integer(adv["severity"], "severity", 0, 100),
                      "likelihood": v.integer(adv["likelihood"], "likelihood", 0, 1000),
                      "published_day": v.day(adv["published_day"]), "exploited_day": exploited}
            if record["advisory_id"] in self.advisories:
                raise ValueError("duplicate advisory")
            self.advisories[record["advisory_id"]] = record
            self.by_package.setdefault(record["key"], []).append(record["advisory_id"])
        for one in doc["exposures"]:
            v.obj(one, ("deployment_id", "advisory_id", "ecosystem", "package", "version",
                        "opened_day", "fix_by", "vers"))
            key = (one["deployment_id"], one["advisory_id"])
            adv = self.advisories[key[1]]
            pkg = (v.ecosystem(one["ecosystem"]), one["package"])
            if key[0] not in self.deployments or key in self.exp or adv["key"] != pkg \
                    or pkg not in self.deployments[key[0]]["packages"] \
                    or self.deployments[key[0]]["packages"][pkg][1] != one["version"]:
                raise ValueError("bad exposure")
            exp = {"package": pkg, "version": one["version"], "closed": None,
                   "opened_day": v.day(one["opened_day"]), "fix_by": v.day(one["fix_by"]),
                   "vers": [(v.day(d), t) for d, t in one["vers"]]}
            if not exp["vers"] or exp["vers"][-1][1] != one["version"]:
                raise ValueError("bad exposure history")
            self.exp[key] = exp
            self.dep_exp.setdefault(key[0], {})[key[1]] = exp
        for plan in doc["plans"]:
            v.obj(plan, ("day", "slots", "upgrades"))
            for up in plan["upgrades"]:
                v.obj(up, ("deployment_id", "ecosystem", "package", "version"))
            self.plans[v.day(plan["day"])] = {"day": plan["day"], "slots": plan["slots"],
                                              "upgrades": [dict(u) for u in plan["upgrades"]]}
        for one in doc["freezes"]:
            v.obj(one, ("deployment_id", "from", "until", "day"))
            if one["deployment_id"] not in self.deployments:
                raise ValueError("a freeze of an unknown deployment")
            if not 0 <= v.day(one["day"]) <= one["from"] <= one["until"] \
                    or not v.is_int(one["from"]) or not v.is_int(one["until"]):
                raise ValueError("bad freeze")
            self.apply(dict(one, t="freeze", deployment_id=one["deployment_id"]))
            self.freezes[one["deployment_id"]][-1] = (one["from"], one["until"])
        seen_days = [r[3] for r in self.release_log] + [y[3] for y in self.yank_log] \
            + [f[3] for f in self.freeze_log] + [a["published_day"] for a in self.advisories.values()] \
            + [p["day"] for p in self.plans.values()] \
            + [d["last_scan_day"] for d in self.deployments.values()
               if d["last_scan_day"] is not None]
        if highest < max(seen_days, default=0):
            raise ValueError("highest_day is below the data")
        self.highest = highest
        self.floor = v.day(doc["floor"])
        if self.floor > highest:
            raise ValueError("floor above highest_day")
        self._history(doc["history"])
        for rec in doc["idempotency"]:
            v.obj(rec, ("role", "key", "path", "body", "status", "response"))
            scope = rec["role"]
            if not isinstance(scope, str) or not (
                    scope in ROLES or (scope.startswith("team:") and scope[5:] in self.teams)) \
                    or not isinstance(rec["key"], str) or not isinstance(rec["path"], str) \
                    or not isinstance(rec["body"], str) or not v.is_int(rec["status"]):
                raise ValueError("bad idempotency record")
            self.idem[(scope, rec["key"])] = (rec["path"], rec["body"], rec["status"],
                                              rec["response"])
        return self


def validate_reset(body):  # pylint: disable=too-many-branches
    """A reset body (spec section 4); returns it. Raises ApiError 422."""
    v.obj(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
        v.bad("teams and deployments must be lists")
    tokens, team_ids = set(), set()
    for team in body["teams"]:
        v.obj(team, ("team_id", "token"))
        if v.ident(team["team_id"], "team_id") in team_ids:
            v.bad("duplicate team_id")
        team_ids.add(team["team_id"])
        tokens.add(v.token_text(team["token"]))
    for role in ROLES:
        tokens.add(v.token_text(body[role + "_token"]))
    if len(tokens) != len(body["teams"]) + len(ROLES):
        v.bad("tokens must be unique")
    seen = set()
    for dep in body["deployments"]:
        v.obj(dep, ("deployment_id", "team_id", "criticality", "windows"))
        if v.ident(dep["deployment_id"], "deployment_id") in seen:
            v.bad("duplicate deployment_id")
        seen.add(dep["deployment_id"])
        if dep["team_id"] not in team_ids:
            v.bad("deployment names an unlisted team")
        v.criticality(dep["criticality"])
        v.windows(dep["windows"])
    return body
