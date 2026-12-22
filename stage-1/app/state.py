"""The service's state and the one place that changes it.

Everything a request changes goes through State.apply(op). An op is a plain JSON-able dict that
holds every value already decided (a plan's upgrades included), so replaying the journal gives
the same state."""
import bisect

from . import validate as v
from .versions import fmt_version, in_ranges, parse_version

FORMAT = "exposure-state-1"
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))
ROLES = ("feed", "scanner", "ops")


def fix_by_day(opened_day, severity):
    """Spec section 9."""
    for floor, days in BANDS:
        if severity >= floor:
            return opened_day + days
    return opened_day + 180


class State:  # pylint: disable=too-many-instance-attributes,too-many-public-methods
    """All service state. Not thread safe: the service holds one lock around it."""

    def __init__(self):
        self.teams = {}            # team_id -> token
        self.roles = {}            # role -> token
        self.owner = {}            # token -> ("feed"|"scanner"|"ops", None) or ("team", id)
        self.seen = set()          # every token ever held
        self.deployments = {}      # id -> dict
        self.releases = {}         # package -> sorted list of version tuples
        self.release_log = []      # (package, version text, day) in arrival order
        self.advisories = {}       # id -> dict
        self.by_package = {}       # package -> [advisory ids]
        self.pkg_deps = {}         # package -> set of deployment ids running it
        self.exp = {}              # (deployment, advisory) -> dict
        self.dep_exp = {}          # deployment -> {advisory: dict}
        self.plans = {}            # day -> plan dict
        self.highest = 0
        self.idem = {}             # (role, key) -> (path, canonical body, status, response)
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
                "packages": [{"package": p, "version": fmt_version(running[p])}
                             for p in sorted(running)],
                "last_scan_day": dep["last_scan_day"]}

    @staticmethod
    def advisory_record(adv, **changes):
        """The advisory as the API shows it."""
        adv = dict(adv, **changes)
        return {"advisory_id": adv["advisory_id"], "package": adv["package"],
                "ranges": [dict(r) for r in adv["range_texts"]],
                "severity": adv["severity"], "likelihood": adv["likelihood"],
                "published_day": adv["published_day"], "exploited_day": adv["exploited_day"]}

    def exposure_record(self, key, exp):
        """One exposure as the API shows it."""
        adv = self.advisories[key[1]]
        return {"deployment_id": key[0], "advisory_id": key[1], "package": exp["package"],
                "version": fmt_version(exp["version"]), "opened_day": exp["opened_day"],
                "fix_by": exp["fix_by"], "exploited": adv["exploited_day"] is not None,
                "overdue": self.highest > exp["fix_by"]}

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

    # ---- changing ----------------------------------------------------------------------

    def apply(self, op):  # pylint: disable=too-many-branches
        """Carry out one decided op. Never fails for an op the service itself produced."""
        kind = op["t"]
        if "day" in op:
            self.highest = max(self.highest, op["day"])
        if kind == "release":
            version = parse_version(op["version"])
            bisect.insort(self.releases.setdefault(op["package"], []), version)
            self.release_log.append((op["package"], op["version"], op["day"]))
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
        elif kind == "token":
            self._token(op)
        elif kind == "plan":
            self.plans[op["day"]] = {"day": op["day"], "slots": op["slots"],
                                     "upgrades": [dict(u) for u in op["upgrades"]]}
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
        texts, pairs = op["ranges"], [(None if r["introduced"] is None
                                       else parse_version(r["introduced"]),
                                       None if r["fixed"] is None else parse_version(r["fixed"]))
                                      for r in op["ranges"]]
        adv = {"advisory_id": op["advisory_id"], "package": op["package"],
               "range_texts": texts, "ranges": pairs, "severity": op["severity"],
               "likelihood": op["likelihood"], "published_day": op["day"],
               "exploited_day": None}
        self.advisories[adv["advisory_id"]] = adv
        self.by_package.setdefault(adv["package"], []).append(adv["advisory_id"])
        for dep_id in self.pkg_deps.get(adv["package"], ()):
            running = self.deployments[dep_id]["packages"][adv["package"]]
            if in_ranges(running, pairs):
                self._open(dep_id, adv, running, op["day"])

    def _open(self, dep_id, adv, running, day):
        exp = {"package": adv["package"], "version": running, "opened_day": day,
               "fix_by": fix_by_day(day, adv["severity"])}
        self.exp[(dep_id, adv["advisory_id"])] = exp
        self.dep_exp.setdefault(dep_id, {})[adv["advisory_id"]] = exp
        self._sorted = None

    def _scan(self, op):
        dep_id = op["dep"]
        dep = self.deployments[dep_id]
        new = {p: parse_version(ver) for p, ver in op["packages"]}
        for package in dep["packages"]:
            if package not in new:
                self.pkg_deps[package].discard(dep_id)
        for package in new:
            self.pkg_deps.setdefault(package, set()).add(dep_id)
        dep["packages"], dep["last_scan_day"] = new, op["day"]
        holding = {}
        for package, running in new.items():
            for adv_id in self.by_package.get(package, ()):
                if in_ranges(running, self.advisories[adv_id]["ranges"]):
                    holding[adv_id] = running
        current = self.dep_exp.setdefault(dep_id, {})
        for adv_id in [a for a in current if a not in holding]:
            del current[adv_id]
            del self.exp[(dep_id, adv_id)]
            self._sorted = None
        for adv_id, running in holding.items():
            if adv_id in current:
                current[adv_id]["version"] = running
            else:
                self._open(dep_id, self.advisories[adv_id], running, op["day"])

    # ---- export and import -------------------------------------------------------------

    def export(self):
        """The whole state as one JSON-able document."""
        return {
            "format": FORMAT, "highest_day": self.highest,
            "teams": [{"team_id": t, "token": k} for t, k in self.teams.items()],
            "roles": dict(self.roles), "tokens_seen": sorted(self.seen),
            "deployments": [self.deployment_record(d) for d in self.deployments],
            "releases": [{"package": p, "version": t, "day": d}
                         for p, t, d in self.release_log],
            "advisories": [self.advisory_record(a) for a in self.advisories.values()],
            "exposures": [{"deployment_id": k[0], "advisory_id": k[1], "package": e["package"],
                           "version": fmt_version(e["version"]), "opened_day": e["opened_day"],
                           "fix_by": e["fix_by"]} for k, e in sorted(self.exp.items())],
            "plans": [self.plans[d] for d in sorted(self.plans)],
            "idempotency": [{"role": k[0], "key": k[1], "path": r[0], "body": r[1],
                             "status": r[2], "response": r[3]} for k, r in self.idem.items()],
        }

    @classmethod
    def from_export(cls, doc):
        """Rebuild a state from an export document. Raises ValueError if it is not one."""
        try:
            return cls._from_export(doc)
        except (KeyError, TypeError, AttributeError, IndexError, v.ApiError) as err:
            raise ValueError("not an export document: %r" % (err,)) from None

    @classmethod
    def _from_export(cls, doc):  # pylint: disable=too-many-locals,too-many-branches
        keys = ("format", "highest_day", "teams", "roles", "tokens_seen", "deployments",
                "releases", "advisories", "exposures", "plans", "idempotency")
        if not isinstance(doc, dict) or doc.get("format") != FORMAT or set(doc) != set(keys):
            raise ValueError("not an export document")
        for name in keys[2:]:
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
                v.obj(one, ("package", "version"))
                running[v.package_name(one["package"])] = v.version(one["version"])
            self.deployments[dep_id] = {
                "team_id": dep["team_id"], "criticality": v.criticality(dep["criticality"]),
                "windows": v.windows(dep["windows"]), "packages": running,
                "last_scan_day": last}
            for package in running:
                self.pkg_deps.setdefault(package, set()).add(dep_id)
        for rel in doc["releases"]:
            v.obj(rel, ("package", "version", "day"))
            self.apply({"t": "release", "package": v.package_name(rel["package"]),
                        "version": rel["version"], "day": v.day(rel["day"])})
        for adv in doc["advisories"]:
            v.obj(adv, ("advisory_id", "package", "ranges", "severity", "likelihood",
                        "published_day", "exploited_day"))
            texts, pairs = v.ranges(adv["ranges"])
            exploited = adv["exploited_day"]
            if exploited is not None:
                v.day(exploited)
            record = {"advisory_id": v.ident(adv["advisory_id"], "advisory_id"),
                      "package": v.package_name(adv["package"]), "range_texts": texts,
                      "ranges": pairs, "severity": v.integer(adv["severity"], "severity", 0, 100),
                      "likelihood": v.integer(adv["likelihood"], "likelihood", 0, 1000),
                      "published_day": v.day(adv["published_day"]), "exploited_day": exploited}
            if record["advisory_id"] in self.advisories:
                raise ValueError("duplicate advisory")
            self.advisories[record["advisory_id"]] = record
            self.by_package.setdefault(record["package"], []).append(record["advisory_id"])
        for one in doc["exposures"]:
            v.obj(one, ("deployment_id", "advisory_id", "package", "version", "opened_day",
                        "fix_by"))
            key = (one["deployment_id"], one["advisory_id"])
            adv = self.advisories[key[1]]
            if key[0] not in self.deployments or key in self.exp or adv["package"] != one["package"]:
                raise ValueError("bad exposure")
            exp = {"package": one["package"], "version": v.version(one["version"]),
                   "opened_day": v.day(one["opened_day"]), "fix_by": v.day(one["fix_by"])}
            self.exp[key] = exp
            self.dep_exp.setdefault(key[0], {})[key[1]] = exp
        for plan in doc["plans"]:
            v.obj(plan, ("day", "slots", "upgrades"))
            for up in plan["upgrades"]:
                v.obj(up, ("deployment_id", "package", "version"))
            self.plans[v.day(plan["day"])] = {"day": plan["day"], "slots": plan["slots"],
                                              "upgrades": [dict(u) for u in plan["upgrades"]]}
        seen_days = [r["day"] for r in doc["releases"]] + [a["published_day"] for a in doc["advisories"]] \
            + [p["day"] for p in doc["plans"]] + [d["last_scan_day"] for d in doc["deployments"]
                                                  if d["last_scan_day"] is not None]
        if highest < max(seen_days, default=0):
            raise ValueError("highest_day is below the data")
        for dep in self.deployments.values():
            for package, running in dep["packages"].items():
                if running not in self.releases.get(package, ()):
                    raise ValueError("a deployment runs an unreleased version")
        self.highest = highest
        for rec in doc["idempotency"]:
            v.obj(rec, ("role", "key", "path", "body", "status", "response"))
            if rec["role"] not in ROLES or not isinstance(rec["key"], str) \
                    or not isinstance(rec["path"], str) or not isinstance(rec["body"], str) \
                    or not v.is_int(rec["status"]):
                raise ValueError("bad idempotency record")
            self.idem[(rec["role"], rec["key"])] = (rec["path"], rec["body"], rec["status"],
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
