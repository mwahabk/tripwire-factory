"""Routing, authorisation, the order of checks (spec section 4) and idempotency (section 12).

`Service.handle` is the only entry point of the HTTP layer. One lock covers a whole request, so
requests are applied one after another; a journal record is durable before the response."""
import bisect
import inspect
import json
import os
import re
import threading
import urllib.parse

from . import baseline_planner
from . import deps
from . import validate as v
from .journal import Journal
from .state import State, scope_of, validate_reset
from .versions import ECOSYSTEMS, sortkey

try:
    from . import planner
    _PARAMS = inspect.signature(planner.choose_upgrades).parameters
    if "frozen" not in _PARAMS:          # a stage-1 planner: not the stage-2 interface
        raise ImportError("planner.py is not the stage-2 planner")
except ImportError:
    planner, _PARAMS = baseline_planner, inspect.signature(
        baseline_planner.choose_upgrades).parameters

try:
    from .dashboard import DASHBOARD_HTML
except ImportError:
    DASHBOARD_HTML = "<!doctype html><title>Exposure</title><h1>Exposure dashboard</h1>"

MAX_BODY = 64 * 1024 * 1024
COMPACT_AFTER = 100000

# (method, path pattern, handler name, callers that may call it; None = nobody is checked)
ROUTES = [
    ("GET", r"/health", "health", None),
    ("GET", r"/dashboard", "dashboard", None),
    ("POST", r"/_test/reset", "reset", None),
    ("GET", r"/_test/export", "export", None),
    ("POST", r"/_test/import", "import_state", None),
    ("POST", r"/tokens", "tokens", ("ops",)),
    ("POST", r"/releases", "releases", ("feed",)),
    ("POST", r"/yanks", "yanks", ("feed",)),
    ("POST", r"/freezes", "freezes", ("ops", "team")),
    ("POST", r"/advisories", "advisories", ("feed",)),
    ("POST", r"/advisories/([^/]+)/exploited", "exploited", ("feed",)),
    ("GET", r"/advisories/([^/]+)", "get_advisory", ("ops",)),
    ("POST", r"/deployments/([^/]+)/scans", "scans", ("scanner",)),
    ("POST", r"/deployments/([^/]+)/changes", "changes", ("ops",)),
    ("GET", r"/deployments/([^/]+)", "get_deployment", ("ops", "team")),
    ("GET", r"/exposures", "exposures", ("ops", "team")),
    ("POST", r"/plans", "plans", ("ops",)),
    ("GET", r"/summary", "summary", ("ops",)),
]
ROUTES = [(m, re.compile(p), h, c) for m, p, h, c in ROUTES]
LIMIT = re.compile(r"[0-9]{1,9}")
ASOF = re.compile(r"[0-9]{1,18}")
AFTER = re.compile(r"([A-Za-z0-9_.:-]{1,64})/([A-Za-z0-9_.:-]{1,64})")


class Page:  # pylint: disable=too-few-public-methods
    """An HTML response body."""

    def __init__(self, html):
        self.html = html


def error(status, code, message):
    """An error response body."""
    return {"error": {"code": code, "message": message}}, status


def canon(value):
    """A canonical text of a JSON value, for comparing bodies."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def read_json(raw):
    """The request body as an object."""
    def refuse(_):
        raise ValueError("not a JSON number")
    try:
        body = json.loads(raw.decode("utf-8"), parse_constant=refuse)
    except (ValueError, RecursionError):
        v.bad("the body is not valid JSON")
    if not isinstance(body, dict):
        v.bad("the body must be an object")
    return body


class Service:  # pylint: disable=too-many-public-methods
    """The whole service behind one lock."""

    def __init__(self, data_dir):
        os.makedirs(data_dir, exist_ok=True)
        self.lock = threading.Lock()
        self.journal = Journal(os.path.join(data_dir, "journal.jsonl"))
        self.state = State()

    # ---- start and replay --------------------------------------------------------------

    def start(self):
        """Replay the journal; compact it when long."""
        records = self.journal.load()
        for rec in records:
            op = rec.get("op")
            if op is not None:
                if op["t"] == "reset":
                    self.state = State.from_reset(op["body"])
                elif op["t"] == "import":
                    self.state = State.from_export(op["doc"])
                else:
                    self.state.apply(op)
            idem = rec.get("idem")
            if idem:
                scope, key, path, body, status, resp = idem
                self.state.idem[(scope, key)] = (path, body, status, resp)
        self.journal.open()
        if len(records) > COMPACT_AFTER:
            self.journal.replace_with({"op": {"t": "import", "doc": self.state.export()}})

    # ---- entry point -------------------------------------------------------------------

    def handle(self, method, target, headers, raw):
        """Returns (status, body object, Page or None)."""
        try:
            parsed = urllib.parse.urlsplit(target)
            path = urllib.parse.unquote(parsed.path)
            matched, wrong_method = None, False
            for verb, pattern, name, callers in ROUTES:
                found = pattern.fullmatch(path)
                if found:
                    if verb == method:
                        matched = (name, callers, found.groups())
                        break
                    wrong_method = True
            if matched is None:
                if wrong_method:
                    return 405, error(405, "method_not_allowed", "method not allowed")[0]
                return 404, error(404, "not_found", "no such path")[0]
            name, callers, args = matched
            with self.lock:
                body, status = getattr(self, "do_" + name)(callers, args, path, parsed.query,
                                                           headers, raw)
            return status, body
        except v.ApiError as err:
            body, status = error(err.status, err.code, err.message)
            return status, body

    # ---- authorisation -----------------------------------------------------------------

    def caller(self, callers, headers):
        """(kind, team id or None) of the bearer token; raises 401 or 403."""
        header = headers.get("Authorization") or ""
        parts = header.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise v.ApiError(401, "unauthenticated", "a bearer token is required")
        who = self.state.owner.get(parts[1].strip())
        if who is None:
            raise v.ApiError(401, "unauthenticated", "unknown token")
        if who[0] not in callers:
            raise v.ApiError(403, "forbidden", "this caller may not do that")
        return who

    # ---- test endpoints and pages ------------------------------------------------------

    def do_health(self, *_):
        """GET /health"""
        return {"status": "ok"}, 200

    def do_dashboard(self, *_):
        """GET /dashboard"""
        return Page(DASHBOARD_HTML), 200

    def do_reset(self, _callers, _args, _path, _query, _headers, raw):
        """POST /_test/reset"""
        body = validate_reset(read_json(raw))
        self.journal.replace_with({"op": {"t": "reset", "body": body}})
        self.state = State.from_reset(body)
        return None, 204

    def do_export(self, *_):
        """GET /_test/export"""
        return self.state.export(), 200

    def do_import_state(self, _callers, _args, _path, _query, _headers, raw):
        """POST /_test/import"""
        doc = read_json(raw)
        try:
            state = State.from_export(doc)
        except ValueError:
            v.bad("not a document this service exported")
        self.journal.replace_with({"op": {"t": "import", "doc": doc}})
        self.state = state
        return None, 204

    # ---- the generic state-changing request --------------------------------------------

    def mutate(self, who, path, headers, raw, parse, decide):  # pylint: disable=too-many-arguments,too-many-positional-arguments
        """Body checks, idempotency, stale_time, then `decide(data)` -> (body, status, op)."""
        scope = scope_of(who)
        body = read_json(raw)
        key = v.key_header(headers.get("Idempotency-Key"))
        data = parse(body)
        text = canon(body)
        state = self.state
        prior = state.idem.get((scope, key))
        if prior is not None:
            if prior[0] == path and prior[1] == text:
                return prior[3], prior[2]
            return error(409, "idempotency_key_reuse", "key used for another request")
        try:
            if data["day"] < state.highest:
                raise v.ApiError(409, "stale_time", "day is lower than the highest accepted")
            resp, status, op = decide(data)
        except v.ApiError as err:
            if err.status < 400:
                raise
            resp, status = error(err.status, err.code, err.message)
            op = None
        record = (path, text, status, resp)
        self.journal.append({"op": op, "idem": [scope, key, path, text, status, resp]})
        if op is not None:
            state.apply(op)
        state.idem[(scope, key)] = record
        return resp, status

    # ---- releases, yanks and advisories ------------------------------------------------

    def do_releases(self, callers, _args, path, _query, headers, raw):
        """POST /releases"""
        who = self.caller(callers, headers)

        def parse(body):
            v.obj(body, ("package", "version", "day"), ("ecosystem", "requires"))
            eco = v.optional_ecosystem(body)
            v.version(body["version"], eco)
            name = v.package_name(body["package"])
            texts, _ = v.requires(body.get("requires", []), eco, name)
            return {"ecosystem": eco, "package": name, "requires": texts,
                    "version": body["version"], "day": v.day(body["day"])}

        def decide(data):
            key = sortkey(data["ecosystem"], data["version"])
            if key in self.state.rel_text.get((data["ecosystem"], data["package"]), ()):
                raise v.ApiError(409, "already_released", "already released")
            release = {"ecosystem": data["ecosystem"], "package": data["package"],
                       "version": data["version"], "day": data["day"],
                       "requires": data["requires"]}
            return {"release": release}, 201, dict(release, t="release")

        return self.mutate(who, path, headers, raw, parse, decide)

    def do_yanks(self, callers, _args, path, _query, headers, raw):
        """POST /yanks"""
        who = self.caller(callers, headers)

        def parse(body):
            v.obj(body, ("package", "version", "day"), ("ecosystem",))
            eco = v.optional_ecosystem(body)
            v.version(body["version"], eco)
            return {"ecosystem": eco, "package": v.package_name(body["package"]),
                    "version": body["version"], "day": v.day(body["day"])}

        def decide(data):
            pkg = (data["ecosystem"], data["package"])
            key = sortkey(data["ecosystem"], data["version"])
            released = self.state.rel_text.get(pkg, {}).get(key)
            if released is None:
                raise v.ApiError(409, "unknown_release", "that version is not released")
            if (pkg, key) in self.state.yanked:
                raise v.ApiError(409, "already_yanked", "that release is already yanked")
            yank = {"ecosystem": data["ecosystem"], "package": data["package"],
                    "version": released, "day": data["day"]}
            return {"yank": yank}, 200, dict(yank, t="yank")

        return self.mutate(who, path, headers, raw, parse, decide)

    def do_advisories(self, callers, _args, path, _query, headers, raw):
        """POST /advisories"""
        who = self.caller(callers, headers)

        def parse(body):
            v.obj(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"),
                  ("ecosystem",))
            eco = v.optional_ecosystem(body)
            texts, _ = v.ranges(body["ranges"], eco)
            return {"advisory_id": v.ident(body["advisory_id"], "advisory_id"),
                    "ecosystem": eco, "package": v.package_name(body["package"]),
                    "ranges": texts,
                    "severity": v.integer(body["severity"], "severity", 0, 100),
                    "likelihood": v.integer(body["likelihood"], "likelihood", 0, 1000),
                    "day": v.day(body["day"])}

        def decide(data):
            if data["advisory_id"] in self.state.advisories:
                raise v.ApiError(409, "already_exists", "advisory already exists")
            advisory = {"advisory_id": data["advisory_id"], "ecosystem": data["ecosystem"],
                        "package": data["package"], "ranges": data["ranges"],
                        "severity": data["severity"], "likelihood": data["likelihood"],
                        "published_day": data["day"], "exploited_day": None}
            return {"advisory": advisory}, 201, dict(data, t="advisory")

        return self.mutate(who, path, headers, raw, parse, decide)

    def do_exploited(self, callers, args, path, _query, headers, raw):
        """POST /advisories/{id}/exploited"""
        who = self.caller(callers, headers)
        adv = self.state.advisories.get(args[0])
        if adv is None:
            raise v.ApiError(404, "not_found", "unknown advisory")

        def parse(body):
            v.obj(body, ("day",))
            return {"day": v.day(body["day"])}

        def decide(data):
            if adv["exploited_day"] is not None:
                raise v.ApiError(409, "already_exploited", "already flagged")
            record = State.advisory_record(adv, exploited_day=data["day"])
            return {"advisory": record}, 200, {"t": "exploit", "id": adv["advisory_id"],
                                               "day": data["day"]}

        return self.mutate(who, path, headers, raw, parse, decide)

    def do_get_advisory(self, callers, args, _path, _query, headers, _raw):
        """GET /advisories/{id}"""
        self.caller(callers, headers)
        adv = self.state.advisories.get(args[0])
        if adv is None:
            raise v.ApiError(404, "not_found", "unknown advisory")
        return {"advisory": State.advisory_record(adv)}, 200

    # ---- deployments -------------------------------------------------------------------

    def deployment_for(self, who, dep_id):
        """The deployment `who` may see, else 404."""
        dep = self.state.deployments.get(dep_id)
        if dep is None or (who[0] == "team" and dep["team_id"] != who[1]):
            raise v.ApiError(404, "not_found", "unknown deployment")
        return dep

    def do_scans(self, callers, args, path, _query, headers, raw):
        """POST /deployments/{id}/scans"""
        who = self.caller(callers, headers)
        self.deployment_for(who, args[0])
        dep_id = args[0]

        def parse(body):
            v.obj(body, ("day", "packages"))
            if not isinstance(body["packages"], list):
                v.bad("packages must be a list")
            seen = {}
            for one in body["packages"]:
                v.obj(one, ("package", "version"), ("ecosystem",))
                eco = v.optional_ecosystem(one)
                name = v.package_name(one["package"])
                v.version(one["version"], eco)
                if (eco, name) in seen:
                    v.bad("a package is listed twice")
                seen[(eco, name)] = one["version"]
            return {"day": v.day(body["day"]),
                    "packages": [[e, n, t] for (e, n), t in sorted(seen.items())]}

        def decide(data):
            running = {}
            for eco, name, text in data["packages"]:
                key = sortkey(eco, text)
                if key not in self.state.rel_text.get((eco, name), ()):
                    raise v.ApiError(409, "unknown_release",
                                     "%s %s %s is not released" % (eco, name, text))
                running[(eco, name)] = (key, text)
            record = self.state.deployment_record(dep_id, packages=running,
                                                  last_scan_day=data["day"])
            return ({"deployment": record}, 200,
                    {"t": "scan", "dep": dep_id, "day": data["day"],
                     "packages": data["packages"]})

        return self.mutate(who, path, headers, raw, parse, decide)

    def do_changes(self, callers, args, path, _query, headers, raw):
        """POST /deployments/{id}/changes"""
        who = self.caller(callers, headers)
        self.deployment_for(who, args[0])
        dep_id = args[0]

        def parse(body):
            v.obj(body, ("day",), ("criticality", "windows"))
            if "criticality" not in body and "windows" not in body:
                v.bad("a change needs criticality or windows")
            data = {"day": v.day(body["day"])}
            if "criticality" in body:
                data["criticality"] = v.criticality(body["criticality"])
            if "windows" in body:
                data["windows"] = v.windows(body["windows"])
            return data

        def decide(data):
            changes = {k: data[k] for k in ("criticality", "windows") if k in data}
            record = self.state.deployment_record(dep_id, **changes)
            return {"deployment": record}, 200, dict(changes, t="change", dep=dep_id,
                                                     day=data["day"])

        return self.mutate(who, path, headers, raw, parse, decide)

    @staticmethod
    def query_dict(query):
        """The first value of each query parameter."""
        params = urllib.parse.parse_qs(query, keep_blank_values=True)
        return {name: values[0] for name, values in params.items()}

    def parse_as_of(self, one):
        """The `as_of` day of a query, or None; 422 unless a day the service knows."""
        if "as_of" not in one:
            return None
        if not ASOF.fullmatch(one["as_of"]):
            v.bad("as_of must be a day")
        day = int(one["as_of"])
        if day > self.state.highest or day < self.state.floor:
            v.bad("as_of is not a day the service can show")
        return day

    def do_get_deployment(self, callers, args, _path, _query, headers, _raw):
        """GET /deployments/{id}"""
        who = self.caller(callers, headers)
        self.deployment_for(who, args[0])
        as_of = self.parse_as_of(self.query_dict(_query))
        if as_of is None:
            return {"deployment": self.state.deployment_record(args[0])}, 200
        state = self.state
        crit, windows = state.setting_at(args[0], as_of)
        scan = state.packages_at(args[0], as_of)
        running = scan[1] if scan else {}
        record = state.deployment_record(args[0], packages=running, criticality=crit,
                                         windows=windows,
                                         last_scan_day=scan[0] if scan else None)
        return {"deployment": record}, 200

    def do_freezes(self, callers, _args, path, _query, headers, raw):
        """POST /freezes"""
        who = self.caller(callers, headers)

        def parse(body):
            v.obj(body, ("deployment_id", "from", "until", "day"))
            day = v.day(body["day"])
            start = v.integer(body["from"], "from", day)
            return {"deployment_id": v.ident(body["deployment_id"], "deployment_id"), "day": day,
                    "from": start, "until": v.integer(body["until"], "until", start)}

        def decide(data):
            self.deployment_for(who, data["deployment_id"])
            freeze = {"deployment_id": data["deployment_id"], "from": data["from"],
                      "until": data["until"], "day": data["day"]}
            return {"freeze": freeze}, 201, dict(freeze, t="freeze")

        return self.mutate(who, path, headers, raw, parse, decide)

    # ---- tokens ------------------------------------------------------------------------

    def do_tokens(self, callers, _args, path, _query, headers, raw):
        """POST /tokens"""
        who = self.caller(callers, headers)

        def parse(body):
            v.obj(body, ("token", "day"), ("role", "team_id"))
            if ("role" in body) == ("team_id" in body):
                v.bad("name exactly one of role and team_id")
            data = {"token": v.token_text(body["token"]), "day": v.day(body["day"]),
                    "role": None, "team_id": None}
            if "role" in body:
                if body["role"] not in ("feed", "scanner"):
                    v.bad("role must be feed or scanner")
                data["role"] = body["role"]
            else:
                data["team_id"] = v.ident(body["team_id"], "team_id")
            return data

        def decide(data):
            if data["team_id"] is not None and data["team_id"] not in self.state.teams:
                raise v.ApiError(404, "not_found", "unknown team")
            if data["token"] in self.state.seen:
                raise v.ApiError(409, "token_taken", "that token is or was held")
            if data["role"] is not None:
                shown = {"role": data["role"], "day": data["day"]}
            else:
                shown = {"team_id": data["team_id"], "day": data["day"]}
            return {"token": shown}, 200, dict(data, t="token")

        return self.mutate(who, path, headers, raw, parse, decide)

    # ---- exposures, summary ------------------------------------------------------------

    def do_exposures(self, callers, _args, _path, query, headers, _raw):  # pylint: disable=too-many-locals,too-many-branches
        """GET /exposures"""
        who = self.caller(callers, headers)
        state = self.state
        one = self.query_dict(query)
        if "deployment_id" in one:
            self.deployment_for(who, one["deployment_id"])
        limit = 100
        if "limit" in one:
            if not LIMIT.fullmatch(one["limit"]) or not 1 <= int(one["limit"]) <= 500:
                v.bad("limit must be from 1 to 500")
            limit = int(one["limit"])
        after = None
        if "after" in one:
            found = AFTER.fullmatch(one["after"])
            if not found:
                v.bad("after must be <deployment_id>/<advisory_id>")
            after = (found.group(1), found.group(2))
        if "ecosystem" in one and one["ecosystem"] not in ECOSYSTEMS:
            v.bad("ecosystem must be one of %s" % ", ".join(ECOSYSTEMS))
        as_of = self.parse_as_of(one)
        if as_of is None:
            records = state.exp
            if "deployment_id" in one:
                keys = sorted((one["deployment_id"], a) for a in state.dep_exp.get(
                    one["deployment_id"], ()))
            elif who[0] == "team":
                keys = sorted(k for d, dep in state.deployments.items()
                              if dep["team_id"] == who[1]
                              for k in ((d, a) for a in state.dep_exp.get(d, ())))
            else:
                keys = state.sorted_keys()
        else:
            records = dict(state.open_at(as_of))
            keys = sorted(k for k in records
                          if ("deployment_id" not in one or k[0] == one["deployment_id"])
                          and (who[0] != "team" or state.deployments[k[0]]["team_id"] == who[1]))
        if "ecosystem" in one:
            keys = [k for k in keys if records[k]["package"][0] == one["ecosystem"]]
        start = bisect.bisect_right(keys, after) if after else 0
        page = keys[start:start + limit + 1]
        cache = {}
        return {"exposures": [state.exposure_record(k, records[k], as_of, cache)
                              for k in page[:limit]],
                "has_more": len(page) > limit}, 200

    def do_summary(self, callers, _args, _path, query, headers, _raw):
        """GET /summary"""
        self.caller(callers, headers)
        as_of = self.parse_as_of(self.query_dict(query))
        return (self.state.summary() if as_of is None else self.state.summary_at(as_of)), 200

    # ---- plans -------------------------------------------------------------------------

    def do_plans(self, callers, _args, path, _query, headers, raw):
        """POST /plans"""
        who = self.caller(callers, headers)

        def parse(body):
            v.obj(body, ("day", "slots"))
            return {"day": v.day(body["day"]), "slots": v.integer(body["slots"], "slots", 0, 1000)}

        def decide(data):
            if data["day"] in self.state.plans:
                raise v.ApiError(409, "already_planned", "that day has a plan")
            upgrades = self.choose(data["day"], data["slots"])
            plan = {"day": data["day"], "slots": data["slots"], "upgrades": upgrades}
            return {"plan": plan}, 201, dict(plan, t="plan")

        return self.mutate(who, path, headers, raw, parse, decide)

    def choose(self, day, slots):  # pylint: disable=too-many-locals
        """The planner's upgrades as plan records, held to rule 3 whatever the planner returns."""
        state = self.state
        deployments = {d: {"criticality": dep["criticality"], "windows": frozenset(dep["windows"]),
                           "packages": {p: kt[0] for p, kt in dep["packages"].items()}}
                       for d, dep in state.deployments.items()}
        releases = {pkg: [(k, state.rel_text[pkg][k]) for k in keys
                          if (pkg, k) not in state.yanked]
                    for pkg, keys in state.rel_keys.items()}
        advisories = {a: {"key": adv["key"], "ranges": list(adv["ranges"]),
                          "severity": adv["severity"], "likelihood": adv["likelihood"],
                          "published_day": adv["published_day"],
                          "exploited_day": adv["exploited_day"]}
                      for a, adv in state.advisories.items()}
        opened = {k: e["opened_day"] for k, e in state.exp.items()}
        frozen = state.frozen_on(day)
        extra = {}
        if "future_freezes" in _PARAMS:
            extra["future_freezes"] = {d: [s for s in spans if s[1] >= day]
                                       for d, spans in state.freezes.items()}
        if "requires" in _PARAMS:
            extra["requires"] = {pkg: dict(by_key) for pkg, by_key in state.rel_req.items()}
        chosen = planner.choose_upgrades(day, slots, deployments, releases, advisories, opened,
                                         frozen, **extra)
        # rule 3 on whole sets: group a deployment's upgrades, keep the valid single-package
        # ones, then drop a deployment's whole set when its requirements do not hold together
        per_dep, order = {}, []
        for dep_id, pkg, text in chosen:
            dep = deployments.get(dep_id)
            if dep is None or dep_id in frozen or day % 7 not in dep["windows"] \
                    or not isinstance(pkg, tuple) or len(pkg) != 2:
                continue
            running = dep["packages"].get(pkg)
            try:
                key = sortkey(pkg[0], text)
            except ValueError:
                continue
            if running is None or key <= running or not state.released(pkg, key) \
                    or (pkg, key) in state.yanked or pkg in per_dep.get(dep_id, {}):
                continue
            if dep_id not in per_dep:
                per_dep[dep_id] = {}
                order.append(dep_id)
            per_dep[dep_id][pkg] = key
        out, shared, cost = [], set(), 0
        for dep_id in order:
            new = per_dep[dep_id]
            running = deployments[dep_id]["packages"]
            if not deps.set_valid(running, new, state.rel_req):
                continue
            added = {(p, k) for p, k in new.items() if p[0] != "plain"} - shared
            price = len(added) + sum(1 for p in new if p[0] == "plain")
            if cost + price > slots:
                continue
            cost += price
            shared |= added
            for pkg, key in new.items():
                out.append({"deployment_id": dep_id, "ecosystem": pkg[0], "package": pkg[1],
                            "version": state.rel_text[pkg][key]})
        out.sort(key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"]))
        return out


def data_dir():
    """Where the journal lives."""
    return os.environ.get("DATA_DIR", "/data")
