"""Routing, authorisation, the order of checks (spec section 4) and idempotency (section 12).

`Service.handle` is the only entry point of the HTTP layer. One lock covers a whole request, so
requests are applied one after another; a journal record is durable before the response."""
import bisect
import json
import os
import re
import threading
import urllib.parse

from . import planner
from . import validate as v
from .journal import Journal
from .state import State, validate_reset
from .versions import fmt_version

MAX_BODY = 64 * 1024 * 1024
COMPACT_AFTER = 100000

# (method, path pattern, handler name, callers that may call it)
ROUTES = [
    ("GET", r"/health", "health", None),
    ("POST", r"/_test/reset", "reset", None),
    ("GET", r"/_test/export", "export", None),
    ("POST", r"/_test/import", "import_state", None),
    ("POST", r"/tokens", "tokens", ("ops",)),
    ("POST", r"/releases", "releases", ("feed",)),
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
AFTER = re.compile(r"([A-Za-z0-9_.:-]{1,64})/([A-Za-z0-9_.:-]{1,64})")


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
                role, key, path, body, status, resp = idem
                self.state.idem[(role, key)] = (path, body, status, resp)
        self.journal.open()
        if len(records) > COMPACT_AFTER:
            self.journal.replace_with({"op": {"t": "import", "doc": self.state.export()}})

    # ---- entry point -------------------------------------------------------------------

    def handle(self, method, target, headers, raw):
        """Returns (status, body object or None)."""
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

    # ---- test endpoints ----------------------------------------------------------------

    def do_health(self, *_):
        """GET /health"""
        return {"status": "ok"}, 200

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

    def mutate(self, role, path, headers, raw, parse, decide):  # pylint: disable=too-many-arguments,too-many-positional-arguments
        """Body checks, idempotency, stale_time, then `decide(data)` -> (status, body, op)."""
        body = read_json(raw)
        key = v.key_header(headers.get("Idempotency-Key"))
        data = parse(body)
        text = canon(body)
        state = self.state
        prior = state.idem.get((role, key))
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
        self.journal.append({"op": op, "idem": [role, key, path, text, status, resp]})
        if op is not None:
            state.apply(op)
        state.idem[(role, key)] = record
        return resp, status

    # ---- releases and advisories -------------------------------------------------------

    def do_releases(self, callers, _args, path, _query, headers, raw):
        """POST /releases"""
        who = self.caller(callers, headers)

        def parse(body):
            v.obj(body, ("package", "version", "day"))
            v.version(body["version"])
            return {"package": v.package_name(body["package"]), "version": body["version"],
                    "day": v.day(body["day"])}

        def decide(data):
            if v.version(data["version"]) in self.state.releases.get(data["package"], ()):
                raise v.ApiError(409, "already_released", "already released")
            release = {"package": data["package"], "version": data["version"],
                       "day": data["day"]}
            return {"release": release}, 201, dict(release, t="release")

        return self.mutate(who[0], path, headers, raw, parse, decide)

    def do_advisories(self, callers, _args, path, _query, headers, raw):
        """POST /advisories"""
        who = self.caller(callers, headers)

        def parse(body):
            v.obj(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"))
            texts, _ = v.ranges(body["ranges"])
            return {"advisory_id": v.ident(body["advisory_id"], "advisory_id"),
                    "package": v.package_name(body["package"]), "ranges": texts,
                    "severity": v.integer(body["severity"], "severity", 0, 100),
                    "likelihood": v.integer(body["likelihood"], "likelihood", 0, 1000),
                    "day": v.day(body["day"])}

        def decide(data):
            if data["advisory_id"] in self.state.advisories:
                raise v.ApiError(409, "already_exists", "advisory already exists")
            advisory = {"advisory_id": data["advisory_id"], "package": data["package"],
                        "ranges": data["ranges"], "severity": data["severity"],
                        "likelihood": data["likelihood"], "published_day": data["day"],
                        "exploited_day": None}
            return {"advisory": advisory}, 201, dict(data, t="advisory")

        return self.mutate(who[0], path, headers, raw, parse, decide)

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

        return self.mutate(who[0], path, headers, raw, parse, decide)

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
                v.obj(one, ("package", "version"))
                name = v.package_name(one["package"])
                v.version(one["version"])
                if name in seen:
                    v.bad("a package is listed twice")
                seen[name] = one["version"]
            return {"day": v.day(body["day"]), "packages": sorted(seen.items())}

        def decide(data):
            for name, text in data["packages"]:
                if v.version(text) not in self.state.releases.get(name, ()):
                    raise v.ApiError(409, "unknown_release", "%s %s is not released" % (name, text))
            running = {n: v.version(t) for n, t in data["packages"]}
            record = self.state.deployment_record(dep_id, packages=running,
                                                  last_scan_day=data["day"])
            return ({"deployment": record}, 200,
                    {"t": "scan", "dep": dep_id, "day": data["day"],
                     "packages": [list(p) for p in data["packages"]]})

        return self.mutate(who[0], path, headers, raw, parse, decide)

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

        return self.mutate(who[0], path, headers, raw, parse, decide)

    def do_get_deployment(self, callers, args, _path, _query, headers, _raw):
        """GET /deployments/{id}"""
        who = self.caller(callers, headers)
        self.deployment_for(who, args[0])
        return {"deployment": self.state.deployment_record(args[0])}, 200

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

        return self.mutate(who[0], path, headers, raw, parse, decide)

    # ---- exposures, summary ------------------------------------------------------------

    def do_exposures(self, callers, _args, _path, query, headers, _raw):  # pylint: disable=too-many-locals
        """GET /exposures"""
        who = self.caller(callers, headers)
        state = self.state
        params = urllib.parse.parse_qs(query, keep_blank_values=True)
        one = {name: values[0] for name, values in params.items()}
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
        if "deployment_id" in one:
            keys = sorted((one["deployment_id"], a) for a in state.dep_exp.get(
                one["deployment_id"], ()))
        elif who[0] == "team":
            keys = sorted(k for d, dep in state.deployments.items() if dep["team_id"] == who[1]
                          for k in ((d, a) for a in state.dep_exp.get(d, ())))
        else:
            keys = state.sorted_keys()
        start = bisect.bisect_right(keys, after) if after else 0
        page = keys[start:start + limit + 1]
        return {"exposures": [state.exposure_record(k, state.exp[k]) for k in page[:limit]],
                "has_more": len(page) > limit}, 200

    def do_summary(self, callers, _args, _path, _query, headers, _raw):
        """GET /summary"""
        self.caller(callers, headers)
        return self.state.summary(), 200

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
            upgrades = [{"deployment_id": d, "package": p, "version": fmt_version(t)}
                        for d, p, t in self.choose(data["day"], data["slots"])]
            plan = {"day": data["day"], "slots": data["slots"], "upgrades": upgrades}
            return {"plan": plan}, 201, dict(plan, t="plan")

        return self.mutate(who[0], path, headers, raw, parse, decide)

    def choose(self, day, slots):
        """The planner's upgrades, held to rule 3 whatever the planner returns."""
        state = self.state
        deployments = {d: {"criticality": dep["criticality"], "windows": frozenset(dep["windows"]),
                           "packages": dict(dep["packages"])}
                       for d, dep in state.deployments.items()}
        advisories = {a: {"package": adv["package"], "ranges": list(adv["ranges"]),
                          "severity": adv["severity"], "likelihood": adv["likelihood"],
                          "published_day": adv["published_day"],
                          "exploited_day": adv["exploited_day"]}
                      for a, adv in state.advisories.items()}
        opened = {k: e["opened_day"] for k, e in state.exp.items()}
        chosen = planner.choose_upgrades(day, slots, deployments, state.releases, advisories,
                                         opened)
        out, done = [], set()
        for dep_id, package, version in chosen:
            dep = deployments.get(dep_id)
            running = dep["packages"].get(package) if dep else None
            if (running is None or day % 7 not in dep["windows"] or (dep_id, package) in done
                    or version <= running or version not in state.releases.get(package, ())
                    or len(out) >= slots):
                continue
            done.add((dep_id, package))
            out.append((dep_id, package, version))
        out.sort(key=lambda u: (u[0], u[1]))
        return out


def data_dir():
    """Where the journal lives."""
    return os.environ.get("DATA_DIR", "/data")
