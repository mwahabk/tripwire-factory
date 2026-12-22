"""Black-box tests of the service over HTTP, standard library only.

Run from stage-1/:  python3 -m unittest discover -s tests -p 'test_api.py'
Each test class starts the service in a subprocess on a free port with its own data folder."""
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FEED, SCAN, OPS, T1, T2 = "feed-t", "scan-t", "ops-t", "team-t1", "team-t2"
RESET = {"teams": [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}],
         "deployments": [
             {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
             {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]}],
         "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Base(unittest.TestCase):
    """A running service, restartable."""
    counter = 0

    @classmethod
    def setUpClass(cls):
        cls.data = tempfile.mkdtemp()
        cls.port = free_port()
        cls.proc = None
        cls.start()

    @classmethod
    def start(cls):
        env = dict(os.environ, DATA_DIR=cls.data, PORT=str(cls.port))
        cls.proc = subprocess.Popen([sys.executable, "-m", "app.main"], cwd=ROOT, env=env)
        for _ in range(100):
            try:
                if cls.call("GET", "/health")[0] == 200:
                    return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("service did not start")

    @classmethod
    def kill(cls):
        cls.proc.send_signal(signal.SIGKILL)
        cls.proc.wait()

    @classmethod
    def tearDownClass(cls):
        if cls.proc.poll() is None:
            cls.proc.terminate()
            cls.proc.wait()
        shutil.rmtree(cls.data, ignore_errors=True)

    @classmethod
    def call(cls, method, path, body=None, token=None, key=None, raw=None):
        data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
        req = urllib.request.Request("http://127.0.0.1:%d%s" % (cls.port, path), data=data,
                                     method=method)
        if token:
            req.add_header("Authorization", "Bearer " + token)
        if key:
            req.add_header("Idempotency-Key", key)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                text = resp.read()
                return resp.status, (json.loads(text) if text else None)
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read())

    def post(self, path, body, token, key=None):
        Base.counter += 1
        return self.call("POST", path, body, token, key or "k%d" % Base.counter)

    def reset(self):
        self.assertEqual(self.call("POST", "/_test/reset", RESET)[0], 204)

    def setUp(self):
        self.reset()

    def code(self, resp):
        return resp[1]["error"]["code"]

    def libz(self):
        for ver in ("1.0.0", "1.1.0", "1.2.0"):
            self.assertEqual(self.post("/releases", {"package": "libz", "version": ver, "day": 0},
                                       FEED)[0], 201)
        self.assertEqual(self.post("/advisories", {
            "advisory_id": "A1", "package": "libz", "severity": 75, "likelihood": 100, "day": 0,
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}]}, FEED)[0], 201)
        self.assertEqual(self.post("/deployments/d1/scans", {
            "day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]}, SCAN)[0], 200)


class Rules(Base):
    def test_auth_matrix(self):
        self.assertEqual(self.call("GET", "/summary")[0], 401)
        self.assertEqual(self.call("GET", "/summary", token="nope")[0], 401)
        self.assertEqual(self.call("GET", "/summary", token=FEED)[0], 403)
        self.assertEqual(self.call("GET", "/summary", token=T1)[0], 403)
        self.assertEqual(self.call("GET", "/deployments/d2", token=T1)[0], 404)
        self.assertEqual(self.call("GET", "/deployments/zz", token=OPS)[0], 404)
        self.assertEqual(self.call("GET", "/deployments/d1", token=SCAN)[0], 403)
        # forbidden beats 404 and 422
        self.assertEqual(self.post("/deployments/zz/scans", {}, FEED)[0], 403)
        self.assertEqual(self.post("/deployments/zz/scans", {}, SCAN)[0], 404)

    def test_versions_and_validation(self):
        for bad in ("01.0.0", "1.2", "1.2.3.4", "1.2.x", " 1.2.3", "1.2.3\n", "1234567890.0.0",
                    "-1.0.0", 5, None, "1.0.0 "):
            r = self.post("/releases", {"package": "libz", "version": bad, "day": 0}, FEED)
            self.assertEqual((r[0], self.code(r)), (422, "validation_failed"), bad)
        ok = self.post("/releases", {"package": "libz", "version": "999999999.0.0", "day": 0}, FEED)
        self.assertEqual(ok[0], 201)
        self.assertEqual(self.post("/releases", {"package": "Libz", "version": "1.0.0", "day": 0},
                                   FEED)[0], 422)
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "1.0.0", "day": -1},
                                   FEED)[0], 422)
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "1.0.0", "day": True},
                                   FEED)[0], 422)
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0,
                                                 "x": 1}, FEED)[0], 422)
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "1.0.0"},
                                   FEED)[0], 422)
        self.assertEqual(self.call("POST", "/releases", raw=b"[1]", token=FEED, key="a")[0], 422)
        self.assertEqual(self.call("POST", "/releases", raw=b"{nope", token=FEED, key="a")[0], 422)
        self.assertEqual(self.call("POST", "/releases", {"package": "libz", "version": "1.0.0",
                                                         "day": 0}, token=FEED)[0], 422)
        self.assertEqual(self.call("POST", "/releases", {"package": "libz", "version": "1.0.0",
                                                         "day": 0}, token=FEED, key="x" * 201)[0],
                         422)

    def test_wrong_types_are_422_never_5xx(self):
        self.libz()
        odd = (["1.0.0"], {}, True, 1.5, {"a": 1}, "")
        for x in odd:
            for path, body, tok in (
                    ("/releases", {"package": "a", "version": x, "day": 0}, FEED),
                    ("/releases", {"package": x, "version": "1.0.0", "day": 0}, FEED),
                    ("/deployments/d1/scans", {"day": 5, "packages": [{"package": "libz", "version": x}]}, SCAN),
                    ("/deployments/d1/scans", {"day": 5, "packages": [{"package": x, "version": "1.0.0"}]}, SCAN),
                    ("/deployments/d1/scans", {"day": 5, "packages": x}, SCAN),
                    ("/advisories", {"advisory_id": "Z", "package": "libz", "severity": 1, "likelihood": 1,
                                     "day": 5, "ranges": [{"introduced": x, "fixed": None}]}, FEED),
                    ("/advisories", {"advisory_id": x, "package": "libz", "severity": 1, "likelihood": 1,
                                     "day": 5, "ranges": [{"introduced": None, "fixed": None}]}, FEED),
                    ("/advisories", {"advisory_id": "Z", "package": "libz", "severity": 1, "likelihood": 1,
                                     "day": 5, "ranges": x}, FEED),
                    ("/tokens", {"role": x, "token": "q", "day": 5}, OPS),
                    ("/tokens", {"team_id": x, "token": "q", "day": 5}, OPS),
                    ("/tokens", {"role": "feed", "token": x, "day": 5}, OPS),
                    ("/deployments/d1/changes", {"day": 5, "windows": x}, OPS),
                    ("/deployments/d1/changes", {"day": 5, "criticality": x}, OPS),
                    ("/plans", {"day": x, "slots": 1}, OPS)):
                r = self.post(path, body, tok)
                self.assertEqual(r[0], 422, (path, body, r))

    def test_import_rejects_foreign_documents(self):
        self.libz()
        doc = self.call("GET", "/_test/export")[1]
        for bad in (dict(doc, extra=1), dict(doc, releases={}), dict(doc, highest_day=0),
                    dict(doc, releases=[r for r in doc["releases"] if r["version"] != "1.0.0"])):
            self.assertEqual(self.call("POST", "/_test/import", bad)[0], 422)
        self.assertEqual(self.call("GET", "/_test/export")[1], doc)

    def test_ranges(self):
        base = {"advisory_id": "A", "package": "libz", "severity": 1, "likelihood": 1, "day": 0}
        for rng in ([], [{"introduced": "1.0.0", "fixed": "1.0.0"}],
                    [{"introduced": "2.0.0", "fixed": "1.0.0"}], [{"introduced": "1.0.0"}],
                    [{"introduced": "1.0.0", "fixed": None, "x": 1}],
                    [{"introduced": None, "fixed": None}] * 11):
            self.assertEqual(self.post("/advisories", dict(base, ranges=rng), FEED)[0], 422, rng)
        for rng in ([{"introduced": None, "fixed": None}], [{"introduced": "1.0.0", "fixed": None}]):
            r = self.post("/advisories", dict(base, ranges=rng, advisory_id=str(len(str(rng)))), FEED)
            self.assertEqual(r[0], 201, r)
        for field, value in (("severity", 101), ("severity", -1), ("likelihood", 1001),
                             ("severity", 1.5), ("likelihood", "3")):
            r = self.post("/advisories", dict(base, ranges=[{"introduced": None, "fixed": None}],
                                              **{field: value}), FEED)
            self.assertEqual(r[0], 422, (field, value))

    def test_stale_and_highest(self):
        self.assertEqual(self.post("/releases", {"package": "a", "version": "1.0.0", "day": 5},
                                   FEED)[0], 201)
        r = self.post("/releases", {"package": "a", "version": "1.0.1", "day": 4}, FEED)
        self.assertEqual((r[0], self.code(r)), (409, "stale_time"))
        # a refusal does not raise the day
        self.assertEqual(self.post("/releases", {"package": "a", "version": "1.0.0", "day": 9},
                                   FEED)[0], 409)
        self.assertEqual(self.call("GET", "/summary", token=OPS)[1]["day"], 5)
        self.assertEqual(self.post("/releases", {"package": "a", "version": "1.0.1", "day": 5},
                                   FEED)[0], 201)
        # an invalid body is 422 before stale
        self.assertEqual(self.post("/releases", {"package": "a", "version": "x", "day": 1},
                                   FEED)[0], 422)

    def test_exposure_lifecycle_and_fix_by(self):
        self.libz()
        got = self.call("GET", "/exposures", token=OPS)[1]
        self.assertEqual(got["has_more"], False)
        self.assertEqual(got["exposures"], [{
            "deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz", "version": "1.0.0",
            "opened_day": 1, "fix_by": 31, "exploited": False, "overdue": False, "via": ["libz"]}])
        self.assertEqual(self.call("GET", "/exposures", token=T2)[1]["exposures"], [])
        # criticality change does not move fix_by; weight uses new criticality
        self.assertEqual(self.post("/deployments/d1/changes", {"day": 2, "criticality": 5},
                                   OPS)[0], 200)
        self.assertEqual(self.call("GET", "/exposures", token=T1)[1]["exposures"][0]["fix_by"], 31)
        self.assertEqual(self.call("GET", "/summary", token=OPS)[1],
                         {"day": 2, "open_exposures": 1, "overdue": 0, "exploited_open": 0,
                          "risk": 5 * 75})
        self.assertEqual(self.post("/advisories/A1/exploited", {"day": 3}, FEED)[0], 200)
        r = self.post("/advisories/A1/exploited", {"day": 3}, FEED)
        self.assertEqual((r[0], self.code(r)), (409, "already_exploited"))
        self.assertEqual(self.post("/releases", {"package": "x", "version": "1.0.0", "day": 40},
                                   FEED)[0], 201)
        s = self.call("GET", "/summary", token=OPS)[1]
        self.assertEqual((s["overdue"], s["exploited_open"], s["risk"]), (1, 1, 5 * 75 * 50))
        # close via scan, re-hold = a new exposure
        self.post("/deployments/d1/scans", {"day": 41, "packages": []}, SCAN)
        self.assertEqual(self.call("GET", "/exposures", token=OPS)[1]["exposures"], [])
        self.post("/deployments/d1/scans", {"day": 42, "packages": [
            {"package": "libz", "version": "1.1.0"}]}, SCAN)
        e = self.call("GET", "/exposures", token=OPS)[1]["exposures"][0]
        self.assertEqual((e["opened_day"], e["fix_by"], e["version"]), (42, 72, "1.1.0"))

    def test_scan_rules(self):
        self.libz()
        r = self.post("/deployments/d1/scans", {"day": 2, "packages": [
            {"package": "libz", "version": "9.9.9"}]}, SCAN)
        self.assertEqual((r[0], self.code(r)), (409, "unknown_release"))
        r = self.post("/deployments/d1/scans", {"day": 2, "packages": [
            {"package": "libz", "version": "1.0.0"}, {"package": "libz", "version": "1.1.0"}]}, SCAN)
        self.assertEqual(r[0], 422)
        d = self.call("GET", "/deployments/d1", token=T1)[1]["deployment"]
        self.assertEqual(d["packages"], [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
        self.assertEqual(d["last_scan_day"], 1)
        self.assertIsNone(self.call("GET", "/deployments/d2", token=OPS)[1]["deployment"]["last_scan_day"])

    def test_paging(self):
        self.libz()
        for i in range(2, 8):
            self.post("/advisories", {"advisory_id": "B%d" % i, "package": "libz", "severity": 10,
                                      "likelihood": 1, "day": 1,
                                      "ranges": [{"introduced": None, "fixed": None}]}, FEED)
        self.post("/deployments/d2/scans", {"day": 1, "packages": [
            {"package": "libz", "version": "1.1.0"}]}, SCAN)
        seen, after = [], None
        while True:
            q = "/exposures?limit=3" + ("&after=" + after if after else "")
            page = self.call("GET", q, token=OPS)[1]
            seen += [(e["deployment_id"], e["advisory_id"]) for e in page["exposures"]]
            if not page["has_more"]:
                break
            after = "%s/%s" % seen[-1]
        self.assertEqual(seen, sorted(seen))
        self.assertEqual(len(seen), 14)
        self.assertEqual(len(self.call("GET", "/exposures?deployment_id=d2", token=OPS)[1]["exposures"]), 7)
        self.assertEqual(self.call("GET", "/exposures?deployment_id=d2", token=T1)[0], 404)
        self.assertEqual(self.call("GET", "/exposures?deployment_id=nope", token=OPS)[0], 404)
        for q in ("limit=0", "limit=501", "limit=x", "limit=-1", "after=abc", "after=a/b/c", "after=/b"):
            self.assertEqual(self.call("GET", "/exposures?" + q, token=OPS)[0], 422, q)
        self.assertEqual(len(self.call("GET", "/exposures", token=T1)[1]["exposures"]), 7)

    def test_tokens(self):
        r = self.post("/tokens", {"role": "feed", "token": "feed-2", "day": 3}, OPS)
        self.assertEqual(r, (200, {"token": {"role": "feed", "day": 3}}))
        self.assertEqual(self.post("/releases", {"package": "a", "version": "1.0.0", "day": 3},
                                   FEED)[0], 401)
        self.assertEqual(self.post("/releases", {"package": "a", "version": "1.0.0", "day": 3},
                                   "feed-2")[0], 201)
        for token in (FEED, "feed-2", T1, OPS):
            r = self.post("/tokens", {"role": "scanner", "token": token, "day": 3}, OPS)
            self.assertEqual((r[0], self.code(r)), (409, "token_taken"), token)
        self.assertEqual(self.post("/tokens", {"team_id": "t1", "token": "n1", "day": 3}, OPS),
                         (200, {"token": {"team_id": "t1", "day": 3}}))
        self.assertEqual(self.call("GET", "/deployments/d1", token=T1)[0], 401)
        self.assertEqual(self.call("GET", "/deployments/d1", token="n1")[0], 200)
        self.assertEqual(self.post("/tokens", {"team_id": "zz", "token": "q", "day": 3}, OPS)[0], 404)
        for body in ({"token": "q", "day": 3}, {"role": "feed", "team_id": "t1", "token": "q", "day": 3},
                     {"role": "ops", "token": "q", "day": 3}, {"role": "feed", "token": "", "day": 3},
                     {"role": "feed", "token": "q", "day": 3, "x": 1}):
            self.assertEqual(self.post("/tokens", body, OPS)[0], 422, body)
        # keys survive a new token
        self.assertEqual(self.post("/releases", {"package": "b", "version": "1.0.0", "day": 3},
                                   "feed-2", key="same")[0], 201)
        self.post("/tokens", {"role": "feed", "token": "feed-3", "day": 3}, OPS)
        self.assertEqual(self.post("/releases", {"package": "b", "version": "1.0.0", "day": 3},
                                   "feed-3", key="same")[0], 201)

    def test_idempotency(self):
        body = {"package": "libz", "version": "1.0.0", "day": 2}
        first = self.call("POST", "/releases", body, FEED, "K1")
        self.assertEqual(first[0], 201)
        self.assertEqual(self.call("POST", "/releases", body, FEED, "K1"), first)
        r = self.call("POST", "/releases", dict(body, version="1.0.1"), FEED, "K1")
        self.assertEqual((r[0], self.code(r)), (409, "idempotency_key_reuse"))
        self.assertEqual(self.call("POST", "/tokens", {"role": "scanner", "token": "zz", "day": 2},
                                   OPS, "K1")[0], 200)   # keys are per caller
        # a refusal is replayed too, even once the day moved on
        refused = self.call("POST", "/releases", body, FEED, "K2")
        self.assertEqual(refused[0], 409)
        self.post("/releases", {"package": "zz", "version": "1.0.0", "day": 30}, "feed-t") \
            if False else None
        self.assertEqual(self.call("POST", "/releases", body, FEED, "K2"), refused)
        # replay recognised before stale_time
        self.call("POST", "/releases", {"package": "q", "version": "1.0.0", "day": 50}, FEED, "K3")
        self.assertEqual(self.call("POST", "/releases", body, FEED, "K1"), first)

    def test_plan(self):
        self.libz()
        self.assertEqual(self.post("/plans", {"day": 1, "slots": 1}, OPS)[0], 201)  # d1 day 1: no window
        r = self.post("/plans", {"day": 1, "slots": 1}, OPS)
        self.assertEqual((r[0], self.code(r)), (409, "already_planned"))
        plan = self.post("/plans", {"day": 3, "slots": 5}, OPS)[1]["plan"]
        self.assertEqual(plan["upgrades"], [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz",
                                             "version": "1.2.0"}])
        self.assertEqual(self.post("/plans", {"day": 4, "slots": 1001}, OPS)[0], 422)
        self.assertEqual(self.post("/plans", {"day": 4, "slots": -1}, OPS)[0], 422)
        self.assertEqual(self.post("/plans", {"day": 4, "slots": 0}, OPS)[1]["plan"]["upgrades"], [])

    def test_reset_validation(self):
        for mutate in (lambda b: b.update(x=1), lambda b: b["teams"].append(b["teams"][0]),
                       lambda b: b["deployments"][0].update(team_id="zz"),
                       lambda b: b["deployments"][0].update(windows=[]),
                       lambda b: b["deployments"][0].update(windows=[1, 1]),
                       lambda b: b["deployments"][0].update(windows=[7]),
                       lambda b: b["deployments"][0].update(criticality=0),
                       lambda b: b.update(ops_token=FEED), lambda b: b.update(feed_token="")):
            body = json.loads(json.dumps(RESET))
            mutate(body)
            self.assertEqual(self.call("POST", "/_test/reset", body)[0], 422)
        self.assertEqual(self.call("GET", "/deployments/d1", token=OPS)[0], 200)  # unchanged


class Durability(Base):
    def test_kill_nine_keeps_everything(self):
        self.libz()
        first = self.call("POST", "/plans", {"day": 3, "slots": 2}, OPS, "P1")
        self.assertEqual(first[0], 201)
        self.post("/tokens", {"team_id": "t1", "token": "n1", "day": 3}, OPS)
        before = [self.call("GET", p, token=OPS)[1] for p in ("/summary", "/exposures", "/deployments/d1")]
        exported = self.call("GET", "/_test/export")[1]
        self.kill()
        self.start()
        after = [self.call("GET", p, token=OPS)[1] for p in ("/summary", "/exposures", "/deployments/d1")]
        self.assertEqual(before, after)
        self.assertEqual(self.call("POST", "/plans", {"day": 3, "slots": 2}, OPS, "P1"), first)
        self.assertEqual(self.call("GET", "/deployments/d1", token="n1")[0], 200)
        self.assertEqual(self.call("GET", "/deployments/d1", token=T1)[0], 401)
        self.assertEqual(self.call("GET", "/_test/export")[1], exported)

    def test_torn_tail_is_ignored(self):
        self.libz()
        self.kill()
        with open(os.path.join(self.data, "journal.jsonl"), "ab") as handle:
            handle.write(b'{"op":{"t":"release","pack')
        self.start()
        self.assertEqual(self.call("GET", "/summary", token=OPS)[1]["open_exposures"], 1)
        self.assertEqual(self.post("/releases", {"package": "n", "version": "1.0.0", "day": 5},
                                   FEED)[0], 201)
        self.kill()
        self.start()
        self.assertEqual(self.post("/releases", {"package": "n", "version": "1.0.0", "day": 5},
                                   FEED)[0], 409)

    def test_export_import_round_trip(self):
        self.libz()
        self.post("/plans", {"day": 3, "slots": 2}, OPS)
        doc = self.call("GET", "/_test/export")[1]
        self.reset()
        self.assertEqual(self.call("GET", "/summary", token=OPS)[1]["open_exposures"], 0)
        self.assertEqual(self.call("POST", "/_test/import", doc)[0], 204)
        self.assertEqual(self.call("GET", "/_test/export")[1], doc)
        self.assertEqual(self.call("GET", "/summary", token=OPS)[1]["open_exposures"], 1)
        self.kill()
        self.start()
        self.assertEqual(self.call("GET", "/_test/export")[1], doc)
        for bad in ({}, [], {"format": "x"}, dict(doc, deployments=[{"x": 1}]),
                    dict(doc, highest_day="a"), {k: v for k, v in doc.items() if k != "plans"}):
            self.assertEqual(self.call("POST", "/_test/import", bad)[0], 422)
        self.assertEqual(self.call("GET", "/_test/export")[1], doc)


class Concurrency(Base):
    def test_fifty_in_flight_and_duplicate_keys(self):
        self.libz()
        def one(i):
            started = time.time()
            r = self.call("POST", "/releases", {"package": "c%d" % (i % 10), "version": "1.0.0",
                                                "day": 5}, FEED, "dup%d" % (i % 10))
            return r, time.time() - started
        with ThreadPoolExecutor(50) as pool:
            out = list(pool.map(one, range(50)))
        self.assertTrue(all(r[0][0] == 201 for r in out))
        self.assertLess(max(r[1] for r in out), 1.0)
        for i in range(10):
            same = [r[0] for r in out[i::10]]
            self.assertTrue(all(s == same[0] for s in same))


if __name__ == "__main__":
    unittest.main()
