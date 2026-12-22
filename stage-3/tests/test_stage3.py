"""Stage 3 behaviour over HTTP: requirements, via, as_of, import of a stage-2 export.
Run from stage-3/:  python3 -m unittest tests.test_stage3"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_api import Base, FEED, OPS, RESET, SCAN, T1  # noqa: E402


def adv(aid, package, lo, hi, day=0, eco="wren", severity=50):
    return {"advisory_id": aid, "ecosystem": eco, "package": package, "severity": severity,
            "likelihood": 10, "day": day, "ranges": [{"introduced": lo, "fixed": hi}]}


def req(package, lo, hi):
    return {"package": package, "range": {"introduced": lo, "fixed": hi}}


class Requirements(Base):
    def release(self, package, version, requires=None, day=0, **more):
        body = {"ecosystem": "wren", "package": package, "version": version, "day": day, **more}
        if requires is not None:
            body["requires"] = requires
        return self.post("/releases", body, FEED)

    def test_requires_validation_and_record(self):
        r = self.release("app", "1.0.0", [req("libz", "1.0.0", "2.0.0")])
        self.assertEqual(r[0], 201)
        self.assertEqual(r[1]["release"]["requires"], [req("libz", "1.0.0", "2.0.0")])
        self.assertEqual(self.release("libz", "1.0.0")[1]["release"]["requires"], [])
        bad = ([req("app", "1.0.0", None)], [req("a", None, None), req("a", None, None)],
               [req("a", "2.0.0", "1.0.0")], [req("a", "x", None)], [req("A", None, None)],
               [dict(req("a", None, None), extra=1)], [{"package": "a"}], "x", {},
               [req("p%d" % i, None, None) for i in range(11)],
               [{"package": "a", "range": {"introduced": None}}])
        for requires in bad:
            self.assertEqual(self.release("app", "2.0.0", requires)[0], 422, requires)
        ok = [req("p%d" % i, None, None) for i in range(10)]
        self.assertEqual(self.release("app", "3.0.0", ok)[0], 201)
        # a range is read in the ecosystem's order: wren pre-release
        self.assertEqual(self.release("app", "4.0.0", [req("a", "1.0.0-rc.1", "1.0.0")])[0], 201)
        # requires is part of the idempotency body
        body = {"package": "k", "version": "1.0.0", "day": 0}
        a = self.call("POST", "/releases", dict(body, requires=[]), FEED, "same")
        b = self.call("POST", "/releases", body, FEED, "same")
        self.assertEqual((a[0], b[0]), (201, 409))
        self.assertEqual(b[1]["error"]["code"], "idempotency_key_reuse")

    def fleet(self):
        for pkg, ver, requires in (("libz", "1.0.0", None), ("libz", "1.1.0", None),
                                   ("api", "1.0.0", [req("libz", "1.0.0", "1.1.0")]),
                                   ("worker", "1.0.0", [req("libz", "1.0.0", "1.1.0")]),
                                   ("solo", "1.0.0", None), ("a", "1.0.0", [req("b", None, None)]),
                                   ("b", "1.0.0", [req("a", None, None)])):
            self.assertEqual(self.release(pkg, ver, requires)[0], 201)
        self.assertEqual(self.post("/advisories", adv("L", "libz", "1.0.0", "1.1.0"), FEED)[0], 201)
        self.assertEqual(self.post("/advisories", adv("B", "b", None, None), FEED)[0], 201)
        self.assertEqual(self.post("/deployments/d1/scans", {"day": 1, "packages": [
            {"ecosystem": "wren", "package": p, "version": v} for p, v in
            (("libz", "1.0.0"), ("api", "1.0.0"), ("worker", "1.0.0"), ("solo", "1.0.0"),
             ("a", "1.0.0"), ("b", "1.0.0"))]}, SCAN)[0], 200)

    def test_via(self):
        self.fleet()
        rows = {e["advisory_id"]: e for e in self.call("GET", "/exposures", token=OPS)[1]["exposures"]}
        self.assertEqual(rows["L"]["via"], ["api", "worker"])
        self.assertEqual(rows["B"]["via"], [])            # a cycle: neither is top-level
        # drop api and worker: libz is top-level itself
        self.post("/deployments/d1/scans", {"day": 2, "packages": [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]}, SCAN)
        rows = self.call("GET", "/exposures", token=OPS)[1]["exposures"]
        self.assertEqual([(e["advisory_id"], e["via"]) for e in rows], [("L", ["libz"])])

    def test_as_of(self):
        self.fleet()                                        # day 1: L and B open on d1
        self.post("/advisories/L/exploited", {"day": 3}, FEED)
        self.post("/deployments/d1/changes", {"day": 4, "criticality": 5}, OPS)
        self.post("/deployments/d1/scans", {"day": 5, "packages": [
            {"ecosystem": "wren", "package": "libz", "version": "1.1.0"}]}, SCAN)   # closes L, B
        now = self.call("GET", "/summary", token=OPS)[1]
        self.assertEqual((now["day"], now["open_exposures"]), (5, 0))
        for day, want in ((0, 0), (1, 2), (2, 2), (3, 2), (4, 2), (5, 0)):
            self.assertEqual(self.call("GET", "/summary?as_of=%d" % day, token=OPS)[1]["open_exposures"], want, day)
        s3 = self.call("GET", "/summary?as_of=3", token=OPS)[1]
        self.assertEqual(s3, {"day": 3, "open_exposures": 2, "overdue": 0, "exploited_open": 1,
                              "risk": 3 * 50 * 10 + 3 * 50})
        s4 = self.call("GET", "/summary?as_of=4", token=OPS)[1]
        self.assertEqual(s4["risk"], 5 * 50 * 10 + 5 * 50)
        rows = self.call("GET", "/exposures?as_of=2", token=T1)[1]["exposures"]
        self.assertEqual([(e["advisory_id"], e["version"], e["via"], e["exploited"]) for e in rows],
                         [("B", "1.0.0", [], False), ("L", "1.0.0", ["api", "worker"], False)])
        self.assertTrue(self.call("GET", "/exposures?as_of=3&deployment_id=d1&ecosystem=wren", token=OPS)[1]["exposures"][1]["exploited"])
        d = self.call("GET", "/deployments/d1?as_of=3", token=OPS)[1]["deployment"]
        self.assertEqual((d["criticality"], d["last_scan_day"], len(d["packages"])), (3, 1, 6))
        d = self.call("GET", "/deployments/d1?as_of=0", token=OPS)[1]["deployment"]
        self.assertEqual((d["last_scan_day"], d["packages"]), (None, []))
        d = self.call("GET", "/deployments/d1?as_of=5", token=OPS)[1]["deployment"]
        self.assertEqual((d["criticality"], d["last_scan_day"], len(d["packages"])), (5, 5, 1))
        for q in ("as_of=6", "as_of=-1", "as_of=x", "as_of=", "as_of=1.5", "as_of=1&limit=0"):
            self.assertEqual(self.call("GET", "/exposures?" + q, token=OPS)[0], 422, q)
            if "limit" not in q:
                self.assertEqual(self.call("GET", "/summary?" + q, token=OPS)[0], 422, q)
        self.assertEqual(self.call("GET", "/deployments/d1?as_of=6", token=OPS)[0], 422)
        self.assertEqual(self.call("GET", "/deployments/d2?as_of=1", token=T1)[0], 404)

    def test_as_of_survives_restart_and_export(self):
        self.fleet()
        self.post("/deployments/d1/scans", {"day": 5, "packages": []}, SCAN)
        before = [self.call("GET", "/summary?as_of=%d" % d, token=OPS)[1] for d in range(6)]
        doc = self.call("GET", "/_test/export")[1]
        self.kill()
        self.start()
        self.assertEqual([self.call("GET", "/summary?as_of=%d" % d, token=OPS)[1] for d in range(6)], before)
        self.reset()
        self.assertEqual(self.call("POST", "/_test/import", doc)[0], 204)
        self.assertEqual([self.call("GET", "/summary?as_of=%d" % d, token=OPS)[1] for d in range(6)], before)


class Stage2Import(Base):
    def test_import_of_a_stage_2_export(self):
        stage2 = os.environ.get("STAGE2_DIR", "/mnt/c/df/band-work/result/stage-2")
        if not os.path.isdir(stage2):
            self.skipTest("no stage-2 build")
        import json, subprocess, tempfile, time, urllib.request  # noqa: E401
        from test_api import free_port
        port = free_port()
        proc = subprocess.Popen([sys.executable, "-m", "app.main"], cwd=stage2,
                                env=dict(os.environ, DATA_DIR=tempfile.mkdtemp(), PORT=str(port)))
        self.addCleanup(proc.wait)
        self.addCleanup(proc.terminate)

        def old(method, path, body=None, token=None, key=None):
            r = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), method=method,
                                       data=None if body is None else json.dumps(body).encode())
            for k, v in (("Authorization", token and "Bearer " + token), ("Idempotency-Key", key)):
                if v:
                    r.add_header(k, v)
            try:
                with urllib.request.urlopen(r, timeout=5) as resp:
                    return resp.status, resp.read()
            except urllib.error.HTTPError as err:
                return err.code, err.read()
        for _ in range(100):
            try:
                old("GET", "/health")
                break
            except OSError:
                time.sleep(0.05)
        old("POST", "/_test/reset", RESET)
        sent = [("/releases", {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 0}, FEED, "r1"),
                ("/releases", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0}, FEED, "r2"),
                ("/releases", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 0}, FEED, "r3"),
                ("/advisories", adv("A1", "libz", "1.0", "2.0", day=1, eco="heron"), FEED, "a1"),
                ("/deployments/d1/scans", {"day": 4, "packages": [
                    {"ecosystem": "heron", "package": "libz", "version": "1.0.0"}]}, SCAN, "s1"),
                ("/plans", {"day": 4, "slots": 1}, OPS, "p1")]
        first = [old("POST", p, b, t, k) for p, b, t, k in sent]
        doc = json.loads(old("GET", "/_test/export")[1])
        self.assertEqual(self.call("POST", "/_test/import", doc)[0], 204)
        for (path, body, token, key), want in zip(sent, first):
            r = urllib.request.Request("http://127.0.0.1:%d%s" % (self.port, path), method="POST",
                                       data=json.dumps(body).encode())
            r.add_header("Authorization", "Bearer " + token)
            r.add_header("Idempotency-Key", key)
            try:
                with urllib.request.urlopen(r, timeout=5) as resp:
                    got = (resp.status, resp.read())
            except urllib.error.HTTPError as err:
                got = (err.code, err.read())
            self.assertEqual(got, want, path)
        # as_of below the document's highest day is refused; at or above it works
        self.assertEqual(self.call("GET", "/summary?as_of=3", token=OPS)[0], 422)
        self.assertEqual(self.call("GET", "/summary?as_of=4", token=OPS)[1]["open_exposures"], 1)
        e = self.call("GET", "/exposures", token=OPS)[1]["exposures"]
        self.assertEqual((e[0]["version"], e[0]["via"], e[0]["opened_day"]), ("1.0.0", ["libz"], 4))
        self.assertEqual(self.call("GET", "/deployments/d1?as_of=4", token=OPS)[1]["deployment"]["last_scan_day"], 4)
        self.assertEqual(self.post("/releases", {"package": "x", "version": "1.0.0", "day": 5,
                                                 "requires": []}, FEED)[0], 201)


if __name__ == "__main__":
    unittest.main()
