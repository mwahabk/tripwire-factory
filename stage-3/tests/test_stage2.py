"""Stage 2 behaviour over HTTP: ecosystems, shared slots, yanks, freezes, import of a stage-1
export and the dashboard route. Run from stage-2/:  python3 -m unittest tests.test_stage2"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_api import (Base, FEED, OPS, RESET, SCAN, T1, T2, free_port)  # noqa: E402

STAGE1 = os.environ.get("STAGE1_DIR", "/mnt/c/df/band-work/result/stage-1")


def adv(aid, eco, package, lo, hi, day=0, severity=50):
    return {"advisory_id": aid, "ecosystem": eco, "package": package, "severity": severity,
            "likelihood": 10, "day": day, "ranges": [{"introduced": lo, "fixed": hi}]}


class Ecosystems(Base):
    def release(self, eco, package, version, day=0, **more):  # eco None: leave it out
        body = {"package": package, "version": version, "day": day, **more}
        if eco:
            body["ecosystem"] = eco
        return self.post("/releases", body, FEED)

    def test_default_and_invalid_ecosystem(self):
        r = self.release(None, "libz", "1.0.0")
        self.assertEqual(r, (201, {"release": {"ecosystem": "plain", "package": "libz",
                                               "version": "1.0.0", "day": 0, "requires": []}}))
        for bad in ("Wren", "WREN", "", "deb", 5, None, ["wren"], True):  # None is JSON null
            r = self.post("/releases", {"ecosystem": bad, "package": "libz", "version": "1.0.0", "day": 0}, FEED)
            self.assertEqual(r[0], 422, bad)
        self.assertEqual(self.release("plain", "libz", "1.0.0")[0], 409)   # same as default

    def test_packages_are_per_ecosystem_and_versions_per_syntax(self):
        self.assertEqual(self.release("heron", "libz", "2.0")[0], 201)
        self.assertEqual(self.release("crane", "libz", "2.0")[0], 201)
        self.assertEqual(self.release("plain", "libz", "2.0.0")[0], 201)
        self.assertEqual(self.release("wren", "libz", "2.0.0-rc.1+b5")[0], 201)
        for eco, text in (("plain", "2.0"), ("wren", "2.0"), ("heron", "2.0.0.0.0.0"),
                          ("heron", "1.0rc"), ("crane", "a1"), ("crane", "1.0-"),
                          ("plain", "1.0.0" + "0" * 70), ("heron", "1.0\u00e9")):
            self.assertEqual(self.release(eco, "libz", text)[0], 422, (eco, text))
        # the same version written differently is the same version
        for eco, text in (("heron", "2.0.0"), ("heron", "0!2"), ("crane", "0:2.0-0"),
                          ("crane", "2.00"), ("wren", "2.0.0-rc.1+other")):
            r = self.release(eco, "libz", text)
            self.assertEqual((r[0], self.code(r)), (409, "already_released"), (eco, text))

    def test_scan_text_exposure_and_plan(self):
        self.release("heron", "libz", "1.0")
        self.release("heron", "libz", "2.0")
        self.release("plain", "libz", "1.0.0")
        self.assertEqual(self.post("/advisories", adv("A1", "heron", "libz", "1.0", "2.0"),
                                   FEED)[1]["advisory"]["ecosystem"], "heron")
        scan = self.post("/deployments/d2/scans", {"day": 1, "packages": [
            {"ecosystem": "heron", "package": "libz", "version": "1.0.0"},
            {"package": "libz", "version": "1.0.0"}, {"ecosystem": "crane", "package": "a", "version": "1"}]},
                         SCAN)
        self.assertEqual(scan[0], 409)                                  # crane a 1 not released
        scan = self.post("/deployments/d2/scans", {"day": 1, "packages": [
            {"package": "libz", "version": "1.0.0"},
            {"ecosystem": "heron", "package": "libz", "version": "1.0.0"}]}, SCAN)
        self.assertEqual([(p["ecosystem"], p["version"]) for p in scan[1]["deployment"]["packages"]],
                         [("heron", "1.0.0"), ("plain", "1.0.0")])
        self.assertEqual(self.post("/deployments/d2/scans", {"day": 1, "packages": [
            {"package": "libz", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]}, SCAN)[0], 422)
        e = self.call("GET", "/exposures", token=OPS)[1]["exposures"]
        self.assertEqual([(x["ecosystem"], x["package"], x["version"]) for x in e],
                         [("heron", "libz", "1.0.0")])                    # as the scan wrote it
        self.assertEqual(len(self.call("GET", "/exposures?ecosystem=heron", token=OPS)[1]["exposures"]), 1)
        self.assertEqual(self.call("GET", "/exposures?ecosystem=plain", token=OPS)[1]["exposures"], [])
        for q in ("ecosystem=Heron", "ecosystem=", "ecosystem=deb"):
            self.assertEqual(self.call("GET", "/exposures?" + q, token=OPS)[0], 422, q)
        plan = self.post("/plans", {"day": 1, "slots": 3}, OPS)[1]["plan"]
        self.assertEqual(plan["upgrades"], [{"deployment_id": "d2", "ecosystem": "heron",
                                             "package": "libz", "version": "2.0"}])

    def test_shared_slots(self):
        for eco, vers in (("heron", ("1.0", "2.0", "2.1")), ("plain", ("1.0.0", "2.0.0"))):
            for ver in vers:
                self.release(eco, "libz", ver)
        self.post("/advisories", adv("H", "heron", "libz", "1.0", "2.0"), FEED)
        self.post("/advisories", adv("P", "plain", "libz", "1.0.0", "2.0.0"), FEED)
        for dep in ("d1", "d2"):
            self.post("/deployments/%s/scans" % dep, {"day": 1, "packages": [
                {"ecosystem": "heron", "package": "libz", "version": "1.0"},
                {"package": "libz", "version": "1.0.0"}]}, SCAN)
        # day 7 (d1 window 0, d2 every day): the heron upgrades to 2.0 of both share one slot
        plan = self.post("/plans", {"day": 7, "slots": 1}, OPS)[1]["plan"]
        self.assertEqual([(u["deployment_id"], u["ecosystem"]) for u in plan["upgrades"]],
                         [("d1", "heron"), ("d2", "heron")])
        self.assertEqual(len({u["version"] for u in plan["upgrades"]}), 1)   # one version, one slot
        plan = self.post("/plans", {"day": 8, "slots": 1}, OPS)[1]["plan"]   # d2 only now
        self.assertEqual(len(plan["upgrades"]), 1)


class YanksAndFreezes(Base):
    def setUp(self):
        super().setUp()
        for ver in ("1.0", "2.0", "2.1", "3.0"):
            self.post("/releases", {"ecosystem": "heron", "package": "libz", "version": ver, "day": 0}, FEED)
        self.post("/advisories", adv("H", "heron", "libz", "1.0", "2.0"), FEED)
        for dep in ("d1", "d2"):
            self.post("/deployments/%s/scans" % dep, {"day": 1, "packages": [
                {"ecosystem": "heron", "package": "libz", "version": "1.0"}]}, SCAN)

    def yank(self, text, day=2, token=FEED, eco="heron"):
        return self.post("/yanks", {"ecosystem": eco, "package": "libz", "version": text, "day": day}, token)

    def test_yank(self):
        self.assertEqual(self.yank("2.0.0")[1], {"yank": {"ecosystem": "heron", "package": "libz",
                                                          "version": "2.0", "day": 2}})
        r = self.yank("2.0")
        self.assertEqual((r[0], self.code(r)), (409, "already_yanked"))
        r = self.yank("9.0")
        self.assertEqual((r[0], self.code(r)), (409, "unknown_release"))
        self.assertEqual(self.yank("2.1", token=OPS)[0], 403)
        self.assertEqual(self.post("/yanks", {"package": "libz", "version": "1.0.0", "day": 2}, FEED)[0], 409)
        self.assertEqual(self.yank("x")[0], 422)
        self.assertEqual(self.yank("2.1", day=1)[0], 409)                 # stale
        plan = self.post("/plans", {"day": 7, "slots": 5}, OPS)[1]["plan"]
        self.assertTrue({u["version"] for u in plan["upgrades"]} <= {"2.1", "3.0"}, plan)
        # a scan may still report the yanked release
        self.assertEqual(self.post("/deployments/d1/scans", {"day": 8, "packages": [
            {"ecosystem": "heron", "package": "libz", "version": "2.0"}]}, SCAN)[0], 200)

    def test_yank_survives_restart_and_export(self):
        self.yank("2.0")
        doc = self.call("GET", "/_test/export")[1]
        self.kill()
        self.start()
        self.assertEqual(self.call("GET", "/_test/export")[1], doc)
        r = self.yank("2.0.0", day=3)
        self.assertEqual(self.code(r), "already_yanked")
        self.reset()
        self.assertEqual(self.call("POST", "/_test/import", doc)[0], 204)
        self.assertEqual(self.code(self.yank("2.0", day=4)), "already_yanked")

    def freeze(self, dep, a, b, day, token=OPS):
        return self.post("/freezes", {"deployment_id": dep, "from": a, "until": b, "day": day}, token)

    def test_freezes(self):
        self.assertEqual(self.freeze("d2", 9, 10, 2)[1], {"freeze": {
            "deployment_id": "d2", "from": 9, "until": 10, "day": 2}})
        self.assertEqual(self.freeze("d2", 20, 20, 2, token=T2)[0], 201)       # own team
        self.assertEqual(self.freeze("d2", 21, 21, 2, token=T1)[0], 404)       # another team's
        self.assertEqual(self.freeze("zz", 21, 21, 2)[0], 404)
        self.assertEqual(self.freeze("d2", 21, 21, 2, token=FEED)[0], 403)
        self.assertEqual(self.freeze("d2", 1, 21, 2)[0], 422)                  # from < day
        self.assertEqual(self.freeze("d2", 5, 4, 2)[0], 422)                   # until < from
        for day, upgrades in ((8, 1), (9, 0), (10, 0), (11, 1), (20, 0)):
            plan = self.post("/plans", {"day": day, "slots": 1}, OPS)[1]["plan"]
            ups = [u for u in plan["upgrades"] if u["deployment_id"] == "d2"]
            if day == 8:
                self.assertEqual(len(ups), 1)
            elif day == 11:
                self.assertEqual(len(ups), 0 if plan["upgrades"] and plan["upgrades"][0]["deployment_id"] == "d1" else 1)
            else:
                self.assertEqual(ups, [], day)


class Import(Base):
    def test_stage_1_export_continues_here(self):
        if not os.path.isdir(STAGE1):
            self.skipTest("no stage-1 build at %s" % STAGE1)
        port, data = free_port(), tempfile.mkdtemp()
        proc = subprocess.Popen([sys.executable, "-m", "app.main"], cwd=STAGE1,
                                env=dict(os.environ, DATA_DIR=data, PORT=str(port)))
        self.addCleanup(proc.wait)
        self.addCleanup(proc.terminate)

        def old(method, path, body=None, token=None, key=None):
            req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), method=method,
                                         data=None if body is None else json.dumps(body).encode())
            for name, value in (("Authorization", token and "Bearer " + token), ("Idempotency-Key", key)):
                if value:
                    req.add_header(name, value)
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    raw = resp.read()
                    return resp.status, raw
            except urllib.error.HTTPError as err:
                return err.code, err.read()

        for _ in range(100):
            try:
                old("GET", "/health")
                break
            except OSError:
                import time
                time.sleep(0.05)
        self.assertEqual(old("POST", "/_test/reset", RESET)[0], 204)
        sent = [("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, FEED, "r1"),
                ("/releases", {"package": "libz", "version": "1.2.0", "day": 0}, FEED, "r2"),
                ("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, FEED, "r3"),   # refusal
                ("/advisories", {"advisory_id": "A1", "package": "libz", "severity": 75,
                                 "likelihood": 100, "day": 1,
                                 "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}]}, FEED, "a1"),
                ("/deployments/d1/scans", {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
                 SCAN, "s1"),
                ("/tokens", {"team_id": "t1", "token": "t1-new", "day": 2}, OPS, "k1"),
                ("/plans", {"day": 3, "slots": 1}, OPS, "p3")]
        first = [old("POST", path, body, token, key) for path, body, token, key in sent]
        self.assertEqual(first[2][0], 409)
        doc = json.loads(old("GET", "/_test/export")[1])
        self.assertEqual(self.call("POST", "/_test/import", doc)[0], 204)
        # every response completed before the export is repeated exactly as it was
        for (path, body, token, key), (status, raw) in zip(sent, first):
            req = urllib.request.Request("http://127.0.0.1:%d%s" % (self.port, path), method="POST",
                                         data=json.dumps(body).encode())
            req.add_header("Authorization", "Bearer " + (token if token != OPS or "t1-new" else token))
            req.add_header("Idempotency-Key", key)
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    got = (resp.status, resp.read())
            except urllib.error.HTTPError as err:
                got = (err.code, err.read())
            self.assertEqual(got, (status, raw), path)
        # the quarter continues: the exposure is there, in plain, and a plan upgrades it
        e = self.call("GET", "/exposures", token="t1-new")[1]["exposures"]
        self.assertEqual([(x["ecosystem"], x["package"], x["version"], x["opened_day"]) for x in e],
                         [("plain", "libz", "1.0.0", 2)])
        self.assertEqual(self.call("GET", "/deployments/d1", token="t1-new")[1]["deployment"]["packages"],
                         [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
        plan = self.post("/plans", {"day": 7, "slots": 1}, OPS)[1]["plan"]
        self.assertEqual(plan["upgrades"], [{"deployment_id": "d1", "ecosystem": "plain",
                                             "package": "libz", "version": "1.2.0"}])
        self.assertEqual(self.post("/yanks", {"package": "libz", "version": "1.2.0", "day": 7}, FEED)[0], 200)
        # a restart keeps the imported state
        before = self.call("GET", "/_test/export")[1]
        self.kill()
        self.start()
        self.assertEqual(self.call("GET", "/_test/export")[1], before)
        for bad in (dict(doc, extra=1), dict(doc, format="exposure-state-9"),
                    dict(doc, releases=doc["releases"][1:])):
            self.assertEqual(self.call("POST", "/_test/import", bad)[0], 422)
        self.assertEqual(self.call("GET", "/_test/export")[1], before)


class Dashboard(Base):
    def test_page_needs_no_token(self):
        req = urllib.request.Request("http://127.0.0.1:%d/dashboard" % self.port)
        with urllib.request.urlopen(req, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            self.assertTrue(resp.headers["Content-Type"].startswith("text/html"))


if __name__ == "__main__":
    unittest.main()
