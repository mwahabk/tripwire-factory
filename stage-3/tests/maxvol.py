"""Fill a service to the spec's maximum volume and time the heavy requests.
usage: python3 maxvol.py BASE_URL   (standard library only)"""
import json
import random
import sys
import time
import urllib.request

BASE = sys.argv[1].rstrip("/")
rng = random.Random(1)


def call(method, path, body=None, token=None, key=None):
    req = urllib.request.Request(BASE + path, method=method,
                                 data=None if body is None else json.dumps(body).encode())
    if token:
        req.add_header("Authorization", "Bearer " + token)
    if key:
        req.add_header("Idempotency-Key", key)
    started = time.time()
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            out = (resp.status, resp.read())
    except urllib.error.HTTPError as err:
        out = (err.code, err.read())
    return out[0], out[1], time.time() - started


deps = [{"deployment_id": "d%d" % i, "team_id": "t%d" % (i % 20), "criticality": 1 + i % 5,
         "windows": list(range(7))} for i in range(300)]
reset = {"teams": [{"team_id": "t%d" % i, "token": "tt%d" % i} for i in range(20)],
         "deployments": deps, "feed_token": "F", "scanner_token": "S", "ops_token": "O"}
assert call("POST", "/_test/reset", reset)[0] == 204
n = 0


def post(path, body, token):
    global n
    n += 1
    status, raw, took = call("POST", path, body, token, "k%d" % n)
    assert status in (200, 201), (path, status, raw[:200])
    return took


def versions(eco, i):
    return {"plain": "%d.%d.0" % (1 + i // 10, i % 10), "wren": "%d.%d.0-rc.%d" % (1 + i // 10, i % 10, i % 3),
            "heron": "%d.%d" % (1 + i // 10, i % 10), "crane": "%d.%d-%d" % (1 + i // 10, i % 10, i % 3)}[eco]


ecos = ("plain", "wren", "heron", "crane")
pkgs = [(ecos[i % 4], "p%d" % i) for i in range(100)]
released = {}
for idx, (eco, name) in enumerate(pkgs):
    released[(eco, name)] = []
    for i in range(30):
        text = versions(eco, i)
        body = {"ecosystem": eco, "package": name, "version": text, "day": 0}
        if i % 3 == 0:                        # requirements on another package of the ecosystem
            body["requires"] = [{"package": "p%d" % ((idx + 4) % 100),
                                 "range": {"introduced": None, "fixed": None}}]
        post("/releases", body, "F")
        released[(eco, name)].append(text)
for a in range(600):
    eco, name = pkgs[rng.randrange(100)]
    vs = released[(eco, name)]
    lo = rng.randrange(0, 25)
    post("/advisories", {"advisory_id": "A%d" % a, "ecosystem": eco, "package": name,
                         "ranges": [{"introduced": vs[lo], "fixed": vs[lo + rng.randrange(1, 5)]}],
                         "severity": rng.randrange(0, 101), "likelihood": rng.randrange(0, 1001),
                         "day": 1}, "F")
slow = 0
for d in range(300):
    chosen = rng.sample(pkgs, 30)
    post("/deployments/d%d/scans" % d, {"day": 2, "packages": [
        {"ecosystem": e, "package": p, "version": released[(e, p)][rng.randrange(0, 12)]}
        for e, p in chosen]}, "S")
print("exposures", json.loads(call("GET", "/summary", token="O")[1])["open_exposures"])
for label, method, path, body, token in (
        ("summary", "GET", "/summary", None, "O"), ("dashboard", "GET", "/dashboard", None, None),
        ("exposures500", "GET", "/exposures?limit=500", None, "O"),
        ("exposures-team", "GET", "/exposures?limit=500", None, "tt1"),
        ("exposures-as_of", "GET", "/exposures?limit=500&as_of=2", None, "O"),
        ("summary-as_of", "GET", "/summary?as_of=2", None, "O"),
        ("deployment-as_of", "GET", "/deployments/d7?as_of=2", None, "O"),
        ("plan1000", "POST", "/plans", {"day": 3, "slots": 1000}, "O"),
        ("plan0", "POST", "/plans", {"day": 4, "slots": 0}, "O"),
        ("export", "GET", "/_test/export", None, None)):
    status, raw, took = call(method, path, body, token, "plan-" + label)
    print("%-15s %d %6.3fs %8d bytes" % (label, status, took, len(raw)))
