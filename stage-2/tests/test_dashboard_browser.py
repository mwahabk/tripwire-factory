"""Drives the dashboard page in headless Chromium against a tiny fake backend."""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
from dashboard import DASHBOARD_HTML  # noqa: E402

playwright = pytest.importorskip("playwright.sync_api")

OPS = "ops-secret"
ROWS = [{"deployment_id": f"d{i:03}", "advisory_id": f"A{i}", "ecosystem": e, "package": "libz",
         "version": "1.0", "opened_day": 0, "fix_by": 30 + i, "exploited": i % 3 == 0,
         "overdue": i % 3 == 1}
        for i, e in enumerate(["heron", "plain", "crane", "wren"] * 20)]
ROWS[0]["advisory_id"] = "<b>x</b>"


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, ctype, body):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/dashboard":
            return self._send(200, "text/html; charset=utf-8", DASHBOARD_HTML)
        if self.headers.get("Authorization") != f"Bearer {OPS}":
            return self._send(401, "application/json", json.dumps({"error": {"code": "x"}}))
        if u.path == "/summary":
            return self._send(200, "application/json", json.dumps(
                {"day": 41, "open_exposures": 80, "overdue": 9, "exploited_open": 14,
                 "risk": 187400}))
        if u.path == "/exposures":
            q = parse_qs(u.query)
            rows = [r for r in ROWS if "ecosystem" not in q or r["ecosystem"] == q["ecosystem"][0]]
            n = int(q.get("limit", ["100"])[0])
            return self._send(200, "application/json", json.dumps(
                {"exposures": rows[:n], "has_more": len(rows) > n}))
        self._send(404, "application/json", "{}")


@pytest.fixture(scope="module")
def server():
    s = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_address[1]}"
    s.shutdown()


def test_flow(server):
    with playwright.sync_playwright() as pw:
        b = pw.chromium.launch()
        page = b.new_page()
        requests = []
        page.on("request", lambda r: requests.append(r.url))
        page.goto(server + "/dashboard")
        tid = lambda t: page.get_by_test_id(t)  # noqa: E731
        assert not tid("summary-day").is_visible()
        assert not tid("dashboard-error").is_visible()
        tid("dashboard-token").fill("wrong")
        tid("dashboard-open").click()
        tid("dashboard-error").wait_for(state="visible")
        assert not tid("summary-risk").is_visible()
        assert tid("exposures").locator("> *").count() == 0
        tid("dashboard-token").fill(OPS)
        tid("dashboard-open").click()
        tid("summary-risk").wait_for(state="visible")
        assert not tid("dashboard-error").is_visible()
        assert tid("summary-day").inner_text() == "41"
        assert tid("summary-risk").inner_text() == "187400"
        assert tid("exposures").locator("> *").count() == 50
        first = tid("exposures").locator("> *").first
        assert first.get_attribute("data-testid") == "exposure-d000/<b>x</b>"
        assert "<b>" in first.inner_text()          # escaped, shown as text
        assert tid("exposure-d001/A1-package").inner_text() == "plain libz"
        assert tid("exposure-d001/A1-due").inner_text() == "31"
        assert tid("exposure-d001/A1-state").inner_text() == "overdue"
        assert tid("exposure-d003/A3-state").inner_text() == "exploited"
        assert tid("exposure-d002/A2-state").inner_text() == "open"
        opts = tid("exposures-ecosystem").locator("option")
        assert [opts.nth(i).get_attribute("value") for i in range(opts.count())] == \
            ["", "plain", "wren", "heron", "crane"]
        tid("exposures-ecosystem").select_option("heron")
        page.wait_for_function(
            "document.querySelectorAll('[data-testid=exposures] > *').length === 20")
        assert all("heron" in t for t in tid("exposures").locator(
            "[data-testid$='-package']").all_inner_texts())
        tid("dashboard-refresh").click()
        page.wait_for_timeout(300)
        assert tid("exposures").locator("> *").count() == 20
        assert tid("exposures-ecosystem").input_value() == "heron"
        assert OPS not in DASHBOARD_HTML
        assert all(u.startswith(server) for u in requests)
        b.close()
