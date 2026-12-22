"""The operations dashboard page (GET /dashboard): one self-contained HTML document.

No external host is contacted; the ops token is typed by the user and never embedded in the
page.  Everything shown is inserted with textContent (no HTML injection).
"""

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure dashboard</title>
<style>
body { font-family: system-ui, sans-serif; margin: 1.5rem; color: #1b1f24; background: #f6f7f9; }
h1 { font-size: 1.3rem; margin: 0 0 1rem; }
.bar { display: flex; gap: .5rem; align-items: center; flex-wrap: wrap; margin-bottom: 1rem; }
input, select, button { font: inherit; padding: .35rem .6rem; }
.error { color: #8a1c1c; background: #fde8e8; border: 1px solid #e3a6a6; padding: .5rem .75rem;
         border-radius: 4px; margin-bottom: 1rem; }
.cards { display: flex; gap: .75rem; flex-wrap: wrap; margin-bottom: 1rem; }
.card { background: #fff; border: 1px solid #d5d9df; border-radius: 6px; padding: .5rem .9rem;
        min-width: 8rem; }
.card b { display: block; font-size: 1.4rem; }
.card span.label { color: #5a6573; font-size: .8rem; }
table.head, .row { display: grid; grid-template-columns: 2fr 2fr 1.5fr 1.5fr 1fr 1fr; gap: .5rem;
                   padding: .3rem .6rem; }
.head { font-weight: 600; color: #5a6573; font-size: .85rem; }
.row { background: #fff; border-bottom: 1px solid #e6e9ed; }
.state-exploited { color: #8a1c1c; font-weight: 600; }
.state-overdue { color: #8a5a00; font-weight: 600; }
[hidden] { display: none !important; }
</style>
</head>
<body>
<h1>Exposure dashboard</h1>
<div class="bar">
  <label>Ops token <input type="text" id="token" data-testid="dashboard-token"
         autocomplete="off" spellcheck="false"></label>
  <button type="button" id="open" data-testid="dashboard-open">Open</button>
  <button type="button" id="refresh" data-testid="dashboard-refresh">Refresh</button>
</div>
<div class="error" id="error" data-testid="dashboard-error" role="alert" hidden></div>
<div id="fleet" hidden>
  <div class="cards">
    <div class="card"><span class="label">Day</span><b id="s-day" data-testid="summary-day"></b></div>
    <div class="card"><span class="label">Open exposures</span><b id="s-open"
         data-testid="summary-open-exposures"></b></div>
    <div class="card"><span class="label">Overdue</span><b id="s-overdue"
         data-testid="summary-overdue"></b></div>
    <div class="card"><span class="label">Exploited open</span><b id="s-exploited"
         data-testid="summary-exploited-open"></b></div>
    <div class="card"><span class="label">Risk</span><b id="s-risk" data-testid="summary-risk"></b></div>
  </div>
  <div class="bar">
    <label>Ecosystem
      <select id="eco" data-testid="exposures-ecosystem">
        <option value="">All ecosystems</option>
        <option value="plain">plain</option>
        <option value="wren">wren</option>
        <option value="heron">heron</option>
        <option value="crane">crane</option>
      </select>
    </label>
  </div>
  <div class="head row"><span>Deployment / advisory</span><span>Package</span><span>Version</span>
    <span>Fix by</span><span>State</span><span></span></div>
  <div id="exposures" data-testid="exposures"></div>
</div>
<script>
(function () {
  "use strict";
  var tokenInput = document.getElementById("token");
  var errorBox = document.getElementById("error");
  var fleet = document.getElementById("fleet");
  var eco = document.getElementById("eco");
  var rows = document.getElementById("exposures");
  var token = "";
  var seq = 0;

  function showError(message) {
    fleet.hidden = true;
    rows.textContent = "";
    errorBox.textContent = message;
    errorBox.hidden = false;
  }

  function api(path, tok) {
    return fetch(path, { headers: { "Authorization": "Bearer " + tok }, cache: "no-store" })
      .then(function (resp) {
        return resp.json().then(function (body) { return { status: resp.status, body: body }; },
                                function () { return { status: resp.status, body: null }; });
      });
  }

  function put(id, value) {
    document.getElementById(id).textContent = String(value);
  }

  function cell(parent, text, testid, cls) {
    var el = document.createElement("span");
    el.textContent = text;
    if (testid) { el.setAttribute("data-testid", testid); }
    if (cls) { el.className = cls; }
    parent.appendChild(el);
    return el;
  }

  function render(summary, exposures) {
    put("s-day", summary.day);
    put("s-open", summary.open_exposures);
    put("s-overdue", summary.overdue);
    put("s-exploited", summary.exploited_open);
    put("s-risk", summary.risk);
    rows.textContent = "";
    exposures.slice(0, 50).forEach(function (e) {
      var id = "exposure-" + e.deployment_id + "/" + e.advisory_id;
      var state = e.exploited ? "exploited" : (e.overdue ? "overdue" : "open");
      var row = document.createElement("div");
      row.className = "row";
      row.setAttribute("data-testid", id);
      cell(row, e.deployment_id + " / " + e.advisory_id, null);
      cell(row, e.ecosystem + " " + e.package, id + "-package");
      cell(row, String(e.version), id + "-version");
      cell(row, String(e.fix_by), id + "-due");
      cell(row, state, id + "-state", "state-" + state);
      rows.appendChild(row);
    });
    errorBox.hidden = true;
    errorBox.textContent = "";
    fleet.hidden = false;
  }

  function load(tok) {
    var mine = ++seq;
    var query = "/exposures?limit=50" + (eco.value ? "&ecosystem=" + encodeURIComponent(eco.value) : "");
    return api("/summary", tok).then(function (s) {
      if (mine !== seq) { return; }
      if (s.status !== 200 || !s.body || typeof s.body.day !== "number") {
        token = "";
        showError(s.status === 401 || s.status === 403
          ? "That token is not the ops token."
          : "Could not read the fleet (status " + s.status + ").");
        return;
      }
      return api(query, tok).then(function (x) {
        if (mine !== seq) { return; }
        if (x.status !== 200 || !x.body || !Array.isArray(x.body.exposures)) {
          token = "";
          showError("Could not read the exposures (status " + x.status + ").");
          return;
        }
        token = tok;
        render(s.body, x.body.exposures);
      });
    }, function () {
      if (mine === seq) { token = ""; showError("The service could not be reached."); }
    });
  }

  document.getElementById("open").addEventListener("click", function () {
    load(tokenInput.value.trim());
  });
  document.getElementById("refresh").addEventListener("click", function () {
    load(token || tokenInput.value.trim());
  });
  eco.addEventListener("change", function () {
    if (token) { load(token); }
  });
  tokenInput.addEventListener("keydown", function (ev) {
    if (ev.key === "Enter") { load(tokenInput.value.trim()); }
  });
})();
</script>
</body>
</html>
"""
