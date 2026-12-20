#!/usr/bin/env python3
"""
TrueIntent Stage-II Persistent Admin Security Dashboard (WS7).

Backed by AuditLogger's SQLite (WAL) + HMAC-SHA256-chained JSONL store.
Provides:
  - GET /                    Clean dark-mode admin dashboard UI
  - GET /api/summary         Live KPIs + breakdowns by direction, TLS lib, layer
  - GET /api/events          Paginated, searchable, filterable audit events
  - GET /api/export          CSV or JSON compliance export (?format=csv|json)
  - GET /api/integrity/verify Full HMAC chain integrity check
  - GET /metrics             Real Prometheus metrics (no hardcoded placeholders)
  - GET /stream              SSE live feed backed by SQLite
  - POST /events             Ingests inspection pipeline events into persistent store
"""

import base64
import http.server
import json
import os
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'module3-policy'))
from auth import get_auth_manager
from audit_logger import get_audit_logger

PORT = int(os.environ.get("TRUEINTENT_DASH_PORT", 5000))
_auth_manager = None
audit_logger = get_audit_logger()


def _get_auth():
    global _auth_manager
    if _auth_manager is None:
        _auth_manager = get_auth_manager()
    return _auth_manager

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>TrueIntent — MCP Security Console</title>
<style>
  :root {
    --bg: #07090f;
    --surface: #0e121b;
    --surface-2: #141925;
    --border: rgba(255,255,255,0.08);
    --border-hover: rgba(56,189,248,0.35);
    --text: #f1f5f9;
    --muted: #8b96a8;
    --accent: #38bdf8;
    --accent-soft: rgba(56,189,248,0.12);
    --allow: #22c55e;
    --allow-soft: rgba(34,197,94,0.12);
    --redact: #f59e0b;
    --redact-soft: rgba(245,158,11,0.14);
    --block: #f43f5e;
    --block-soft: rgba(244,63,94,0.14);
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 0;
    background: radial-gradient(circle at 80% -10%, rgba(56,189,248,0.09), transparent 45%), var(--bg);
    color: var(--text);
    font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    -webkit-font-smoothing: antialiased;
  }
  .wrap { max-width: 1320px; margin: 0 auto; padding: 28px 28px 56px; }
  header {
    display: flex; align-items: center; justify-content: space-between;
    padding-bottom: 20px; margin-bottom: 24px;
    border-bottom: 1px solid var(--border);
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .logo {
    width: 34px; height: 34px; border-radius: 10px;
    background: linear-gradient(135deg, #0ea5e9, #6366f1);
    display: grid; place-items: center; font-weight: 700; font-size: 16px;
    box-shadow: 0 0 24px rgba(56,189,248,0.28);
  }
  .brand h1 { margin: 0; font-size: 17px; letter-spacing: -0.02em; }
  .brand p { margin: 2px 0 0; font-size: 12px; color: var(--muted); }
  .actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .pill {
    display: inline-flex; align-items: center; gap: 7px;
    padding: 6px 12px; border-radius: 999px; font-size: 12px; font-weight: 500;
    border: 1px solid var(--border); background: var(--surface); color: var(--text);
  }
  .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--allow); box-shadow: 0 0 8px var(--allow); }
  .btn {
    cursor: pointer; border: 1px solid var(--border); background: var(--surface);
    color: var(--text); padding: 7px 13px; border-radius: 999px; font-size: 12px; font-weight: 500;
    transition: border-color .15s, background .15s; text-decoration: none;
  }
  .btn:hover { border-color: var(--border-hover); background: var(--surface-2); }
  .btn.primary { background: var(--text); color: #07090f; border-color: transparent; }
  .btn.primary:hover { opacity: 0.92; }

  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 18px; }
  .card {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 16px; padding: 18px 20px;
  }
  .kpi-label { font-size: 12px; color: var(--muted); margin-bottom: 8px; }
  .kpi-val { font-size: 30px; font-weight: 600; letter-spacing: -0.03em; font-variant-numeric: tabular-nums; }
  .kpi-sub { font-size: 11px; color: var(--muted); margin-top: 6px; font-variant-numeric: tabular-nums; }

  .grid-2 { display: grid; grid-template-columns: 1.4fr 1fr; gap: 14px; margin-bottom: 18px; }
  .section-title { font-size: 13px; font-weight: 600; margin: 0 0 12px; color: var(--text); letter-spacing: -0.01em; }
  .chips { display: flex; flex-wrap: wrap; gap: 8px; }
  .chip {
    background: var(--surface-2); border: 1px solid var(--border); border-radius: 10px;
    padding: 8px 12px; font-size: 12px; display: flex; gap: 8px; align-items: center;
    font-variant-numeric: tabular-nums;
  }
  .chip span { color: var(--muted); }
  .chip strong { font-family: "JetBrains Mono", ui-monospace, monospace; font-size: 12px; }

  .toolbar {
    display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin-bottom: 14px;
  }
  input, select {
    background: var(--surface-2); border: 1px solid var(--border); color: var(--text);
    padding: 7px 11px; border-radius: 10px; font-size: 12px; outline: none;
  }
  input:focus, select:focus { border-color: var(--accent); }
  input.search { min-width: 240px; flex: 1; }

  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th {
    text-align: left; padding: 10px 10px; color: var(--muted); font-weight: 500;
    border-bottom: 1px solid var(--border); font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em;
  }
  td { padding: 11px 10px; border-bottom: 1px solid rgba(255,255,255,0.04); vertical-align: middle; }
  tr.ev-row { cursor: pointer; transition: background .12s; }
  tr.ev-row:hover { background: rgba(255,255,255,0.025); }
  .mono { font-family: "JetBrains Mono", ui-monospace, monospace; font-size: 11.5px; }
  .badge {
    display: inline-block; padding: 3px 9px; border-radius: 999px;
    font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.03em;
  }
  .b-allow { background: var(--allow-soft); color: var(--allow); }
  .b-block, .b-flag { background: var(--block-soft); color: var(--block); }
  .b-redact { background: var(--redact-soft); color: var(--redact); }
  .b-info { background: var(--accent-soft); color: var(--accent); }

  .drawer {
    position: fixed; top: 0; right: -460px; width: 440px; max-width: 95vw; height: 100vh;
    background: #0b0e16; border-left: 1px solid var(--border); padding: 24px;
    transition: right .22s ease; overflow-y: auto; z-index: 40;
    box-shadow: -20px 0 60px rgba(0,0,0,0.6);
  }
  .drawer.open { right: 0; }
  pre {
    background: #06080d; border: 1px solid var(--border); border-radius: 10px;
    padding: 12px; font-size: 11px; overflow-x: auto; color: #cbd5e1; white-space: pre-wrap;
    word-break: break-word;
  }
  @media (max-width: 900px) {
    .kpis { grid-template-columns: repeat(2, 1fr); }
    .grid-2 { grid-template-columns: 1fr; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <div class="logo">T</div>
      <div>
        <h1>TrueIntent Security Console</h1>
        <p>Persistent eBPF &middot; Bidirectional MCP Inspection &middot; Tamper-Evident Audit</p>
      </div>
    </div>
    <div class="actions">
      <div class="pill"><span class="dot"></span><span id="chain-badge">Chain: Pending check</span></div>
      <button class="btn" onclick="verifyChain()">Verify Integrity</button>
      <a class="btn" href="/api/export?format=csv">Export CSV</a>
      <a class="btn" href="/api/export?format=json">Export JSON</a>
      <button class="btn primary" onclick="refreshAll()">Refresh</button>
    </div>
  </header>

  <section class="kpis">
    <div class="card">
      <div class="kpi-label">Total Inspected Events</div>
      <div class="kpi-val" id="k-total">0</div>
      <div class="kpi-sub">Persisted in SQLite (WAL)</div>
    </div>
    <div class="card">
      <div class="kpi-label">Blocked</div>
      <div class="kpi-val" style="color:var(--block)" id="k-blocked">0</div>
      <div class="kpi-sub">Policy + Semantic + IPI blocks</div>
    </div>
    <div class="card">
      <div class="kpi-label">Redacted Responses</div>
      <div class="kpi-val" style="color:var(--redact)" id="k-redacted">0</div>
      <div class="kpi-sub">Indirect injections neutralized</div>
    </div>
    <div class="card">
      <div class="kpi-label">Allowed / Latency</div>
      <div class="kpi-val" style="color:var(--allow)" id="k-allowed">0</div>
      <div class="kpi-sub" id="k-lat">Avg: -- &middot; p95: --</div>
    </div>
  </section>

  <section class="grid-2">
    <div class="card">
      <div class="section-title">TLS Library &amp; Direction Breakdown</div>
      <div class="chips" id="tls-chips"><div class="chip"><span>No events yet</span></div></div>
    </div>
    <div class="card">
      <div class="section-title">Deciding Layer Distribution</div>
      <div class="chips" id="layer-chips"><div class="chip"><span>No events yet</span></div></div>
    </div>
  </section>

  <section class="card">
    <div class="section-title">Persistent Audit Events</div>
    <div class="toolbar">
      <input class="search" id="f-q" placeholder="Search tool, reason, process, or preview..." oninput="loadEvents()">
      <select id="f-dec" onchange="loadEvents()">
        <option value="">All Decisions</option>
        <option value="allow">Allow</option>
        <option value="block">Block</option>
        <option value="redact">Redact</option>
      </select>
      <select id="f-dir" onchange="loadEvents()">
        <option value="">Both Directions</option>
        <option value="request">Request</option>
        <option value="response">Response</option>
      </select>
      <select id="f-tls" onchange="loadEvents()">
        <option value="">All TLS Libs</option>
        <option value="openssl">OpenSSL</option>
        <option value="gnutls">GnuTLS</option>
        <option value="boringssl">BoringSSL</option>
        <option value="go_tls">Go crypto/tls</option>
      </select>
    </div>

    <table>
      <thead>
        <tr>
          <th>Timestamp (UTC)</th>
          <th>Dir</th>
          <th>TLS Lib</th>
          <th>Tool</th>
          <th>Layer</th>
          <th>Decision</th>
          <th>Reason</th>
          <th>Latency</th>
        </tr>
      </thead>
      <tbody id="ev-body"></tbody>
    </table>
    <div style="display:flex;justify-content:space-between;align-items:center;margin-top:12px;font-size:12px;color:var(--muted)">
      <span id="pg-info">0 events</span>
      <div style="display:flex;gap:8px">
        <button class="btn" onclick="prevPage()">Prev</button>
        <button class="btn" onclick="nextPage()">Next</button>
      </div>
    </div>
  </section>
</div>

<div class="drawer" id="drawer">
  <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px">
    <strong style="font-size:14px">Audit Event Detail</strong>
    <button class="btn" onclick="closeDrawer()">Close</button>
  </div>
  <div id="drawer-content"></div>
</div>

<script>
let page = 1;
const limit = 25;
let lastTotal = 0;

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function badgeClass(dec) {
  if (dec === 'allow') return 'b-allow';
  if (dec === 'redact') return 'b-redact';
  if (dec === 'block' || dec === 'flag') return 'b-block';
  return 'b-info';
}

function renderChips(elId, obj) {
  const el = document.getElementById(elId);
  const entries = Object.entries(obj || {});
  if (!entries.length) { el.innerHTML = '<div class="chip"><span>None</span></div>'; return; }
  el.innerHTML = entries.map(([k, v]) => `<div class="chip"><span>${esc(k)}</span><strong>${v}</strong></div>`).join('');
}

async function loadSummary() {
  const s = await (await fetch('/api/summary')).json();
  document.getElementById('k-total').textContent = s.total.toLocaleString();
  document.getElementById('k-blocked').textContent = s.blocked.toLocaleString();
  document.getElementById('k-redacted').textContent = s.redacted.toLocaleString();
  document.getElementById('k-allowed').textContent = s.allowed.toLocaleString();
  document.getElementById('k-lat').textContent =
    `Avg: ${s.avg_latency_ms != null ? s.avg_latency_ms + ' ms' : '--'} · p95: ${s.p95_latency_ms != null ? s.p95_latency_ms + ' ms' : '--'}`;
  renderChips('tls-chips', { ...s.by_direction, ...s.by_tls_lib });
  renderChips('layer-chips', s.by_layer);
}

async function loadEvents() {
  const q = new URLSearchParams({
    page, limit,
    decision: document.getElementById('f-dec').value,
    direction: document.getElementById('f-dir').value,
    tls_lib: document.getElementById('f-tls').value,
    q: document.getElementById('f-q').value,
  });
  const data = await (await fetch('/api/events?' + q.toString())).json();
  lastTotal = data.total;
  document.getElementById('pg-info').textContent = `Page ${data.page} · ${data.total.toLocaleString()} total events`;
  const tbody = document.getElementById('ev-body');
  if (!data.items.length) {
    tbody.innerHTML = '<tr><td colspan="8" style="color:var(--muted);text-align:center;padding:24px">No audit events match the current filters.</td></tr>';
    return;
  }
  tbody.innerHTML = data.items.map(ev => `
    <tr class="ev-row" onclick='openDrawer(${JSON.stringify(ev).replace(/'/g, "&#39;")})'>
      <td class="mono">${esc((ev.ts_utc || '').replace('T',' ').slice(0,19))}</td>
      <td><span class="badge b-info">${esc(ev.direction)}</span></td>
      <td class="mono">${esc(ev.tls_lib)}</td>
      <td class="mono">${esc(ev.tool_name || '-')}</td>
      <td class="mono" style="color:var(--muted)">${esc(ev.deciding_layer || '-')}</td>
      <td><span class="badge ${badgeClass(ev.decision)}">${esc(ev.decision)}</span></td>
      <td style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(ev.reason || '')}</td>
      <td class="mono">${ev.latency_ms != null ? ev.latency_ms + ' ms' : '--'}</td>
    </tr>
  `).join('');
}

function openDrawer(ev) {
  document.getElementById('drawer-content').innerHTML = `
    <p><span class="badge ${badgeClass(ev.decision)}">${esc(ev.decision)}</span> <span class="badge b-info">${esc(ev.direction)}</span></p>
    <p class="mono" style="color:var(--muted)">ID #${ev.id} · ${esc(ev.ts_utc)}</p>
    <div style="font-size:12px;line-height:1.8;margin:12px 0">
      <div><strong>Tool:</strong> <span class="mono">${esc(ev.tool_name || '-')}</span></div>
      <div><strong>Process:</strong> <span class="mono">${esc(ev.comm || '-')} (pid=${esc(ev.pid ?? '-')})</span></div>
      <div><strong>TLS Library:</strong> <span class="mono">${esc(ev.tls_lib)}</span></div>
      <div><strong>Deciding Layer:</strong> <span class="mono">${esc(ev.deciding_layer || '-')}</span></div>
      <div><strong>Reason:</strong> ${esc(ev.reason || '-')}</div>
    </div>
    <div style="font-size:11px;color:var(--muted);margin-top:14px">Payload Preview (secrets redacted)</div>
    <pre>${esc(ev.payload_preview || '(none)')}</pre>
    <div style="font-size:11px;color:var(--muted);margin-top:12px">HMAC-SHA256 Integrity Proof</div>
    <pre>prev_hash:      ${esc(ev.prev_hash)}\nintegrity_hash: ${esc(ev.integrity_hash)}</pre>
  `;
  document.getElementById('drawer').classList.add('open');
}
function closeDrawer() { document.getElementById('drawer').classList.remove('open'); }
function prevPage() { if (page > 1) { page--; loadEvents(); } }
function nextPage() { if (page * limit < lastTotal) { page++; loadEvents(); } }

async function verifyChain() {
  const r = await (await fetch('/api/integrity/verify')).json();
  const el = document.getElementById('chain-badge');
  el.textContent = r.ok ? `Chain Verified (${r.total_checked} rows)` : `TAMPER ALERT (${r.invalid_count} invalid)`;
  el.style.color = r.ok ? 'var(--allow)' : 'var(--block)';
}

function refreshAll() { loadSummary(); loadEvents(); }

const es = new EventSource('/stream');
es.onmessage = () => { refreshAll(); };

refreshAll();
verifyChain();
</script>
</body>
</html>
"""


class DashboardServer(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _send_json(self, obj, status=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _check_auth(self):
        auth_header = self.headers.get('Authorization')
        if not auth_header:
            return False, None
        try:
            auth_type, auth_string = auth_header.split(' ', 1)
            if auth_type.lower() != 'basic':
                return False, None
            decoded = base64.b64decode(auth_string).decode('utf-8')
            username, password = decoded.split(':', 1)
            valid, _ = _get_auth().validate_dashboard_credentials(username, password)
            return valid, username
        except Exception:
            return False, None

    def _send_auth_required(self):
        self.send_response(401)
        self.send_header('WWW-Authenticate', 'Basic realm="TrueIntent Dashboard"')
        self.send_header('Content-Type', 'text/plain')
        self.end_headers()
        self.wfile.write(b"Authentication required")

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        # Require auth unless explicitly disabled for local automated testing
        if os.environ.get("TRUEINTENT_DASH_NO_AUTH") != "1":
            ok, _ = self._check_auth()
            if not ok:
                self._send_auth_required()
                return

        if path == "/":
            body = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/summary":
            self._send_json(audit_logger.get_summary())
        elif path == "/api/events":
            data = audit_logger.query_events(
                page=int(qs.get("page", [1])[0]),
                limit=int(qs.get("limit", [25])[0]),
                decision=qs.get("decision", [None])[0] or None,
                direction=qs.get("direction", [None])[0] or None,
                tool=qs.get("tool", [None])[0] or None,
                tls_lib=qs.get("tls_lib", [None])[0] or None,
                search=qs.get("q", [None])[0] or None,
            )
            self._send_json(data)
        elif path == "/api/export":
            fmt = (qs.get("format", ["csv"])[0]).lower()
            if fmt == "json":
                items = audit_logger.query_events(page=1, limit=500)["items"]
                body = json.dumps(items, indent=2, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Disposition", 'attachment; filename="trueintent_audit.json"')
                self.end_headers()
                self.wfile.write(body)
            else:
                body = audit_logger.export_csv(limit=5000).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="trueintent_audit.csv"')
                self.end_headers()
                self.wfile.write(body)
        elif path == "/api/integrity/verify":
            self._send_json(audit_logger.verify_chain())
        elif path == "/metrics":
            s = audit_logger.get_summary()
            lines = [
                "# HELP trueintent_events_total Total persisted inspection events",
                "# TYPE trueintent_events_total counter",
                f"trueintent_events_total {s['total']}",
                f"trueintent_allowed_total {s['allowed']}",
                f"trueintent_blocked_total {s['blocked']}",
                f"trueintent_redacted_total {s['redacted']}",
            ]
            if s["avg_latency_ms"] is not None:
                lines.append(f"trueintent_latency_avg_ms {s['avg_latency_ms']}")
            if s["p95_latency_ms"] is not None:
                lines.append(f"trueintent_latency_p95_ms {s['p95_latency_ms']}")
            for lib, cnt in s["by_tls_lib"].items():
                lines.append(f'trueintent_tls_events_total{{tls_lib="{lib}"}} {cnt}')
            body = ("\n".join(lines) + "\n").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.end_headers()
            self.wfile.write(body)
        elif path == "/stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            last_total = -1
            while True:
                try:
                    summary = audit_logger.get_summary()
                    if summary["total"] != last_total:
                        last_total = summary["total"]
                        self.wfile.write(f"data: {json.dumps({'total': last_total})}\n\n".encode("utf-8"))
                        self.wfile.flush()
                    time.sleep(1.0)
                except Exception:
                    break
        else:
            self._send_json({"error": "not found"}, 404)

    def do_POST(self):
        if self.path != "/events":
            self._send_json({"error": "not found"}, 404)
            return

        content_length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(content_length).decode('utf-8', errors='replace')
        try:
            ev = json.loads(body)
            p_dec = ev.get("policy_decision", "allow")
            s_dec = ev.get("semantic_decision", "clean")
            if p_dec == "block" or s_dec == "flag":
                decision = "block"
            elif p_dec == "redact" or s_dec == "redact":
                decision = "redact"
            else:
                decision = "allow"

            msg_type = ev.get("msg_type", "request")
            direction = "response" if (msg_type == "response" or ev.get("dir") == "read") else "request"
            tool = ev.get("tool_name") or ev.get("mcp_payload", {}).get("params", {}).get("name", "")
            reason = (
                ev.get("semantic_reason")
                if s_dec in ("flag", "redact")
                else (ev.get("policy_reason") or "Clean execution")
            )
            audit_logger.log_security_event(
                direction=direction,
                tls_lib=ev.get("tls_lib", "openssl"),
                comm=ev.get("comm", "mcp-client"),
                pid=ev.get("pid"),
                client_ip=ev.get("client_ip", "127.0.0.1"),
                conn_id=ev.get("conn_id"),
                request_id=ev.get("request_id") or ev.get("mcp_payload", {}).get("id"),
                session_id=ev.get("session_id", "default"),
                tool_name=tool,
                msg_type=msg_type,
                decision=decision,
                deciding_layer=ev.get("deciding_layer") or ev.get("policy_layer") or "L4_semantic",
                severity="CRITICAL" if decision == "block" else ("WARNING" if decision == "redact" else "INFO"),
                reason=str(reason),
                latency_ms=ev.get("latency_ms"),
                payload_preview=json.dumps(ev.get("mcp_payload", {}), ensure_ascii=False)[:400],
            )
            self._send_json({"status": "ok", "decision": decision})
        except Exception as e:
            self._send_json({"error": str(e)}, 400)


def main():
    server = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), DashboardServer)
    print(f"[+] TrueIntent Stage-II Admin Console active on http://0.0.0.0:{PORT}")
    print(f"[+] SQLite audit DB: {audit_logger.db_path}")
    server.serve_forever()


if __name__ == "__main__":
    main()
