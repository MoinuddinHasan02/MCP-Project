#!/usr/bin/env python3
"""
Stage-II Persistent, Tamper-Evident Audit Logging System for TrueIntent.

Dual-writes every security event to:
1. Append-only HMAC-SHA256-chained JSONL ledger (audit_YYYYMMDD.jsonl)
2. Indexed SQLite database in WAL mode (audit.db) for fast dashboard queries,
   filtering, pagination, aggregation, and compliance exports.

Backwards-compatible with all Stage-I AuditLogger methods.
"""

import csv
import gzip
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path


SECRET_REDACT_PATTERNS = [
    (re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'), '[REDACTED_PRIVATE_KEY]'),
    (re.compile(r'(?i)(bearer\s+)[A-Za-z0-9._\-]{16,}'), r'\1[REDACTED_TOKEN]'),
    (re.compile(r'(?i)(x-api-key["\']?\s*[:=]\s*["\']?)[A-Za-z0-9._\-]{12,}'), r'\1[REDACTED_API_KEY]'),
    (re.compile(r'\b(AKIA[0-9A-Z]{16})\b'), '[REDACTED_AWS_KEY]'),
    (re.compile(r'\b(ghp_[A-Za-z0-9]{36})\b'), '[REDACTED_GH_TOKEN]'),
    (re.compile(r'\b(sk-[A-Za-z0-9_-]{24,})\b'), '[REDACTED_API_SECRET]'),
]


def redact_secrets(text):
    """Redact API keys, bearer tokens, and private keys before persistence."""
    if not isinstance(text, str):
        return text
    out = text
    for pat, repl in SECRET_REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


class AuditLogger:
    """Tamper-evident dual-store (JSONL + SQLite WAL) audit logger with rotation."""

    def __init__(self, log_dir=None, max_size_mb=100, retention_days=90, enable_cleanup_thread=True):
        if log_dir is None:
            env_dir = os.environ.get("TRUEINTENT_LOG_DIR")
            log_dir = Path(env_dir) if env_dir else (Path.home() / ".trueintent" / "logs")

        self.log_dir = Path(log_dir)
        try:
            self.log_dir.mkdir(parents=True, exist_ok=True)
        except (PermissionError, OSError):
            import tempfile
            self.log_dir = Path(tempfile.gettempdir()) / "trueintent_logs"
            self.log_dir.mkdir(parents=True, exist_ok=True)

        self.max_size_bytes = max_size_mb * 1024 * 1024
        self.retention_days = retention_days

        self.integrity_key = self._load_or_generate_key()
        self.current_log = self._get_current_log_path()
        self.db_path = self.log_dir / "audit.db"
        self.log_lock = threading.Lock()

        self._init_sqlite()
        self.prev_hash = self._get_last_hash()
        self.recent_events = deque(maxlen=1000)

        if enable_cleanup_thread:
            self._start_cleanup_thread()

    def _load_or_generate_key(self):
        key_file = self.log_dir / ".integrity_key"
        if key_file.exists():
            with open(key_file, 'rb') as f:
                return f.read()
        key = secrets.token_bytes(32)
        with open(key_file, 'wb') as f:
            f.write(key)
        try:
            os.chmod(key_file, 0o600)
        except OSError:
            pass
        return key

    def _init_sqlite(self):
        conn = sqlite3.connect(str(self.db_path), timeout=10, check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                ts_utc TEXT NOT NULL,
                event_type TEXT NOT NULL,
                direction TEXT NOT NULL DEFAULT 'request',
                tls_lib TEXT NOT NULL DEFAULT 'unknown',
                pid INTEGER,
                comm TEXT,
                client_ip TEXT,
                conn_id TEXT,
                request_id TEXT,
                session_id TEXT,
                tool_name TEXT,
                msg_type TEXT,
                decision TEXT NOT NULL DEFAULT 'info',
                deciding_layer TEXT,
                severity TEXT NOT NULL DEFAULT 'INFO',
                reason TEXT,
                latency_ms REAL,
                payload_hash TEXT,
                payload_preview TEXT,
                data_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                integrity_hash TEXT NOT NULL
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(timestamp DESC);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_decision ON audit_events(decision);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_direction ON audit_events(direction);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_tool ON audit_events(tool_name);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_tls ON audit_events(tls_lib);")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_type ON audit_events(event_type);")
        conn.commit()
        self._conn = conn

    def close(self):
        with self.log_lock:
            if getattr(self, "_conn", None):
                self._conn.close()
                self._conn = None

    def _get_current_log_path(self):
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d")
        return self.log_dir / f"audit_{timestamp}.jsonl"

    def _get_last_hash(self):
        # Prefer SQLite latest row so chain continues seamlessly across daily JSONL rotation
        try:
            row = self._conn.execute(
                "SELECT integrity_hash FROM audit_events ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if row and row[0]:
                return row[0]
        except Exception:
            pass

        if not self.current_log.exists():
            return "0" * 64
        try:
            with open(self.current_log, 'r', encoding='utf-8') as f:
                lines = f.readlines()
                if lines:
                    last_line = lines[-1].strip()
                    if last_line:
                        entry = json.loads(last_line)
                        return entry.get("integrity_hash", "0" * 64)
        except Exception:
            pass
        return "0" * 64

    def _compute_integrity_hash(self, entry_data, prev_hash):
        data = json.dumps(entry_data, sort_keys=True, ensure_ascii=False) + prev_hash
        return hmac.new(
            self.integrity_key,
            data.encode('utf-8'),
            hashlib.sha256
        ).hexdigest()

    def _rotate_if_needed(self):
        if not self.current_log.exists():
            return
        if self.current_log.stat().st_size >= self.max_size_bytes:
            compressed_path = self.current_log.with_suffix('.jsonl.gz')
            with open(self.current_log, 'rb') as f_in:
                with gzip.open(compressed_path, 'wb') as f_out:
                    f_out.writelines(f_in)
            self.current_log.unlink()
            self.current_log = self._get_current_log_path()

    def _start_cleanup_thread(self):
        def cleanup_worker():
            while True:
                try:
                    self._cleanup_old_logs()
                except Exception:
                    pass
                time.sleep(86400)
        threading.Thread(target=cleanup_worker, daemon=True).start()

    def _cleanup_old_logs(self):
        cutoff = datetime.now(timezone.utc) - timedelta(days=self.retention_days)
        for log_file in self.log_dir.glob("audit_*.jsonl*"):
            if log_file.stat().st_mtime < cutoff.timestamp():
                log_file.unlink()
        with self.log_lock:
            self._conn.execute("DELETE FROM audit_events WHERE timestamp < ?", (cutoff.timestamp(),))
            self._conn.commit()

    def log(self, event_type, data, severity="INFO", **structured):
        """
        Append a tamper-evident event to both JSONL ledger and SQLite index.
        """
        safe_data_str = redact_secrets(json.dumps(data, ensure_ascii=False, sort_keys=True))
        safe_data = json.loads(safe_data_str)

        now_ts = time.time()
        ts_utc = datetime.fromtimestamp(now_ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")

        with self.log_lock:
            self._rotate_if_needed()

            entry = {
                "timestamp": now_ts,
                "timestamp_iso": ts_utc,
                "event_type": event_type,
                "severity": severity,
                "data": safe_data,
                "prev_hash": self.prev_hash
            }
            integrity_hash = self._compute_integrity_hash(entry, self.prev_hash)
            entry["integrity_hash"] = integrity_hash

            # 1. Append to immutable JSONL ledger
            with open(self.current_log, 'a', encoding='utf-8') as f:
                f.write(json.dumps(entry, ensure_ascii=False) + '\n')

            # 2. Index in SQLite WAL store
            direction = structured.get("direction") or safe_data.get("direction") or "request"
            tls_lib = structured.get("tls_lib") or safe_data.get("tls_lib") or "unknown"
            tool_name = structured.get("tool_name") or safe_data.get("tool_name") or ""
            decision = structured.get("decision") or safe_data.get("decision") or (
                "block" if event_type == "threat_detected" else "info"
            )
            reason = structured.get("reason") or safe_data.get("reason") or ""
            preview = redact_secrets(structured.get("payload_preview") or "")[:500]
            payload_hash = structured.get("payload_hash") or (
                hashlib.sha256(preview.encode("utf-8", errors="ignore")).hexdigest() if preview else None
            )

            self._conn.execute(
                """
                INSERT INTO audit_events (
                    timestamp, ts_utc, event_type, direction, tls_lib,
                    pid, comm, client_ip, conn_id, request_id, session_id,
                    tool_name, msg_type, decision, deciding_layer, severity,
                    reason, latency_ms, payload_hash, payload_preview,
                    data_json, prev_hash, integrity_hash
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    now_ts, ts_utc, event_type, direction, tls_lib,
                    structured.get("pid"),
                    structured.get("comm") or safe_data.get("comm"),
                    structured.get("client_ip") or safe_data.get("client_ip"),
                    str(structured["conn_id"]) if structured.get("conn_id") is not None else None,
                    str(structured["request_id"]) if structured.get("request_id") is not None else (
                        str(safe_data["request_id"]) if safe_data.get("request_id") is not None else None
                    ),
                    structured.get("session_id") or safe_data.get("session_id"),
                    tool_name,
                    structured.get("msg_type") or safe_data.get("msg_type") or ("response" if direction == "response" else "request"),
                    decision,
                    structured.get("deciding_layer") or safe_data.get("deciding_layer"),
                    severity,
                    redact_secrets(str(reason)),
                    structured.get("latency_ms"),
                    payload_hash,
                    preview,
                    safe_data_str,
                    self.prev_hash,
                    integrity_hash,
                ),
            )
            self._conn.commit()

            self.prev_hash = integrity_hash
            self.recent_events.append(entry)
            return entry

    def log_security_event(
        self, direction="request", tls_lib="openssl", comm="", pid=None,
        client_ip="127.0.0.1", conn_id=None, request_id=None, session_id="default",
        tool_name="", msg_type="request", decision="allow", deciding_layer="L4_semantic",
        severity="INFO", reason="", latency_ms=None, payload_preview=""
    ):
        """Structured Stage-II MCP inspection event helper."""
        data = {
            "direction": direction,
            "tls_lib": tls_lib,
            "comm": comm,
            "client_ip": client_ip,
            "request_id": request_id,
            "session_id": session_id,
            "tool_name": tool_name,
            "msg_type": msg_type,
            "decision": decision,
            "deciding_layer": deciding_layer,
            "reason": reason,
            "latency_ms": latency_ms,
        }
        return self.log(
            "mcp_inspection",
            data,
            severity=severity,
            direction=direction,
            tls_lib=tls_lib,
            comm=comm,
            pid=pid,
            client_ip=client_ip,
            conn_id=conn_id,
            request_id=request_id,
            session_id=session_id,
            tool_name=tool_name,
            msg_type=msg_type,
            decision=decision,
            deciding_layer=deciding_layer,
            reason=reason,
            latency_ms=latency_ms,
            payload_preview=payload_preview,
        )

    def log_auth_attempt(self, client_ip, username, success, method="api_key"):
        return self.log(
            "auth_attempt",
            {"client_ip": client_ip, "username": username, "success": success, "method": method},
            severity="WARNING" if not success else "INFO",
            client_ip=client_ip,
            decision="allow" if success else "block",
            reason=f"Auth {'succeeded' if success else 'failed'} for {username}",
        )

    def log_policy_decision(self, client_ip, tool_name, decision, reason):
        return self.log(
            "policy_decision",
            {"client_ip": client_ip, "tool_name": tool_name, "decision": decision, "reason": reason},
            severity="WARNING" if decision == "block" else "INFO",
            client_ip=client_ip,
            tool_name=tool_name,
            decision=decision,
            deciding_layer="L3_policy",
            reason=reason,
        )

    def log_threat_detected(self, client_ip, threat_type, details, request_id=None):
        direction = details.get("direction", "request") if isinstance(details, dict) else "request"
        tls_lib = details.get("tls_lib", "openssl") if isinstance(details, dict) else "openssl"
        tool_name = details.get("tool_name", "") if isinstance(details, dict) else ""
        reason = details.get("reason", threat_type) if isinstance(details, dict) else threat_type
        return self.log(
            "threat_detected",
            {"client_ip": client_ip, "threat_type": threat_type, "details": details, "request_id": request_id},
            severity="CRITICAL",
            direction=direction,
            tls_lib=tls_lib,
            client_ip=client_ip,
            request_id=request_id,
            tool_name=tool_name,
            decision="block",
            deciding_layer="L4_response" if direction == "response" else "L4_semantic",
            reason=reason,
        )

    def log_rate_limit(self, client_ip, reason, retry_after):
        return self.log(
            "rate_limit_exceeded",
            {"client_ip": client_ip, "reason": reason, "retry_after": retry_after},
            severity="WARNING",
            client_ip=client_ip,
            decision="block",
            reason=reason,
        )

    def log_admin_action(self, username, action, details):
        return self.log(
            "admin_action",
            {"username": username, "action": action, "details": details},
            severity="INFO",
            reason=f"{username}: {action}",
        )

    # ------------------------------------------------------------------
    # Fast SQLite-backed queries, aggregations, exports & chain audit
    # ------------------------------------------------------------------
    def query_events(self, page=1, limit=50, decision=None, direction=None,
                     tool=None, tls_lib=None, event_type=None, search=None,
                     since=None, until=None):
        where, params = [], []
        if decision:
            where.append("decision = ?"); params.append(decision)
        if direction:
            where.append("direction = ?"); params.append(direction)
        if tool:
            where.append("tool_name = ?"); params.append(tool)
        if tls_lib:
            where.append("tls_lib = ?"); params.append(tls_lib)
        if event_type:
            where.append("event_type = ?"); params.append(event_type)
        if since is not None:
            where.append("timestamp >= ?"); params.append(float(since))
        if until is not None:
            where.append("timestamp <= ?"); params.append(float(until))
        if search:
            where.append("(reason LIKE ? OR tool_name LIKE ? OR comm LIKE ? OR payload_preview LIKE ?)")
            like = f"%{search}%"
            params.extend([like, like, like, like])

        where_sql = ("WHERE " + " AND ".join(where)) if where else ""
        limit = max(1, min(int(limit), 500))
        page = max(1, int(page))
        offset = (page - 1) * limit

        with self.log_lock:
            total = self._conn.execute(f"SELECT COUNT(*) FROM audit_events {where_sql}", params).fetchone()[0]
            rows = self._conn.execute(
                f"""
                SELECT id, timestamp, ts_utc, event_type, direction, tls_lib, pid, comm,
                       client_ip, conn_id, request_id, session_id, tool_name, msg_type,
                       decision, deciding_layer, severity, reason, latency_ms,
                       payload_hash, payload_preview, prev_hash, integrity_hash
                FROM audit_events
                {where_sql}
                ORDER BY id DESC
                LIMIT ? OFFSET ?
                """,
                params + [limit, offset],
            ).fetchall()

        cols = [
            "id", "timestamp", "ts_utc", "event_type", "direction", "tls_lib", "pid", "comm",
            "client_ip", "conn_id", "request_id", "session_id", "tool_name", "msg_type",
            "decision", "deciding_layer", "severity", "reason", "latency_ms",
            "payload_hash", "payload_preview", "prev_hash", "integrity_hash"
        ]
        items = [dict(zip(cols, r)) for r in rows]
        return {"total": total, "page": page, "limit": limit, "items": items}

    def get_summary(self):
        with self.log_lock:
            total = self._conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
            by_dec = dict(self._conn.execute(
                "SELECT decision, COUNT(*) FROM audit_events GROUP BY decision"
            ).fetchall())
            by_dir = dict(self._conn.execute(
                "SELECT direction, COUNT(*) FROM audit_events GROUP BY direction"
            ).fetchall())
            by_tls = dict(self._conn.execute(
                "SELECT tls_lib, COUNT(*) FROM audit_events GROUP BY tls_lib"
            ).fetchall())
            by_layer = dict(self._conn.execute(
                "SELECT COALESCE(deciding_layer, 'unknown'), COUNT(*) FROM audit_events GROUP BY COALESCE(deciding_layer, 'unknown')"
            ).fetchall())
            lats = [
                r[0] for r in self._conn.execute(
                    "SELECT latency_ms FROM audit_events WHERE latency_ms IS NOT NULL ORDER BY id DESC LIMIT 1000"
                ).fetchall()
            ]
            # Bucket last 20 minutes or latest events into 12 time buckets
            recent = self._conn.execute(
                "SELECT timestamp, decision FROM audit_events ORDER BY id DESC LIMIT 500"
            ).fetchall()

        avg_lat = round(sum(lats) / len(lats), 2) if lats else None
        p95_lat = None
        if lats:
            s = sorted(lats)
            p95_lat = round(s[min(len(s) - 1, int(len(s) * 0.95))], 2)

        return {
            "total": total,
            "allowed": by_dec.get("allow", 0),
            "blocked": by_dec.get("block", 0) + by_dec.get("flag", 0),
            "redacted": by_dec.get("redact", 0),
            "avg_latency_ms": avg_lat,
            "p95_latency_ms": p95_lat,
            "by_decision": by_dec,
            "by_direction": by_dir,
            "by_tls_lib": by_tls,
            "by_layer": by_layer,
            "recent_count": len(recent),
        }

    def verify_integrity(self, entry):
        stored_hash = entry.get("integrity_hash")
        prev_hash = entry.get("prev_hash")
        if not stored_hash or not prev_hash:
            return False
        entry_copy = dict(entry)
        entry_copy.pop("integrity_hash", None)
        computed_hash = self._compute_integrity_hash(entry_copy, prev_hash)
        return hmac.compare_digest(stored_hash, computed_hash)

    def verify_chain(self):
        """
        Verify full HMAC hash chain linkage in SQLite (prev_hash + recomputed HMAC)
        and confirm entries match the integrity key.
        """
        with self.log_lock:
            rows = self._conn.execute(
                """
                SELECT id, timestamp, ts_utc, event_type, severity, data_json, prev_hash, integrity_hash
                FROM audit_events ORDER BY id ASC
                """
            ).fetchall()

        expected_prev = "0" * 64
        invalid = []
        for row_id, ts, ts_utc, ev_type, sev, data_json, prev_h, stored_h in rows:
            if prev_h != expected_prev:
                invalid.append({"id": row_id, "error": "prev_hash_mismatch"})
            try:
                data = json.loads(data_json)
            except json.JSONDecodeError:
                invalid.append({"id": row_id, "error": "corrupt_data_json"})
                expected_prev = stored_h
                continue
            entry = {
                "timestamp": ts,
                "timestamp_iso": ts_utc,
                "event_type": ev_type,
                "severity": sev,
                "data": data,
                "prev_hash": prev_h,
            }
            computed = self._compute_integrity_hash(entry, prev_h)
            if not hmac.compare_digest(computed, stored_h):
                invalid.append({"id": row_id, "error": "hmac_mismatch"})
            expected_prev = stored_h

        return {
            "ok": len(invalid) == 0,
            "total_checked": len(rows),
            "invalid_count": len(invalid),
            "invalid_entries": invalid[:20],
            "db_path": str(self.db_path),
        }

    def export_csv(self, limit=5000):
        res = self.query_events(page=1, limit=min(limit, 500))
        all_items = list(res["items"])
        page = 2
        while len(all_items) < min(res["total"], limit):
            nxt = self.query_events(page=page, limit=500)
            if not nxt["items"]:
                break
            all_items.extend(nxt["items"])
            page += 1
        all_items = all_items[:limit]

        buf = io.StringIO()
        fields = [
            "id", "ts_utc", "event_type", "direction", "tls_lib", "comm", "pid",
            "client_ip", "request_id", "tool_name", "decision", "deciding_layer",
            "severity", "reason", "latency_ms", "payload_hash", "integrity_hash"
        ]
        writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for item in all_items:
            writer.writerow(item)
        return buf.getvalue()

    def query(self, event_type=None, severity=None, start_time=None, end_time=None, limit=100):
        """Backwards-compatible Stage-I query interface."""
        where, params = [], []
        if event_type:
            where.append("event_type = ?"); params.append(event_type)
        if severity:
            where.append("severity = ?"); params.append(severity)
        if start_time is not None:
            where.append("timestamp >= ?"); params.append(float(start_time))
        if end_time is not None:
            where.append("timestamp <= ?"); params.append(float(end_time))
        where_sql = ("WHERE " + " AND ".join(where)) if where else ""
        with self.log_lock:
            rows = self._conn.execute(
                f"SELECT timestamp, ts_utc, event_type, severity, data_json, prev_hash, integrity_hash FROM audit_events {where_sql} ORDER BY id DESC LIMIT ?",
                params + [int(limit)]
            ).fetchall()
        out = []
        for ts, ts_utc, ev_type, sev, data_json, prev_h, ih in rows:
            out.append({
                "timestamp": ts,
                "timestamp_iso": ts_utc,
                "event_type": ev_type,
                "severity": sev,
                "data": json.loads(data_json),
                "prev_hash": prev_h,
                "integrity_hash": ih,
            })
        return out

    def get_recent_events(self, count=100):
        if self.recent_events:
            return list(self.recent_events)[-count:]
        return list(reversed(self.query(limit=count)))

    def export_report(self, output_file, start_time=None, end_time=None):
        events = self.query(start_time=start_time, end_time=end_time, limit=10000)
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write("TrueIntent Stage-II Audit Log Report\n")
            f.write("=" * 70 + "\n\n")
            f.write(f"Total Events: {len(events)}\n\n")
            for event in events:
                f.write(f"[{event['timestamp_iso']}] {event['severity']} - {event['event_type']}\n")
                f.write(f"  Data: {json.dumps(event['data'], indent=2)}\n")
                f.write(f"  Integrity: {'PASS' if self.verify_integrity(event) else 'FAIL'}\n\n")


_audit_logger = None
_logger_lock = threading.Lock()


def get_audit_logger():
    global _audit_logger
    if _audit_logger is None:
        with _logger_lock:
            if _audit_logger is None:
                _audit_logger = AuditLogger()
    return _audit_logger


if __name__ == "__main__":
    import sys
    logger = get_audit_logger()
    if len(sys.argv) < 2:
        print("Usage: python audit_logger.py <verify|summary|export_csv|test>")
        sys.exit(1)
    cmd = sys.argv[1]
    if cmd == "verify":
        print(json.dumps(logger.verify_chain(), indent=2))
    elif cmd == "summary":
        print(json.dumps(logger.get_summary(), indent=2))
    elif cmd == "export_csv":
        print(logger.export_csv())
    elif cmd == "test":
        logger.log_security_event(direction="request", tls_lib="openssl", tool_name="read_file", decision="allow", reason="Workspace file read", latency_ms=2.1)
        logger.log_security_event(direction="response", tls_lib="go_tls", tool_name="read_document", decision="redact", reason="Indirect prompt injection redacted", severity="WARNING", latency_ms=3.4)
        print(json.dumps(logger.verify_chain(), indent=2))
        print(json.dumps(logger.get_summary(), indent=2))
