"""SQLite persistent storage for promptfw audit logs and active policy."""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import GuardPolicy, ScanResult
from .secrets import scan_and_redact


DEFAULT_DB_PATH = Path(os.environ.get("PROMPTFW_DB_PATH", "promptfw.db"))


def _redact(value: Any) -> Any:
    if isinstance(value, str):
        return scan_and_redact(value)[2] if len(value) > 7 else value
    if isinstance(value, dict):
        return {k: v if k in ("scan_id", "rule_id") else _redact(v) for k, v in value.items()}
    return [_redact(v) for v in value] if isinstance(value, list) else value


class AuditStore:
    """Thread-safe lightweight SQLite store for scan history, metrics, and policy config."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = Path(db_path) if db_path else DEFAULT_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    scan_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    source_type TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    finding_count INTEGER NOT NULL,
                    redaction_count INTEGER NOT NULL,
                    top_rule TEXT,
                    summary TEXT NOT NULL,
                    excerpt TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS policy_config (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    updated_at TEXT NOT NULL,
                    policy_json TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def record(self, result: ScanResult) -> None:
        now = datetime.now(timezone.utc).isoformat()
        top_rule = result.findings[0].rule_id if result.findings else None
        # The log must not become a second place to steal secrets from: drop the original text and
        # redact every remaining string, including excerpts and decoded payloads.
        excerpt = result.sanitized_text.replace("\n", " ")[:180]
        safe_payload = _redact(result.to_dict())
        safe_payload["original_text"] = safe_payload["normalized_text"] = ""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO audit_logs (
                    scan_id, created_at, verdict, risk_score, source_type, profile,
                    latency_ms, finding_count, redaction_count, top_rule,
                    summary, excerpt, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.scan_id,
                    now,
                    result.verdict.value,
                    result.risk_score,
                    result.source_type,
                    result.profile,
                    round(result.latency_ms, 2),
                    len(result.findings),
                    len(result.redactions),
                    top_rule,
                    _redact(result.summary),
                    _redact(excerpt),
                    json.dumps(safe_payload, ensure_ascii=False),
                ),
            )
            conn.commit()

    def list_logs(self, limit: int = 50, verdict: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT scan_id, created_at, verdict, risk_score, source_type, profile, latency_ms, finding_count, redaction_count, top_rule, summary, excerpt FROM audit_logs"
        params: list[Any] = []
        if verdict and verdict.upper() in {"ALLOW", "REDACT", "REVIEW", "BLOCK"}:
            query += " WHERE verdict = ?"
            params.append(verdict.upper())
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(max(1, min(200, int(limit))))
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]

    def get_log(self, scan_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT payload_json, created_at FROM audit_logs WHERE scan_id = ?", (scan_id,)).fetchone()
        if not row:
            return None
        data = json.loads(row["payload_json"])
        data["created_at"] = row["created_at"]
        return data

    def clear_logs(self) -> int:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM audit_logs")
            conn.commit()
            return cur.rowcount

    def stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
            by_verdict_rows = conn.execute(
                "SELECT verdict, COUNT(*) as cnt FROM audit_logs GROUP BY verdict"
            ).fetchall()
            avg_row = conn.execute(
                "SELECT COALESCE(AVG(risk_score), 0), COALESCE(AVG(latency_ms), 0), COALESCE(SUM(redaction_count), 0) FROM audit_logs"
            ).fetchone()
            top_rules_rows = conn.execute(
                "SELECT top_rule, COUNT(*) as cnt FROM audit_logs WHERE top_rule IS NOT NULL GROUP BY top_rule ORDER BY cnt DESC LIMIT 6"
            ).fetchall()
        by_verdict = {"ALLOW": 0, "REDACT": 0, "REVIEW": 0, "BLOCK": 0}
        for row in by_verdict_rows:
            by_verdict[row["verdict"]] = row["cnt"]
        return {
            "total_scans": total,
            "by_verdict": by_verdict,
            "avg_risk_score": round(float(avg_row[0] or 0), 1),
            "avg_latency_ms": round(float(avg_row[1] or 0), 2),
            "total_redactions": int(avg_row[2] or 0),
            "top_rules": [{"rule_id": r["top_rule"], "count": r["cnt"]} for r in top_rules_rows],
        }

    def save_policy(self, policy: GuardPolicy) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO policy_config (id, updated_at, policy_json) VALUES (1, ?, ?)",
                (now, json.dumps(policy.to_dict(), ensure_ascii=False)),
            )
            conn.commit()

    def load_policy(self) -> GuardPolicy | None:
        with self._connect() as conn:
            row = conn.execute("SELECT policy_json FROM policy_config WHERE id = 1").fetchone()
        if not row:
            return None
        return GuardPolicy.from_dict(json.loads(row["policy_json"]))
