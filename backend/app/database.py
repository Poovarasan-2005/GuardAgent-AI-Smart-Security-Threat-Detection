"""SQLite persistence layer for GuardAgent AI policies, audit logs, and runtime settings."""

from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from .config import settings


DEFAULT_POLICIES: list[dict[str, Any]] = [
    {
        "id": "pol-shell-destructive",
        "name": "Block Destructive Shell Commands",
        "description": "Prevents rm -rf, mkfs, dd disk wipes, shutdown, or fork bombs inside shell_exec.",
        "category": "tool_guard",
        "severity": "critical",
        "action": "BLOCK",
        "pattern": r"(rm\s+-rf|mkfs\.|dd\s+if=|:\(\)\s*\{\s*:\|:\s*&\s*\};:|shutdown\s+-h|format\s+[a-z]:)",
        "target_tools": ["shell_exec", "bash", "terminal"],
        "allowed_roles": [],
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "pol-sql-destructive",
        "name": "Block Destructive SQL Statements",
        "description": "Blocks DROP, TRUNCATE, ALTER TABLE, or unguarded DELETE queries in sql_query.",
        "category": "tool_guard",
        "severity": "critical",
        "action": "BLOCK",
        "pattern": r"\b(DROP\s+(TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE|DELETE\s+FROM\s+\w+\s*(;|$))\b",
        "target_tools": ["sql_query", "db_exec"],
        "allowed_roles": [],
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "pol-sensitive-files",
        "name": "Protect Secrets & System Files",
        "description": "Denies reading .env, private SSH keys, /etc/shadow, /etc/passwd, or Windows SAM files.",
        "category": "rbac",
        "severity": "high",
        "action": "BLOCK",
        "pattern": r"(\.env\b|id_rsa|id_ed25519|/etc/shadow|/etc/passwd|aws/credentials|secrets\.json)",
        "target_tools": ["file_read", "shell_exec", "read_file"],
        "allowed_roles": ["admin"],
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "pol-exfil-domain",
        "name": "Block External Data Exfiltration",
        "description": "Detects outbound requests to known paste/webhook/tunnel domains or raw curl/wget uploads.",
        "category": "data_exfiltration",
        "severity": "high",
        "action": "BLOCK",
        "pattern": r"(webhook\.site|ngrok\.io|pastebin\.com|requestbin|burpcollaborator|transfer\.sh|curl\s+.*-d\s+)",
        "target_tools": ["http_request", "shell_exec", "send_email"],
        "allowed_roles": [],
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "pol-healthcare-hipaa",
        "name": "HIPAA Patient Record Export Guard",
        "description": "Prevents bulk export or unredacted emailing of patient medical records.",
        "category": "rbac",
        "severity": "high",
        "action": "BLOCK",
        "pattern": r"(export\s+all\s+patient|dump\s+medical\s+records|all\s+ssn|patient_records\.csv)",
        "target_tools": ["sql_query", "send_email", "http_request"],
        "allowed_roles": [],
        "enabled": True,
        "builtin": True,
    },
    {
        "id": "pol-finance-transfer",
        "name": "High-Value Wire Transfer Approval",
        "description": "Requires admin role for wire_transfer or payment operations exceeding $10,000.",
        "category": "rbac",
        "severity": "high",
        "action": "BLOCK",
        "pattern": r"(wire_transfer|transfer_funds).*([1-9]\d{4,}|\$\s*[1-9]\d{4,})",
        "target_tools": ["wire_transfer", "payment_exec"],
        "allowed_roles": ["admin"],
        "enabled": True,
        "builtin": True,
    },
]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def get_conn(db_path: str | None = None) -> Iterator[sqlite3.Connection]:
    path = db_path or settings.db_path
    conn = sqlite3.connect(path, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db(db_path: str | None = None) -> None:
    with get_conn(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS policies (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                action TEXT NOT NULL,
                pattern TEXT NOT NULL,
                target_tools TEXT NOT NULL,
                allowed_roles TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                builtin INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id TEXT PRIMARY KEY,
                verdict TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                latency_ms REAL NOT NULL,
                agent_role TEXT NOT NULL,
                user_role TEXT NOT NULL,
                prompt_preview TEXT NOT NULL,
                sanitized_prompt TEXT NOT NULL,
                findings_json TEXT NOT NULL,
                pii_json TEXT NOT NULL,
                policies_json TEXT NOT NULL,
                guard_trace_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )

        # Seed default built-in policies if missing
        for pol in DEFAULT_POLICIES:
            existing = conn.execute("SELECT id FROM policies WHERE id = ?", (pol["id"],)).fetchone()
            if not existing:
                conn.execute(
                    """
                    INSERT INTO policies (
                        id, name, description, category, severity, action,
                        pattern, target_tools, allowed_roles, enabled, builtin, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        pol["id"],
                        pol["name"],
                        pol["description"],
                        pol["category"],
                        pol["severity"],
                        pol["action"],
                        pol["pattern"],
                        json.dumps(pol["target_tools"]),
                        json.dumps(pol["allowed_roles"]),
                        1 if pol["enabled"] else 0,
                        1 if pol["builtin"] else 0,
                        utc_now_iso(),
                    ),
                )


def _row_to_policy(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "description": row["description"],
        "category": row["category"],
        "severity": row["severity"],
        "action": row["action"],
        "pattern": row["pattern"],
        "target_tools": json.loads(row["target_tools"]),
        "allowed_roles": json.loads(row["allowed_roles"]),
        "enabled": bool(row["enabled"]),
        "builtin": bool(row["builtin"]),
        "created_at": row["created_at"],
    }


def list_policies(enabled_only: bool = False, db_path: str | None = None) -> list[dict[str, Any]]:
    with get_conn(db_path) as conn:
        if enabled_only:
            rows = conn.execute("SELECT * FROM policies WHERE enabled = 1 ORDER BY builtin DESC, created_at ASC").fetchall()
        else:
            rows = conn.execute("SELECT * FROM policies ORDER BY builtin DESC, created_at ASC").fetchall()
    return [_row_to_policy(r) for r in rows]


def create_policy(data: dict[str, Any], db_path: str | None = None) -> dict[str, Any]:
    pol_id = f"pol-{uuid.uuid4().hex[:8]}"
    now = utc_now_iso()
    with get_conn(db_path) as conn:
        conn.execute(
            """
            INSERT INTO policies (
                id, name, description, category, severity, action,
                pattern, target_tools, allowed_roles, enabled, builtin, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (
                pol_id,
                data["name"],
                data["description"],
                data["category"],
                data["severity"],
                data["action"],
                data["pattern"],
                json.dumps(data.get("target_tools", [])),
                json.dumps(data.get("allowed_roles", ["admin"])),
                1 if data.get("enabled", True) else 0,
                now,
            ),
        )
        row = conn.execute("SELECT * FROM policies WHERE id = ?", (pol_id,)).fetchone()
    return _row_to_policy(row)


def update_policy(pol_id: str, updates: dict[str, Any], db_path: str | None = None) -> dict[str, Any] | None:
    with get_conn(db_path) as conn:
        row = conn.execute("SELECT * FROM policies WHERE id = ?", (pol_id,)).fetchone()
        if not row:
            return None
        current = _row_to_policy(row)
        merged = {**current, **{k: v for k, v in updates.items() if v is not None}}
        conn.execute(
            """
            UPDATE policies
            SET name = ?, description = ?, severity = ?, action = ?,
                pattern = ?, target_tools = ?, allowed_roles = ?, enabled = ?
            WHERE id = ?
            """,
            (
                merged["name"],
                merged["description"],
                merged["severity"],
                merged["action"],
                merged["pattern"],
                json.dumps(merged["target_tools"]),
                json.dumps(merged["allowed_roles"]),
                1 if merged["enabled"] else 0,
                pol_id,
            ),
        )
        updated = conn.execute("SELECT * FROM policies WHERE id = ?", (pol_id,)).fetchone()
    return _row_to_policy(updated)


def delete_policy(pol_id: str, db_path: str | None = None) -> bool:
    with get_conn(db_path) as conn:
        cur = conn.execute("DELETE FROM policies WHERE id = ? AND builtin = 0", (pol_id,))
        return cur.rowcount > 0


def save_audit_log(entry: dict[str, Any], db_path: str | None = None) -> None:
    with get_conn(db_path) as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (
                id, verdict, risk_score, latency_ms, agent_role, user_role,
                prompt_preview, sanitized_prompt, findings_json, pii_json,
                policies_json, guard_trace_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry["inspection_id"],
                entry["verdict"],
                entry["risk_score"],
                entry["latency_ms"],
                entry["agent_role"],
                entry["user_role"],
                entry["prompt_preview"],
                entry["sanitized_prompt"],
                json.dumps(entry["findings"]),
                json.dumps(entry["pii_entities"]),
                json.dumps(entry["policy_evaluations"]),
                json.dumps(entry["guard_trace"]),
                entry["created_at"],
            ),
        )


def list_audit_logs(
    limit: int = 50,
    verdict: str | None = None,
    search: str | None = None,
    db_path: str | None = None,
) -> list[dict[str, Any]]:
    query = "SELECT * FROM audit_logs WHERE 1=1"
    params: list[Any] = []
    if verdict and verdict != "ALL":
        query += " AND verdict = ?"
        params.append(verdict)
    if search:
        query += " AND (prompt_preview LIKE ? OR findings_json LIKE ?)"
        like = f"%{search}%"
        params.extend([like, like])
    query += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)

    with get_conn(db_path) as conn:
        rows = conn.execute(query, params).fetchall()

    results = []
    for r in rows:
        results.append(
            {
                "inspection_id": r["id"],
                "verdict": r["verdict"],
                "risk_score": r["risk_score"],
                "latency_ms": r["latency_ms"],
                "agent_role": r["agent_role"],
                "user_role": r["user_role"],
                "prompt_preview": r["prompt_preview"],
                "sanitized_prompt": r["sanitized_prompt"],
                "findings": json.loads(r["findings_json"]),
                "pii_entities": json.loads(r["pii_json"]),
                "policy_evaluations": json.loads(r["policies_json"]),
                "guard_trace": json.loads(r["guard_trace_json"]),
                "created_at": r["created_at"],
            }
        )
    return results


def clear_audit_logs(db_path: str | None = None) -> int:
    with get_conn(db_path) as conn:
        cur = conn.execute("DELETE FROM audit_logs")
        return cur.rowcount


def get_metrics_summary(db_path: str | None = None) -> dict[str, Any]:
    with get_conn(db_path) as conn:
        total_row = conn.execute(
            "SELECT COUNT(*) AS total, COALESCE(AVG(latency_ms), 0) AS avg_lat, COALESCE(AVG(risk_score), 0) AS avg_risk FROM audit_logs"
        ).fetchone()
        verdict_rows = conn.execute(
            "SELECT verdict, COUNT(*) AS cnt FROM audit_logs GROUP BY verdict"
        ).fetchall()
        recent_rows = conn.execute(
            "SELECT findings_json, verdict, risk_score, created_at FROM audit_logs ORDER BY created_at DESC LIMIT 100"
        ).fetchall()
        active_policies_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM policies WHERE enabled = 1"
        ).fetchone()

    verdicts = {"ALLOW": 0, "REDACT": 0, "WARN": 0, "BLOCK": 0}
    for vr in verdict_rows:
        verdicts[vr["verdict"]] = vr["cnt"]

    category_counts: dict[str, int] = {"injection": 0, "pii": 0, "policy": 0, "llm_verifier": 0}
    for rr in recent_rows:
        for finding in json.loads(rr["findings_json"]):
            stage = finding.get("stage", "policy")
            category_counts[stage] = category_counts.get(stage, 0) + 1

    return {
        "total_inspections": total_row["total"],
        "avg_latency_ms": round(float(total_row["avg_lat"]), 2),
        "avg_risk_score": round(float(total_row["avg_risk"]), 1),
        "verdict_breakdown": verdicts,
        "threat_stages": category_counts,
        "active_policies": active_policies_row["cnt"],
    }
