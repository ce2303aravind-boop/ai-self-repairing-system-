"""Persistence layer for Project Sentinel: local SQLite + optional Neon / Supabase Postgres sync."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sentinel.config import BASE_DIR, settings

try:
    import psycopg
except Exception:  # pragma: no cover
    psycopg = None  # type: ignore

try:
    from supabase import create_client, Client as SupabaseClient
except Exception:  # pragma: no cover
    create_client = None
    SupabaseClient = Any  # type: ignore


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class SentinelDatabase:
    """Thread-safe SQLite store with optional non-blocking Neon & Supabase Postgres dual-write."""

    def __init__(self, db_path: str | None = None, neon_url: str | None = None) -> None:
        self.db_path = db_path or settings.sqlite_path
        self._neon_url = (settings.neon_database_url if neon_url is None else neon_url).strip()
        self._lock = threading.Lock()
        self._neon_lock = threading.Lock()
        self._cloud_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="sentinel-cloud-db")
        self._last_cloud_future: Future[Any] | None = None
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._neon_conn = self._init_neon()
        self._supabase = self._init_supabase()

    def _init_neon(self) -> Any:
        if not self._neon_url or psycopg is None:
            return None
        try:
            conn = psycopg.connect(self._neon_url, autocommit=True, connect_timeout=8)
            schema_file = BASE_DIR / "neon" / "schema.sql"
            if schema_file.exists():
                with conn.cursor() as cur:
                    cur.execute(schema_file.read_text(encoding="utf-8"))
            return conn
        except Exception:
            return None

    def _init_supabase(self) -> Any:
        url = settings.supabase_url.strip()
        key = (settings.supabase_secret_key or settings.supabase_publishable_key).strip()
        if url and key and create_client is not None:
            try:
                return create_client(url, key)
            except Exception:
                return None
        return None

    @property
    def neon_enabled(self) -> bool:
        return self._neon_conn is not None

    @property
    def supabase_enabled(self) -> bool:
        return self._supabase is not None

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    source TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    root_cause TEXT NOT NULL,
                    recommended_action TEXT NOT NULL,
                    requires_approval INTEGER NOT NULL DEFAULT 0,
                    action_params TEXT NOT NULL DEFAULT '{}',
                    confidence REAL NOT NULL DEFAULT 0.0,
                    ai_engine TEXT NOT NULL DEFAULT 'hybrid',
                    anomaly_score REAL NOT NULL DEFAULT 0.0,
                    metrics_snapshot TEXT NOT NULL DEFAULT '{}',
                    logs_excerpt TEXT NOT NULL DEFAULT '[]',
                    security_context TEXT NOT NULL DEFAULT '[]',
                    timeline TEXT NOT NULL DEFAULT '[]',
                    resolution_notes TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    resolved_at TEXT
                );

                CREATE TABLE IF NOT EXISTS metrics_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    healthy INTEGER NOT NULL,
                    status_code INTEGER NOT NULL,
                    cpu_percent REAL NOT NULL,
                    memory_mb REAL NOT NULL,
                    memory_percent REAL NOT NULL,
                    latency_ms REAL NOT NULL,
                    error_rate REAL NOT NULL,
                    anomaly_score REAL NOT NULL,
                    is_anomaly INTEGER NOT NULL,
                    version TEXT NOT NULL DEFAULT 'v2.4.0-stable'
                );

                CREATE TABLE IF NOT EXISTS security_findings (
                    id TEXT PRIMARY KEY,
                    tool TEXT NOT NULL,
                    package_or_rule TEXT NOT NULL,
                    cve_or_rule_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    remediation TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    raw_payload TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id TEXT PRIMARY KEY,
                    incident_id TEXT,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    details TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    def _exec_neon_sync(self, query: str, params: tuple[Any, ...]) -> None:
        if not self._neon_url or psycopg is None:
            return
        with self._neon_lock:
            for attempt in range(2):
                try:
                    if self._neon_conn is None or self._neon_conn.closed:
                        self._neon_conn = psycopg.connect(self._neon_url, autocommit=True, connect_timeout=8)
                    with self._neon_conn.cursor() as cur:
                        cur.execute(query, params)
                    return
                except Exception:
                    self._neon_conn = None
                    if attempt == 1:
                        return

    def _exec_neon(self, query: str, params: tuple[Any, ...]) -> None:
        if not self._neon_url or psycopg is None:
            return
        self._last_cloud_future = self._cloud_pool.submit(self._exec_neon_sync, query, params)

    def _sync_supabase(self, table: str, row: dict[str, Any], upsert: bool = True) -> None:
        if self._supabase is None:
            return

        def _do_sync() -> None:
            try:
                if upsert:
                    self._supabase.table(table).upsert(row).execute()
                else:
                    self._supabase.table(table).insert(row).execute()
            except Exception:
                pass

        self._last_cloud_future = self._cloud_pool.submit(_do_sync)

    def flush_cloud_sync(self, timeout: float = 10.0) -> None:
        fut = self._last_cloud_future
        if fut is not None:
            try:
                fut.result(timeout=timeout)
            except Exception:
                pass

    def record_metric(self, metric: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO metrics_snapshots
                (ts, healthy, status_code, cpu_percent, memory_mb, memory_percent, latency_ms, error_rate, anomaly_score, is_anomaly, version)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    metric["ts"],
                    1 if metric["healthy"] else 0,
                    metric["status_code"],
                    metric["cpu_percent"],
                    metric["memory_mb"],
                    metric["memory_percent"],
                    metric["latency_ms"],
                    metric["error_rate"],
                    metric["anomaly_score"],
                    1 if metric["is_anomaly"] else 0,
                    metric.get("version", "v2.4.0-stable"),
                ),
            )
            # Keep last 500 local samples to stay lightweight
            self._conn.execute(
                "DELETE FROM metrics_snapshots WHERE id NOT IN (SELECT id FROM metrics_snapshots ORDER BY id DESC LIMIT 500)"
            )
            self._conn.commit()

        self._exec_neon(
            """
            INSERT INTO public.metrics_snapshots
            (ts, healthy, status_code, cpu_percent, memory_mb, memory_percent, latency_ms, error_rate, anomaly_score, is_anomaly, version)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                metric["ts"],
                bool(metric["healthy"]),
                int(metric["status_code"]),
                float(metric["cpu_percent"]),
                float(metric["memory_mb"]),
                float(metric["memory_percent"]),
                float(metric["latency_ms"]),
                float(metric["error_rate"]),
                float(metric["anomaly_score"]),
                bool(metric["is_anomaly"]),
                metric.get("version", "v2.4.0-stable"),
            ),
        )

        self._sync_supabase(
            "metrics_snapshots",
            {
                "ts": metric["ts"],
                "healthy": bool(metric["healthy"]),
                "status_code": metric["status_code"],
                "cpu_percent": metric["cpu_percent"],
                "memory_mb": metric["memory_mb"],
                "memory_percent": metric["memory_percent"],
                "latency_ms": metric["latency_ms"],
                "error_rate": metric["error_rate"],
                "anomaly_score": metric["anomaly_score"],
                "is_anomaly": bool(metric["is_anomaly"]),
                "version": metric.get("version", "v2.4.0-stable"),
            },
            upsert=False,
        )

    def get_recent_metrics(self, limit: int = 60) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM metrics_snapshots ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        items = [dict(r) for r in reversed(rows)]
        for item in items:
            item["healthy"] = bool(item["healthy"])
            item["is_anomaly"] = bool(item["is_anomaly"])
        return items

    def create_incident(self, data: dict[str, Any]) -> dict[str, Any]:
        inc_id = data.get("id") or f"inc-{uuid.uuid4().hex[:10]}"
        now = utc_now()
        timeline = data.get("timeline") or [
            {"ts": now, "stage": "OBSERVE", "message": f"Incident triggered by {data['source']}"}
        ]
        record = {
            "id": inc_id,
            "title": data["title"],
            "source": data["source"],
            "category": data["category"],
            "severity": data["severity"],
            "status": data.get("status", "ANALYZING"),
            "root_cause": data.get("root_cause", "Investigating telemetry and logs..."),
            "recommended_action": data.get("recommended_action", "restart_service"),
            "requires_approval": bool(data.get("requires_approval", False)),
            "action_params": data.get("action_params", {}),
            "confidence": float(data.get("confidence", 0.85)),
            "ai_engine": data.get("ai_engine", "hybrid"),
            "anomaly_score": float(data.get("anomaly_score", 0.0)),
            "metrics_snapshot": data.get("metrics_snapshot", {}),
            "logs_excerpt": data.get("logs_excerpt", []),
            "security_context": data.get("security_context", []),
            "timeline": timeline,
            "resolution_notes": data.get("resolution_notes", ""),
            "created_at": now,
            "updated_at": now,
            "resolved_at": None,
        }
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO incidents (
                    id, title, source, category, severity, status, root_cause,
                    recommended_action, requires_approval, action_params, confidence,
                    ai_engine, anomaly_score, metrics_snapshot, logs_excerpt,
                    security_context, timeline, resolution_notes, created_at, updated_at, resolved_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["id"],
                    record["title"],
                    record["source"],
                    record["category"],
                    record["severity"],
                    record["status"],
                    record["root_cause"],
                    record["recommended_action"],
                    1 if record["requires_approval"] else 0,
                    json.dumps(record["action_params"]),
                    record["confidence"],
                    record["ai_engine"],
                    record["anomaly_score"],
                    json.dumps(record["metrics_snapshot"]),
                    json.dumps(record["logs_excerpt"]),
                    json.dumps(record["security_context"]),
                    json.dumps(record["timeline"]),
                    record["resolution_notes"],
                    record["created_at"],
                    record["updated_at"],
                    record["resolved_at"],
                ),
            )
            self._conn.commit()
        self._upsert_incident_neon(record)
        self._sync_supabase("incidents", record)
        return record

    def _upsert_incident_neon(self, record: dict[str, Any]) -> None:
        self._exec_neon(
            """
            INSERT INTO public.incidents (
                id, title, source, category, severity, status, root_cause,
                recommended_action, requires_approval, action_params, confidence,
                ai_engine, anomaly_score, metrics_snapshot, logs_excerpt,
                security_context, timeline, resolution_notes, created_at, updated_at, resolved_at
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s::jsonb, %s::jsonb, %s::jsonb, %s::jsonb, %s, %s, %s, %s)
            ON CONFLICT (id) DO UPDATE SET
                title = EXCLUDED.title,
                source = EXCLUDED.source,
                category = EXCLUDED.category,
                severity = EXCLUDED.severity,
                status = EXCLUDED.status,
                root_cause = EXCLUDED.root_cause,
                recommended_action = EXCLUDED.recommended_action,
                requires_approval = EXCLUDED.requires_approval,
                action_params = EXCLUDED.action_params,
                confidence = EXCLUDED.confidence,
                ai_engine = EXCLUDED.ai_engine,
                anomaly_score = EXCLUDED.anomaly_score,
                metrics_snapshot = EXCLUDED.metrics_snapshot,
                logs_excerpt = EXCLUDED.logs_excerpt,
                security_context = EXCLUDED.security_context,
                timeline = EXCLUDED.timeline,
                resolution_notes = EXCLUDED.resolution_notes,
                updated_at = EXCLUDED.updated_at,
                resolved_at = EXCLUDED.resolved_at
            """,
            (
                record["id"],
                record["title"],
                record["source"],
                record["category"],
                record["severity"],
                record["status"],
                record["root_cause"],
                record["recommended_action"],
                bool(record["requires_approval"]),
                json.dumps(record["action_params"]),
                float(record["confidence"]),
                record["ai_engine"],
                float(record["anomaly_score"]),
                json.dumps(record["metrics_snapshot"]),
                json.dumps(record["logs_excerpt"]),
                json.dumps(record["security_context"]),
                json.dumps(record["timeline"]),
                record["resolution_notes"],
                record["created_at"],
                record["updated_at"],
                record["resolved_at"],
            ),
        )

    def update_incident(self, inc_id: str, updates: dict[str, Any], timeline_event: dict[str, str] | None = None) -> dict[str, Any] | None:
        existing = self.get_incident(inc_id)
        if not existing:
            return None

        timeline = list(existing["timeline"])
        if timeline_event:
            timeline.append({"ts": utc_now(), **timeline_event})

        merged = {**existing, **updates, "timeline": timeline, "updated_at": utc_now()}
        if merged.get("status") == "RESOLVED" and not merged.get("resolved_at"):
            merged["resolved_at"] = utc_now()

        with self._lock:
            self._conn.execute(
                """
                UPDATE incidents SET
                    title = ?, source = ?, category = ?, severity = ?, status = ?,
                    root_cause = ?, recommended_action = ?, requires_approval = ?,
                    action_params = ?, confidence = ?, ai_engine = ?, anomaly_score = ?,
                    metrics_snapshot = ?, logs_excerpt = ?, security_context = ?,
                    timeline = ?, resolution_notes = ?, updated_at = ?, resolved_at = ?
                WHERE id = ?
                """,
                (
                    merged["title"],
                    merged["source"],
                    merged["category"],
                    merged["severity"],
                    merged["status"],
                    merged["root_cause"],
                    merged["recommended_action"],
                    1 if merged["requires_approval"] else 0,
                    json.dumps(merged["action_params"]),
                    float(merged["confidence"]),
                    merged["ai_engine"],
                    float(merged["anomaly_score"]),
                    json.dumps(merged["metrics_snapshot"]),
                    json.dumps(merged["logs_excerpt"]),
                    json.dumps(merged["security_context"]),
                    json.dumps(merged["timeline"]),
                    merged["resolution_notes"],
                    merged["updated_at"],
                    merged["resolved_at"],
                    inc_id,
                ),
            )
            self._conn.commit()
        self._upsert_incident_neon(merged)
        self._sync_supabase("incidents", merged)
        return merged

    def _row_to_incident(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["requires_approval"] = bool(d["requires_approval"])
        for field in ("action_params", "metrics_snapshot", "logs_excerpt", "security_context", "timeline"):
            d[field] = json.loads(d[field]) if isinstance(d[field], str) else d[field]
        return d

    def get_incident(self, inc_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
        return self._row_to_incident(row) if row else None

    def list_incidents(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM incidents ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._row_to_incident(r) for r in rows]

    def has_active_incident(self, category: str | None = None) -> dict[str, Any] | None:
        with self._lock:
            if category:
                row = self._conn.execute(
                    "SELECT * FROM incidents WHERE status IN ('ANALYZING', 'AWAITING_APPROVAL', 'REMEDIATING', 'VERIFYING') AND category = ? ORDER BY created_at DESC LIMIT 1",
                    (category,),
                ).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT * FROM incidents WHERE status IN ('ANALYZING', 'AWAITING_APPROVAL', 'REMEDIATING', 'VERIFYING') ORDER BY created_at DESC LIMIT 1"
                ).fetchone()
        return self._row_to_incident(row) if row else None

    def upsert_security_finding(self, finding: dict[str, Any]) -> dict[str, Any]:
        fid = finding.get("id") or f"sec-{uuid.uuid4().hex[:10]}"
        now = finding.get("created_at") or utc_now()
        record = {
            "id": fid,
            "tool": finding["tool"],
            "package_or_rule": finding["package_or_rule"],
            "cve_or_rule_id": finding["cve_or_rule_id"],
            "severity": finding["severity"],
            "title": finding["title"],
            "remediation": finding["remediation"],
            "status": finding.get("status", "OPEN"),
            "raw_payload": finding.get("raw_payload", {}),
            "created_at": now,
        }
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO security_findings
                (id, tool, package_or_rule, cve_or_rule_id, severity, title, remediation, status, raw_payload, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["id"],
                    record["tool"],
                    record["package_or_rule"],
                    record["cve_or_rule_id"],
                    record["severity"],
                    record["title"],
                    record["remediation"],
                    record["status"],
                    json.dumps(record["raw_payload"]),
                    record["created_at"],
                ),
            )
            self._conn.commit()
        self._exec_neon(
            """
            INSERT INTO public.security_findings
            (id, tool, package_or_rule, cve_or_rule_id, severity, title, remediation, status, raw_payload, created_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s)
            ON CONFLICT (id) DO UPDATE SET
                tool = EXCLUDED.tool,
                package_or_rule = EXCLUDED.package_or_rule,
                cve_or_rule_id = EXCLUDED.cve_or_rule_id,
                severity = EXCLUDED.severity,
                title = EXCLUDED.title,
                remediation = EXCLUDED.remediation,
                status = EXCLUDED.status,
                raw_payload = EXCLUDED.raw_payload,
                created_at = EXCLUDED.created_at
            """,
            (
                record["id"],
                record["tool"],
                record["package_or_rule"],
                record["cve_or_rule_id"],
                record["severity"],
                record["title"],
                record["remediation"],
                record["status"],
                json.dumps(record["raw_payload"]),
                record["created_at"],
            ),
        )
        self._sync_supabase("security_findings", record)
        return record

    def list_security_findings(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM security_findings ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["raw_payload"] = json.loads(d["raw_payload"]) if isinstance(d["raw_payload"], str) else d["raw_payload"]
            out.append(d)
        return out

    def log_audit(self, actor: str, action: str, outcome: str, incident_id: str | None = None, details: dict[str, Any] | None = None) -> dict[str, Any]:
        entry = {
            "id": f"aud-{uuid.uuid4().hex[:10]}",
            "incident_id": incident_id,
            "actor": actor,
            "action": action,
            "outcome": outcome,
            "details": details or {},
            "created_at": utc_now(),
        }
        with self._lock:
            self._conn.execute(
                "INSERT INTO audit_logs (id, incident_id, actor, action, outcome, details, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    entry["id"],
                    entry["incident_id"],
                    entry["actor"],
                    entry["action"],
                    entry["outcome"],
                    json.dumps(entry["details"]),
                    entry["created_at"],
                ),
            )
            self._conn.commit()
        self._exec_neon(
            """
            INSERT INTO public.audit_logs (id, incident_id, actor, action, outcome, details, created_at)
            VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s)
            ON CONFLICT (id) DO NOTHING
            """,
            (
                entry["id"],
                entry["incident_id"],
                entry["actor"],
                entry["action"],
                entry["outcome"],
                json.dumps(entry["details"]),
                entry["created_at"],
            ),
        )
        self._sync_supabase("audit_logs", entry)
        return entry

    def list_audit_logs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["details"] = json.loads(d["details"]) if isinstance(d["details"], str) else d["details"]
            out.append(d)
        return out
