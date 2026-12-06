"""Background Observe -> Think -> Act -> Verify Loop for Project Sentinel."""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from typing import Any

import httpx
import psutil

from sentinel.ai_brain import analyze_incident_with_ai
from sentinel.config import settings
from sentinel.db import SentinelDatabase
from sentinel.executor import GuardedExecutor
from sentinel.ml_detector import HybridAnomalyDetector
from sentinel.realtime import broadcaster
from sentinel.security.crowdsec_cti import is_public_ip, lookup_ip_reputation


class SentinelMonitor:
    """Polls Target App health, latency, system/process stats, and logs every N seconds."""

    def __init__(
        self,
        db: SentinelDatabase,
        detector: HybridAnomalyDetector,
        executor: GuardedExecutor,
    ) -> None:
        self.db = db
        self.detector = detector
        self.executor = executor
        self._running = False
        self._task: asyncio.Task[None] | None = None
        self._active_incident_tasks: set[asyncio.Task[Any]] = set()
        self.latest_metric: dict[str, Any] = {}
        self.latest_logs: list[dict[str, Any]] = []
        self.last_cooldown_by_category: dict[str, float] = {}

    async def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._task = asyncio.create_task(self._loop(), name="sentinel-observe-loop")

    async def stop(self) -> None:
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        for t in list(self._active_incident_tasks):
            t.cancel()

    async def collect_once(self) -> dict[str, Any]:
        """Perform one full observation tick and return the telemetry snapshot."""
        ts = datetime.now(timezone.utc).isoformat()
        base = settings.target_app_url.rstrip("/")

        healthy = False
        status_code = 0
        latency_ms = 0.0
        cpu_percent = 0.0
        memory_mb = 0.0
        memory_percent = psutil.virtual_memory().percent
        error_rate = 0.0
        version = "unknown"
        logs: list[dict[str, Any]] = []

        async with httpx.AsyncClient(timeout=4.0) as client:
            t0 = time.perf_counter()
            try:
                resp = await client.get(f"{base}/health")
                latency_ms = round((time.perf_counter() - t0) * 1000, 1)
                status_code = resp.status_code
                data = resp.json()
                healthy = resp.status_code == 200
                cpu_percent = float(data.get("cpu_percent", psutil.cpu_percent(interval=None)))
                memory_mb = float(data.get("memory_mb", 0.0))
                version = str(data.get("version", "v2.4.0-stable"))
                total_req = max(1, int(data.get("total_requests", 0)))
                err_req = int(data.get("error_requests", 0))
                error_rate = round(err_req / total_req, 3) if data.get("total_requests", 0) > 0 else 0.0
                if not healthy and error_rate == 0.0:
                    error_rate = 1.0
                # Approximate process memory pressure vs 512MB container budget
                if memory_mb > 0:
                    memory_percent = min(99.0, round(max(memory_percent * 0.4, (memory_mb / 420.0) * 100.0), 1))
            except Exception:
                latency_ms = round((time.perf_counter() - t0) * 1000, 1)
                healthy = False
                status_code = 0
                memory_percent = 0.0
                error_rate = 1.0

            if status_code != 0:
                try:
                    log_resp = await client.get(f"{base}/logs?limit=40")
                    if log_resp.status_code == 200:
                        logs = log_resp.json().get("logs", [])
                        self.latest_logs = logs
                except Exception:
                    logs = self.latest_logs

        eval_result = self.detector.evaluate(
            healthy=healthy,
            status_code=status_code,
            cpu_percent=cpu_percent,
            memory_percent=memory_percent,
            latency_ms=latency_ms,
            error_rate=error_rate,
            recent_logs=logs,
        )

        snapshot = {
            "ts": ts,
            "healthy": healthy,
            "status_code": status_code,
            "cpu_percent": round(cpu_percent, 1),
            "memory_mb": round(memory_mb, 1),
            "memory_percent": round(memory_percent, 1),
            "latency_ms": latency_ms,
            "error_rate": error_rate,
            "anomaly_score": eval_result.anomaly_score,
            "is_anomaly": eval_result.is_anomaly,
            "category": eval_result.category,
            "reasons": eval_result.reasons,
            "z_scores": eval_result.z_scores,
            "model_used": eval_result.model_used,
            "version": version,
        }
        self.latest_metric = snapshot
        self.db.record_metric(snapshot)
        broadcaster.publish("metric", snapshot)

        if eval_result.is_anomaly:
            await self._maybe_trigger_incident(snapshot, eval_result.reasons, eval_result.category, eval_result.severity, logs)

        return snapshot

    async def _maybe_trigger_incident(
        self,
        snapshot: dict[str, Any],
        reasons: list[str],
        category: str,
        severity: str,
        logs: list[dict[str, Any]],
        source: str = "sentinel_monitor",
        seed: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        # Deduplicate if an incident for this category is already open/active
        if self.db.has_active_incident(category) or self.db.has_active_incident():
            return None

        now = time.time()
        last_ts = self.last_cooldown_by_category.get(category, 0.0)
        if now - last_ts < 12.0:
            return None
        self.last_cooldown_by_category[category] = now

        title = (seed or {}).get("title") or f"[{severity}] {category.replace('_', ' ').title()} detected"
        incident = self.db.create_incident(
            {
                "title": title,
                "source": source,
                "category": category,
                "severity": severity,
                "status": "ANALYZING",
                "anomaly_score": snapshot.get("anomaly_score", 0.9),
                "metrics_snapshot": snapshot,
                "logs_excerpt": logs[-25:],
                "security_context": self.db.list_security_findings(limit=5),
            }
        )
        broadcaster.publish("incident_created", incident)

        task = asyncio.create_task(
            self._process_incident_pipeline(incident["id"], category, severity, reasons, snapshot, logs, seed)
        )
        self._active_incident_tasks.add(task)
        task.add_done_callback(self._active_incident_tasks.discard)
        return incident

    async def trigger_external_incident(
        self,
        *,
        source: str,
        category: str,
        severity: str,
        title: str,
        reasons: list[str],
        logs: list[dict[str, Any]],
        seed: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Trigger immediate AI RCA + remediation for Wazuh/security webhook events."""
        snapshot = self.latest_metric or {
            "ts": datetime.now(timezone.utc).isoformat(),
            "healthy": False,
            "status_code": 200,
            "cpu_percent": 22.0,
            "memory_mb": 64.0,
            "memory_percent": 40.0,
            "latency_ms": 45.0,
            "error_rate": 0.0,
            "anomaly_score": 0.95,
            "is_anomaly": True,
            "version": "v2.4.0-stable",
        }
        incident = self.db.create_incident(
            {
                "title": title,
                "source": source,
                "category": category,
                "severity": severity,
                "status": "ANALYZING",
                "anomaly_score": 0.95,
                "metrics_snapshot": snapshot,
                "logs_excerpt": logs[-25:],
                "security_context": self.db.list_security_findings(limit=5),
            }
        )
        broadcaster.publish("incident_created", incident)
        task = asyncio.create_task(
            self._process_incident_pipeline(incident["id"], category, severity, reasons, snapshot, logs, seed)
        )
        self._active_incident_tasks.add(task)
        task.add_done_callback(self._active_incident_tasks.discard)
        return incident

    async def _process_incident_pipeline(
        self,
        incident_id: str,
        category: str,
        severity: str,
        reasons: list[str],
        snapshot: dict[str, Any],
        logs: list[dict[str, Any]],
        seed: dict[str, Any] | None = None,
    ) -> None:
        enriched_seed = dict(seed or {})
        candidate_ip = str(enriched_seed.get("src_ip") or "")
        if not candidate_ip:
            for entry in reversed(logs[-15:]):
                if entry.get("src_ip") and is_public_ip(str(entry["src_ip"])):
                    candidate_ip = str(entry["src_ip"])
                    break

        if candidate_ip and is_public_ip(candidate_ip):
            ct_intel = await lookup_ip_reputation(candidate_ip)
            enriched_seed["crowdsec_intel"] = ct_intel
            if ct_intel.get("finding"):
                saved_ct = self.db.upsert_security_finding(ct_intel["finding"])
                broadcaster.publish("security_finding", saved_ct)
            updated_ct = self.db.update_incident(
                incident_id,
                {},
                timeline_event={
                    "stage": "CROWDSEC",
                    "message": f"CrowdSec CTI ({candidate_ip}): {ct_intel.get('summary', 'checked')}",
                },
            )
            broadcaster.publish("incident_updated", updated_ct or {})

        sec_findings = self.db.list_security_findings(limit=10)
        rca = await analyze_incident_with_ai(
            category=category,
            severity=severity,
            reasons=reasons,
            metrics=snapshot,
            logs=logs,
            security_findings=sec_findings,
            seed=enriched_seed,
        )

        auto_execute = (not rca.requires_approval) or settings.full_autopilot
        next_status = "REMEDIATING" if auto_execute else "AWAITING_APPROVAL"
        updated = self.db.update_incident(
            incident_id,
            {
                "severity": rca.severity,
                "root_cause": rca.root_cause,
                "recommended_action": rca.recommended_action,
                "requires_approval": False if auto_execute else rca.requires_approval,
                "action_params": rca.action_params,
                "confidence": rca.confidence,
                "ai_engine": rca.ai_engine,
                "status": next_status,
                "security_context": sec_findings[:5],
            },
            timeline_event={
                "stage": "THINK",
                "message": (
                    f"AI RCA ({rca.ai_engine}): {rca.recommended_action} "
                    f"({'auto-heal triggered' if auto_execute else 'HITL approval required'})"
                ),
            },
        )
        broadcaster.publish("incident_updated", updated or {})

        if auto_execute:
            actor = "sentinel-autopilot" if (rca.requires_approval and settings.full_autopilot) else "sentinel-autonomous"
            await self.executor.execute_and_verify(incident_id, actor=actor)

    async def _loop(self) -> None:
        while self._running:
            try:
                await self.collect_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                broadcaster.publish("monitor_error", {"error": str(exc)})
            await asyncio.sleep(settings.poll_interval_seconds)
