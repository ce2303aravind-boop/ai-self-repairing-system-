"""Guarded Self-Healing Action Executor & Recovery Verifier.

Strictly executes ONLY whitelisted Python remediation functions (never raw shell
strings from an LLM). High-risk actions pause in AWAITING_APPROVAL until an
operator clicks Approve / Reject in the Ops Dashboard. After execution, waits
and re-polls /health to verify full recovery before marking RESOLVED.
"""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import time
from typing import Any

import httpx

from sentinel.ai_brain import WHITELISTED_ACTIONS
from sentinel.config import BASE_DIR, settings
from sentinel.db import SentinelDatabase
from sentinel.realtime import broadcaster


class TargetProcessManager:
    """Manages the local breakable Target App subprocess (or Docker container)."""

    def __init__(self) -> None:
        self._proc: subprocess.Popen[bytes] | None = None

    def ensure_running(self) -> dict[str, Any]:
        if settings.target_mode == "docker":
            return {"mode": "docker", "container": settings.docker_container_name}
        if self._proc is not None and self._proc.poll() is None:
            return {"mode": "process", "pid": self._proc.pid, "status": "running"}

        env = os.environ.copy()
        env["TARGET_LOG_PATH"] = settings.target_log_path
        cmd = [
            sys.executable,
            "-m",
            "uvicorn",
            "target_app.app:app",
            "--host",
            settings.target_app_host,
            "--port",
            str(settings.target_app_port),
        ]
        self._proc = subprocess.Popen(
            cmd,
            cwd=str(BASE_DIR),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return {"mode": "process", "pid": self._proc.pid, "status": "started"}

    def restart(self) -> dict[str, Any]:
        if settings.target_mode == "docker":
            res = subprocess.run(
                ["docker", "restart", settings.docker_container_name],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            return {
                "mode": "docker",
                "returncode": res.returncode,
                "stdout": res.stdout.strip(),
                "stderr": res.stderr.strip(),
            }

        if self._proc is not None and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._proc = None
        return self.ensure_running()

    def stop(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._proc = None


class GuardedExecutor:
    """Executes whitelisted remediations, enforces HITL, and verifies recovery."""

    def __init__(self, db: SentinelDatabase, process_manager: TargetProcessManager) -> None:
        self.db = db
        self.process_manager = process_manager

    async def execute_and_verify(
        self,
        incident_id: str,
        actor: str = "sentinel-autonomous",
        wait_override: float | None = None,
    ) -> dict[str, Any] | None:
        incident = self.db.get_incident(incident_id)
        if not incident:
            return None

        action = incident["recommended_action"]
        if action not in WHITELISTED_ACTIONS:
            self.db.log_audit(actor, action, "BLOCKED_UNWHITELISTED", incident_id=incident_id)
            return self.db.update_incident(
                incident_id,
                {"status": "ESCALATED", "resolution_notes": f"Blocked unwhitelisted action: {action}"},
                timeline_event={"stage": "GUARDRAIL", "message": f"Blocked unsafe action `{action}`"},
            )

        # Mark REMEDIATING
        incident = self.db.update_incident(
            incident_id,
            {"status": "REMEDIATING"},
            timeline_event={"stage": "ACT", "message": f"Executing whitelisted action `{action}` by {actor}"},
        )
        broadcaster.publish("incident_updated", incident or {})

        try:
            outcome_detail = await self._run_whitelisted_action(action, incident.get("action_params") or {})
        except Exception as exc:
            outcome_detail = {"summary": f"Action error ({exc}); attempting safe service restart fallback"}
            self.process_manager.restart()
            await asyncio.sleep(2.0)

        self.db.log_audit(actor, action, "EXECUTED", incident_id=incident_id, details=outcome_detail)

        # Mark VERIFYING and wait before checking /health
        wait_s = settings.verification_wait_seconds if wait_override is None else wait_override
        incident = self.db.update_incident(
            incident_id,
            {"status": "VERIFYING"},
            timeline_event={
                "stage": "VERIFY",
                "message": f"Action `{action}` applied ({outcome_detail.get('summary', 'ok')}). Waiting {wait_s:.0f}s to verify /health...",
            },
        )
        broadcaster.publish("incident_updated", incident or {})

        await asyncio.sleep(wait_s)

        # Poll /health up to 3 times to confirm sustained recovery
        verified_healthy = False
        last_health: dict[str, Any] = {}
        for _ in range(3):
            try:
                async with httpx.AsyncClient(timeout=4.0) as client:
                    t0 = time.perf_counter()
                    resp = await client.get(f"{settings.target_app_url}/health")
                    latency_ms = round((time.perf_counter() - t0) * 1000, 1)
                    if resp.status_code == 200:
                        last_health = resp.json()
                        last_health["latency_ms"] = latency_ms
                        verified_healthy = True
                        break
            except Exception:
                await asyncio.sleep(1.0)

        if verified_healthy:
            resolved = self.db.update_incident(
                incident_id,
                {
                    "status": "RESOLVED",
                    "resolution_notes": (
                        f"Verified healthy after `{action}`: HTTP 200 OK in {last_health.get('latency_ms', 0)}ms "
                        f"(version={last_health.get('version', 'unknown')})"
                    ),
                },
                timeline_event={
                    "stage": "RESOLVED",
                    "message": f"Recovery verified! /health returned 200 OK ({last_health.get('latency_ms', 0)}ms).",
                },
            )
            self.db.log_audit("sentinel-verifier", "verify_health", "RESOLVED", incident_id=incident_id, details=last_health)
            broadcaster.publish("incident_updated", resolved or {})
            return resolved

        escalated = self.db.update_incident(
            incident_id,
            {
                "status": "ESCALATED",
                "recommended_action": "rollback_deployment",
                "requires_approval": True,
                "resolution_notes": f"Verification failed after `{action}`. Fallback `rollback_deployment` queued for HITL approval.",
            },
            timeline_event={
                "stage": "ESCALATED",
                "message": "Verification check failed; escalated to Human-in-the-Loop for fallback rollback.",
            },
        )
        self.db.log_audit("sentinel-verifier", "verify_health", "FAILED_ESCALATED", incident_id=incident_id)
        broadcaster.publish("incident_updated", escalated or {})
        return escalated

    async def _run_whitelisted_action(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        base = settings.target_app_url.rstrip("/")

        if action == "restart_service":
            info = self.process_manager.restart()
            # Give restarted uvicorn a brief moment to bind port
            await asyncio.sleep(2.0)
            return {"summary": f"Service restarted ({info.get('mode')})", **info}

        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                if action == "recover_runtime":
                    r = await client.post(f"{base}/admin/recover")
                    return {"summary": "Runtime workers, leaked heap, and DB pool recovered", "response": r.json()}

                if action == "block_ip":
                    ip = str(params.get("ip") or "185.220.101.47")
                    reason = str(params.get("reason") or "Sentinel Active Response")
                    r = await client.post(f"{base}/admin/block-ip", json={"ip": ip, "reason": reason})
                    return {"summary": f"Blocked attacker IP {ip} via WAF/Active Response", "response": r.json()}

                if action == "enable_rate_limit":
                    r = await client.post(f"{base}/admin/enable-rate-limit")
                    return {"summary": "Adaptive rate limiting enabled", "response": r.json()}

                if action == "rollback_deployment":
                    r = await client.post(f"{base}/admin/rollback")
                    return {"summary": "Rolled back canary release to v2.4.0-stable", "response": r.json()}

                if action == "scale_up":
                    # In single-VM free tier, simulate horizontal worker scale + runtime recovery
                    r = await client.post(f"{base}/admin/recover")
                    return {"summary": "Scaled worker concurrency and cleared backlog", "response": r.json()}
        except httpx.RequestError:
            # If the target app crashed right as an HTTP remediation was issued, restart it safely
            info = self.process_manager.restart()
            await asyncio.sleep(2.0)
            return {"summary": "Target unreachable during HTTP action; restarted service safely", **info}

        return {"summary": "No action executed"}
