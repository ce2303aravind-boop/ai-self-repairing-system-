"""Project Sentinel — AIOps & AI Security Self-Healing Control Plane."""

from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from sentinel.ai_brain import WHITELISTED_ACTIONS
from sentinel.config import BASE_DIR, settings
from sentinel.db import SentinelDatabase
from sentinel.executor import GuardedExecutor, TargetProcessManager
from sentinel.ml_detector import HybridAnomalyDetector
from sentinel.monitor import SentinelMonitor
from sentinel.realtime import broadcaster
from sentinel.security.crowdsec_cti import lookup_ip_reputation
from sentinel.security.snyk_scanner import (
    parse_snyk_webhook,
    run_proactive_vulnerability_scan,
    verify_snyk_hmac_signature,
)
from sentinel.security.wazuh_bridge import build_simulated_wazuh_payload, parse_wazuh_alert

db = SentinelDatabase()
process_manager = TargetProcessManager()
detector = HybridAnomalyDetector()
executor = GuardedExecutor(db=db, process_manager=process_manager)
monitor = SentinelMonitor(db=db, detector=detector, executor=executor)


class ApprovalDecision(BaseModel):
    operator: str = "sre-admin"
    note: str = ""


class CrowdSecLookupRequest(BaseModel):
    ip: str


class AutopilotToggle(BaseModel):
    enabled: bool


async def _snyk_auto_sync_loop() -> None:
    """Periodically sync Snyk REST API & OSV.dev vulnerabilities automatically."""
    interval = max(60, int(settings.snyk_auto_scan_interval_seconds))
    while True:
        await asyncio.sleep(interval)
        try:
            scan = await run_proactive_vulnerability_scan()
            for f in scan["findings"]:
                db.upsert_security_finding(f)
                broadcaster.publish("security_finding", f)
            db.log_audit(
                "sentinel-snyk-scheduler",
                "scheduled_snyk_sync",
                "COMPLETED",
                details={"source": scan["scan_source"], "count": scan["findings_count"]},
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            pass


@asynccontextmanager
async def lifespan(_: FastAPI):
    if settings.auto_start_target and settings.target_mode == "process":
        process_manager.ensure_running()
        await asyncio.sleep(1.2)

    # Run initial proactive Snyk/OSV scan without blocking startup if offline
    try:
        scan = await run_proactive_vulnerability_scan()
        for f in scan["findings"]:
            db.upsert_security_finding(f)
    except Exception:
        pass

    snyk_sync_task = asyncio.create_task(_snyk_auto_sync_loop(), name="snyk-auto-sync")
    await monitor.start()
    yield
    snyk_sync_task.cancel()
    try:
        await snyk_sync_task
    except asyncio.CancelledError:
        pass
    await monitor.stop()
    if settings.auto_start_target and settings.target_mode == "process":
        process_manager.stop()
    db.flush_cloud_sync(timeout=5.0)


app = FastAPI(
    title="Project Sentinel — AI Self-Healing Security & AIOps",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_origin_regex=r"^https://.*\.vercel\.app$",
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

vendor_dir = BASE_DIR / "dashboard_static" / "vendor"
if vendor_dir.exists():
    app.mount("/vendor", StaticFiles(directory=str(vendor_dir)), name="vendor")


@app.get("/")
async def serve_dashboard() -> FileResponse:
    dash = BASE_DIR / "dashboard_static" / "index.html"
    if not dash.exists():
        raise HTTPException(status_code=404, detail="Dashboard UI not found")
    return FileResponse(str(dash))


@app.get("/api/status")
async def get_status() -> dict[str, Any]:
    return {
        "service": "Project Sentinel Control Plane",
        "target_url": settings.target_app_url,
        "target_mode": settings.target_mode,
        "full_autopilot": settings.full_autopilot,
        "latest_metric": monitor.latest_metric,
        "integrations": {
            "gemini_ai": {
                "configured": bool(settings.gemini_api_key.strip()),
                "model": settings.gemini_model,
                "fast_model": settings.gemini_fast_model,
                "mode": "live-gemini-4" if settings.gemini_api_key.strip() else "local-heuristic-fallback",
            },
            "supabase": {
                "configured": db.supabase_enabled,
                "mode": "supabase-postgres+realtime" if db.supabase_enabled else "local-sqlite+sse",
            },
            "neon_postgres": {
                "configured": db.neon_enabled,
                "database": "neondb" if db.neon_enabled else "",
                "mode": "neon-postgres+sse" if db.neon_enabled else "disabled",
            },
            "wazuh": {"enabled": True, "webhook": "/webhooks/wazuh"},
            "snyk_osv": {
                "enabled": True,
                "webhook": "/webhooks/snyk",
                "org_slug": settings.snyk_org_slug,
                "org_id": settings.snyk_org_id,
                "org_settings_url": f"https://app.snyk.io/org/{settings.snyk_org_slug}/manage/settings",
                "token_url": "https://app.snyk.io/account",
                "snyk_token_set": bool(settings.snyk_token.strip()),
                "auto_sync_interval_seconds": settings.snyk_auto_scan_interval_seconds,
            },
            "crowdsec_cti": {
                "enabled": bool(settings.crowdsec_cti_api_key.strip()),
                "endpoint": settings.crowdsec_cti_url,
                "portal_url": "https://app.crowdsec.net/settings/cti-api-keys/xius0sumh4",
            },
            "ml_detector": {"engine": "scikit-learn IsolationForest + Z-Score + Log Classifier"},
        },
        "whitelisted_actions": WHITELISTED_ACTIONS,
    }


@app.get("/api/metrics")
async def get_metrics(limit: int = 60) -> dict[str, Any]:
    return {"metrics": db.get_recent_metrics(limit=limit), "latest": monitor.latest_metric}


@app.get("/api/logs")
async def get_target_logs() -> dict[str, Any]:
    return {"logs": monitor.latest_logs}


@app.get("/api/incidents")
async def list_incidents(limit: int = 50) -> dict[str, Any]:
    return {"incidents": db.list_incidents(limit=limit)}


@app.get("/api/incidents/{incident_id}")
async def get_incident(incident_id: str) -> dict[str, Any]:
    inc = db.get_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    return inc


@app.post("/api/autopilot")
async def set_autopilot(body: AutopilotToggle) -> dict[str, Any]:
    settings.full_autopilot = body.enabled
    db.log_audit("operator", "toggle_autopilot", "ON" if body.enabled else "OFF")
    return {"full_autopilot": settings.full_autopilot}


@app.post("/api/incidents/{incident_id}/approve")
async def approve_incident(incident_id: str, body: ApprovalDecision | None = None) -> dict[str, Any]:
    inc = db.get_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    if inc["status"] not in ("AWAITING_APPROVAL", "ESCALATED"):
        raise HTTPException(status_code=400, detail=f"Incident is in status {inc['status']}, cannot approve")

    operator = body.operator if body else "sre-admin"
    db.log_audit(operator, f"approve:{inc['recommended_action']}", "APPROVED", incident_id=incident_id)
    updated = db.update_incident(
        incident_id,
        {"status": "REMEDIATING"},
        timeline_event={"stage": "HITL", "message": f"Approved by {operator}. Launching guarded remediation..."},
    )
    broadcaster.publish("incident_updated", updated or {})

    asyncio.create_task(executor.execute_and_verify(incident_id, actor=f"hitl:{operator}"))
    return {"status": "approved", "incident_id": incident_id, "action": inc["recommended_action"]}


@app.post("/api/incidents/{incident_id}/reject")
async def reject_incident(incident_id: str, body: ApprovalDecision | None = None) -> dict[str, Any]:
    inc = db.get_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    operator = body.operator if body else "sre-admin"
    note = body.note if body and body.note else "Rejected by operator via Ops Dashboard"
    db.log_audit(operator, f"reject:{inc['recommended_action']}", "REJECTED", incident_id=incident_id)
    updated = db.update_incident(
        incident_id,
        {"status": "REJECTED", "resolution_notes": note},
        timeline_event={"stage": "HITL", "message": f"Action `{inc['recommended_action']}` rejected by {operator}."},
    )
    broadcaster.publish("incident_updated", updated or {})
    return updated or {}


@app.get("/api/security/findings")
async def get_security_findings(limit: int = 50) -> dict[str, Any]:
    return {"findings": db.list_security_findings(limit=limit)}


@app.post("/api/security/scan")
async def trigger_security_scan() -> dict[str, Any]:
    scan = await run_proactive_vulnerability_scan()
    saved = [db.upsert_security_finding(f) for f in scan["findings"]]
    for item in saved:
        broadcaster.publish("security_finding", item)
    db.log_audit("sentinel-scanner", "proactive_cve_scan", "COMPLETED", details={"count": len(saved), "source": scan["scan_source"]})
    return {**scan, "findings": saved}


@app.post("/api/security/crowdsec/lookup")
async def crowdsec_lookup(body: CrowdSecLookupRequest) -> dict[str, Any]:
    intel = await lookup_ip_reputation(body.ip)
    if intel.get("finding"):
        saved = db.upsert_security_finding(intel["finding"])
        broadcaster.publish("security_finding", saved)
    db.log_audit("sentinel-crowdsec", f"cti_lookup:{body.ip}", str(intel.get("verdict", "UNKNOWN")))
    return intel


@app.get("/api/audit-logs")
async def get_audit_logs(limit: int = 50) -> dict[str, Any]:
    return {"audit_logs": db.list_audit_logs(limit=limit)}


@app.get("/api/stream")
async def stream_events() -> StreamingResponse:
    return StreamingResponse(broadcaster.subscribe(), media_type="text/event-stream")


@app.post("/webhooks/wazuh")
async def wazuh_webhook(
    payload: dict[str, Any],
    x_sentinel_secret: str | None = Header(default=None),
) -> dict[str, Any]:
    if settings.sentinel_webhook_secret and x_sentinel_secret and x_sentinel_secret != settings.sentinel_webhook_secret:
        raise HTTPException(status_code=401, detail="Invalid webhook secret")

    parsed = parse_wazuh_alert(payload)
    finding = db.upsert_security_finding(parsed["finding"])
    broadcaster.publish("security_finding", finding)

    seed = parsed["incident_seed"]
    inc = await monitor.trigger_external_incident(
        source=seed["source"],
        category=seed["category"],
        severity=seed["severity"],
        title=seed["title"],
        reasons=[finding["title"]],
        logs=seed["logs"],
        seed=seed,
    )
    return {"accepted": True, "finding_id": finding["id"], "incident_id": inc["id"]}


@app.post("/webhooks/snyk")
async def snyk_webhook(
    request: Request,
    x_sentinel_secret: str | None = Header(default=None),
    x_hub_signature: str | None = Header(default=None),
) -> dict[str, Any]:
    raw_body = await request.body()
    secret = settings.sentinel_webhook_secret
    if secret:
        if x_hub_signature:
            if not verify_snyk_hmac_signature(raw_body, x_hub_signature, secret):
                raise HTTPException(status_code=401, detail="Invalid X-Hub-Signature")
        elif x_sentinel_secret and x_sentinel_secret != secret:
            raise HTTPException(status_code=401, detail="Invalid webhook secret")

    payload = json.loads(raw_body.decode("utf-8") or "{}")
    findings = parse_snyk_webhook(payload)
    saved = [db.upsert_security_finding(f) for f in findings]
    for item in saved:
        broadcaster.publish("security_finding", item)

    # Auto-escalate CRITICAL Snyk webhook vulnerabilities into AI RCA incident pipeline
    critical_items = [item for item in saved if item.get("severity") == "CRITICAL"]
    triggered_incident_id = None
    if critical_items and not db.has_active_incident():
        top = critical_items[0]
        inc = await monitor.trigger_external_incident(
            source="snyk_webhook",
            category="snyk_critical_cve",
            severity="CRITICAL",
            title=f"[Snyk CRITICAL] {top['cve_or_rule_id']} in {top['package_or_rule']}",
            reasons=[top["title"], top["remediation"]],
            logs=[
                {
                    "ts": top["created_at"],
                    "level": "CRITICAL",
                    "component": "snyk-webhook",
                    "message": f"{top['cve_or_rule_id']} ({top['package_or_rule']}): {top['title']}",
                }
            ],
        )
        triggered_incident_id = inc["id"]

    return {
        "accepted": True,
        "org_slug": settings.snyk_org_slug,
        "ingested": len(saved),
        "triggered_incident_id": triggered_incident_id,
        "findings": saved,
    }


@app.post("/api/demo/normal-work")
async def demo_normal_work() -> dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            r = await client.get(f"{settings.target_app_url}/normal-work")
            return {"status_code": r.status_code, "data": r.json()}
    except Exception as exc:
        return {"status_code": 503, "error": str(exc)}


@app.post("/api/demo/simulate/{scenario}")
async def demo_simulate(scenario: str) -> JSONResponse:
    base = settings.target_app_url.rstrip("/")

    if scenario in ("wazuh_ssh_bruteforce", "wazuh_sqli", "wazuh_file_tampering"):
        attack_map = {
            "wazuh_ssh_bruteforce": "ssh_bruteforce",
            "wazuh_sqli": "sqli",
            "wazuh_file_tampering": "file_tampering",
        }
        payload = build_simulated_wazuh_payload(attack_map[scenario])
        # Also notify target app logs for SSH/SQLi simulation
        if scenario in ("wazuh_ssh_bruteforce", "wazuh_sqli"):
            try:
                async with httpx.AsyncClient(timeout=3.0) as client:
                    await client.post(f"{base}/trigger-security-attack")
            except Exception:
                pass
        res = await wazuh_webhook(payload, x_sentinel_secret=settings.sentinel_webhook_secret)
        return JSONResponse(content={"scenario": scenario, **res})

    endpoint_map = {
        "cpu_spike": "/trigger-cpu-spike",
        "memory_leak": "/trigger-memory-leak",
        "500_storm": "/trigger-500-storm",
        "bad_deploy": "/trigger-bad-deploy",
        "crash": "/crash",
    }
    if scenario not in endpoint_map:
        raise HTTPException(status_code=404, detail=f"Unknown scenario: {scenario}")

    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.post(f"{base}{endpoint_map[scenario]}")
        result = r.json()

    # Run an immediate observation tick so judges see detection within <1 second!
    await asyncio.sleep(0.6 if scenario == "crash" else 0.4)
    snap = await monitor.collect_once()
    return JSONResponse(content={"scenario": scenario, "target_response": result, "snapshot": snap})
