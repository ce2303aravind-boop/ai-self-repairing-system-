"""End-to-end integration test of Target App + Sentinel Control Plane."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

from fastapi.testclient import TestClient

from sentinel import main as sentinel_main
from sentinel.config import settings
from sentinel.db import SentinelDatabase
from sentinel.executor import GuardedExecutor
from sentinel.ml_detector import HybridAnomalyDetector
from sentinel.monitor import SentinelMonitor
from target_app.app import app as target_app


def test_full_observe_think_act_verify_and_hitl(tmp_path: Path, monkeypatch) -> None:
    # Wire isolated temporary SQLite DB and fast verification wait for test speed
    test_db = SentinelDatabase(db_path=str(tmp_path / "e2e.db"), neon_url="")
    monkeypatch.setattr(sentinel_main, "db", test_db)
    sentinel_main.executor = GuardedExecutor(db=test_db, process_manager=sentinel_main.process_manager)
    sentinel_main.detector = HybridAnomalyDetector()
    sentinel_main.monitor = SentinelMonitor(
        db=test_db,
        detector=sentinel_main.detector,
        executor=sentinel_main.executor,
    )
    monkeypatch.setattr(settings, "auto_start_target", False)
    monkeypatch.setattr(settings, "verification_wait_seconds", 0.2)
    monkeypatch.setattr(settings, "gemini_api_key", "")
    monkeypatch.setattr(settings, "snyk_org_id", "org-uuid-test")

    # Route Sentinel's httpx calls directly to Target App ASGI app in-process!
    import httpx

    target_transport = httpx.ASGITransport(app=target_app)
    orig_async_client = httpx.AsyncClient

    def patched_async_client(*args, **kwargs):
        # Use ASGI transport for Target App URL, regular transport for external calls
        return orig_async_client(transport=target_transport, *args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", patched_async_client)

    with TestClient(sentinel_main.app) as client:
        # 1. Verify dashboard HTML, vendored JS assets & API status
        dash = client.get("/")
        assert dash.status_code == 200
        assert "PROJECT SENTINEL" in dash.text
        assert client.get("/vendor/react.production.min.js").status_code == 200

        st = client.get("/api/status").json()
        assert st["service"] == "Project Sentinel Control Plane"

        # 2. Verify proactive CVE scan finds curated/local vulnerability context
        scan = client.post("/api/security/scan").json()
        assert scan["findings_count"] >= 1

        # 3. Simulate low-risk fault (500 storm) -> auto-heals & verifies RESOLVED
        sim = client.post("/api/demo/simulate/500_storm")
        assert sim.status_code == 200

        # Wait briefly for async pipeline + 0.2s verification
        deadline = time.time() + 6.0
        incidents = []
        while time.time() < deadline:
            incidents = client.get("/api/incidents").json()["incidents"]
            if incidents and incidents[0]["status"] == "RESOLVED":
                break
            time.sleep(0.15)

        assert len(incidents) >= 1
        assert incidents[0]["status"] == "RESOLVED"
        assert incidents[0]["recommended_action"] == "recover_runtime"

        # 4. Simulate Wazuh SSH Brute Force -> auto-blocks IP & resolves
        w_resp = client.post("/api/demo/simulate/wazuh_ssh_bruteforce").json()
        w_id = w_resp["incident_id"]
        deadline = time.time() + 6.0
        w_inc = {}
        while time.time() < deadline:
            w_inc = client.get(f"/api/incidents/{w_id}").json()
            if w_inc["status"] == "RESOLVED":
                break
            time.sleep(0.15)
        assert w_inc["status"] == "RESOLVED"
        assert w_inc["recommended_action"] == "block_ip"

        # 5. Simulate High-risk Bad Deployment -> pauses in AWAITING_APPROVAL -> approve -> RESOLVED
        client.post("/api/demo/simulate/bad_deploy")
        deadline = time.time() + 6.0
        hitl_inc = None
        while time.time() < deadline:
            all_inc = client.get("/api/incidents").json()["incidents"]
            hitl_inc = next((i for i in all_inc if i["status"] == "AWAITING_APPROVAL"), None)
            if hitl_inc:
                break
            time.sleep(0.15)
        assert hitl_inc is not None
        assert hitl_inc["recommended_action"] == "rollback_deployment"

        app_res = client.post(f"/api/incidents/{hitl_inc['id']}/approve", json={"operator": "pytest-judge"})
        assert app_res.status_code == 200

        deadline = time.time() + 6.0
        final_inc = {}
        while time.time() < deadline:
            final_inc = client.get(f"/api/incidents/{hitl_inc['id']}").json()
            if final_inc["status"] == "RESOLVED":
                break
            time.sleep(0.15)
        assert final_inc["status"] == "RESOLVED"

        # 6. Verify Snyk org metadata and HMAC-signed Snyk webhook ingestion
        snyk_meta = client.get("/api/status").json()["integrations"]["snyk_osv"]
        assert snyk_meta["org_slug"] == "ce2303aravind-boop"
        assert snyk_meta["org_id"] == "org-uuid-test"

        import hashlib
        import hmac

        snyk_body = b'{"project":{"name":"sentinelpay-api"},"newIssues":[{"id":"99","pkgName":"requests","pkgVersions":["2.32.2"],"issueData":{"id":"SNYK-TEST-CRIT","severity":"critical","title":"Simulated critical Snyk webhook issue"},"fixInfo":{"fixedIn":["2.32.4"]}}]}'
        snyk_sig = "sha256=" + hmac.new(settings.sentinel_webhook_secret.encode("utf-8"), snyk_body, hashlib.sha256).hexdigest()
        snyk_res = client.post(
            "/webhooks/snyk",
            content=snyk_body,
            headers={"Content-Type": "application/json", "X-Hub-Signature": snyk_sig},
        )
        assert snyk_res.status_code == 200
        assert snyk_res.json()["ingested"] == 1
        assert snyk_res.json()["org_slug"] == "ce2303aravind-boop"
        assert snyk_res.json()["triggered_incident_id"] is not None
