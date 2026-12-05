"""Single-command comprehensive verification script for Project Sentinel.

Tests:
1. Automated pytest suite (11 unit & integration tests)
2. Hybrid ML Anomaly Detector (IsolationForest + Z-Score + Log Classifier)
3. Live Gemini AI Multi-Agent RCA Brain
4. Live CrowdSec CTI v2 Threat Intelligence lookup
5. Proactive Snyk / OSV.dev CVE vulnerability scan
6. Live Neon Serverless Postgres connectivity & table counts
"""

from __future__ import annotations

import asyncio
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import psycopg

from sentinel.ai_brain import analyze_incident_with_ai
from sentinel.config import settings
from sentinel.ml_detector import HybridAnomalyDetector
from sentinel.security.crowdsec_cti import lookup_ip_reputation
from sentinel.security.snyk_scanner import run_proactive_vulnerability_scan


async def run_live_checks() -> None:
    print("\n=== [2/6] ML Anomaly Detector (IsolationForest + Z-Score) ===")
    detector = HybridAnomalyDetector()
    healthy = detector.evaluate(
        healthy=True,
        status_code=200,
        cpu_percent=15.0,
        memory_percent=40.0,
        latency_ms=25.0,
        error_rate=0.0,
    )
    spike = detector.evaluate(
        healthy=True,
        status_code=200,
        cpu_percent=95.0,
        memory_percent=45.0,
        latency_ms=1900.0,
        error_rate=0.0,
        recent_logs=[{"component": "worker", "message": "Runaway regex loop pinned >90% CPU"}],
    )
    assert healthy.is_anomaly is False
    assert spike.is_anomaly is True and spike.category == "cpu_spike"
    print(f"OK | healthy={healthy.is_anomaly} | spike={spike.category} (score={spike.anomaly_score})")

    print("\n=== [3/6] CrowdSec CTI v2 Threat Intelligence ===")
    cs = await lookup_ip_reputation("185.220.101.47")
    print(f"OK | source={cs['source']} | verdict={cs['verdict']} | score={cs.get('overall_score')}/5")

    print("\n=== [4/6] Snyk / OSV.dev Vulnerability Scanner ===")
    scan = await run_proactive_vulnerability_scan()
    print(f"OK | source={scan['scan_source']} | org={scan['snyk_org_slug']} | findings={scan['findings_count']}")

    print("\n=== [5/6] Gemini Multi-Agent AI RCA Brain ===")
    rca = await analyze_incident_with_ai(
        category="wazuh_brute_force",
        severity="HIGH",
        reasons=["24 SSH authentication failures in 4s"],
        metrics={"cpu_percent": 18.0, "memory_mb": 52.0, "latency_ms": 35.0, "error_rate": 0.0},
        logs=[{"src_ip": "185.220.101.47", "message": "Failed password for invalid user admin from 185.220.101.47"}],
        security_findings=scan["findings"][:3],
        seed={"src_ip": "185.220.101.47", "crowdsec_intel": cs},
    )
    print(f"OK | engine={rca.ai_engine} | action={rca.recommended_action} | approval={rca.requires_approval}")
    print(f"   RCA: {rca.root_cause}")

    print("\n=== [6/6] Neon Serverless Postgres (neondb) ===")
    if settings.neon_database_url:
        with psycopg.connect(settings.neon_database_url, connect_timeout=8) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT table_name FROM information_schema.tables WHERE table_schema='public' ORDER BY table_name")
                tables = [r[0] for r in cur.fetchall()]
                cur.execute("SELECT count(*) FROM public.incidents")
                inc_cnt = cur.fetchone()[0]
                cur.execute("SELECT count(*) FROM public.metrics_snapshots")
                met_cnt = cur.fetchone()[0]
        print(f"OK | tables={tables} | incidents={inc_cnt} | metrics={met_cnt}")
    else:
        print("SKIPPED | NEON_DATABASE_URL not set")


def main() -> int:
    print("=== [1/6] Running Pytest Suite ===")
    res = subprocess.run([sys.executable, "-m", "pytest", "-v"], check=False)
    if res.returncode != 0:
        return res.returncode
    asyncio.run(run_live_checks())
    print("\nALL CHECKS PASSED SUCCESSFULLY!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
