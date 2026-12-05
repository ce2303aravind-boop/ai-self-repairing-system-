"""Reproducible CLI Demo Script for Project Sentinel.

Demonstrates the full Observe -> Think -> Act -> Verify loop against a running
Sentinel Control Plane (`http://127.0.0.1:8000`).
"""

from __future__ import annotations

import time
import httpx

BASE = "http://127.0.0.1:8000"


def wait_for_status(client: httpx.Client, inc_id: str, targets: tuple[str, ...], timeout_s: float = 25.0) -> dict:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        inc = client.get(f"{BASE}/api/incidents/{inc_id}").json()
        if inc["status"] in targets:
            return inc
        time.sleep(1.0)
    return client.get(f"{BASE}/api/incidents/{inc_id}").json()


def main() -> None:
    with httpx.Client(timeout=10.0) as client:
        print("1. Checking Sentinel status...")
        st = client.get(f"{BASE}/api/status").json()
        print("   Integrations:", st["integrations"])

        print("\n2. Triggering Snyk / OSV proactive CVE scan...")
        scan = client.post(f"{BASE}/api/security/scan").json()
        print(f"   Scan ({scan['scan_source']}): {scan['findings_count']} vulnerabilities indexed.")

        print("\n3. Simulating Wazuh SSH Brute-Force Attack (Low-risk -> Auto-Heal)...")
        w_res = client.post(f"{BASE}/api/demo/simulate/wazuh_ssh_bruteforce").json()
        inc_id = w_res["incident_id"]
        done = wait_for_status(client, inc_id, ("RESOLVED", "ESCALATED"))
        print(f"   Incident {inc_id} -> {done['status']} | Action: {done['recommended_action']}")
        print(f"   AI RCA: {done['root_cause']}")

        print("\n4. Simulating Bad Canary Deployment (High-risk -> HITL Approval)...")
        client.post(f"{BASE}/api/demo/simulate/bad_deploy").json()
        time.sleep(2.0)
        incs = client.get(f"{BASE}/api/incidents?limit=5").json()["incidents"]
        hitl_inc = next((i for i in incs if i["status"] == "AWAITING_APPROVAL"), None)
        if hitl_inc:
            print(f"   Paused for HITL approval: {hitl_inc['id']} ({hitl_inc['recommended_action']})")
            client.post(f"{BASE}/api/incidents/{hitl_inc['id']}/approve", json={"operator": "demo-judge"}).raise_for_status()
            resolved = wait_for_status(client, hitl_inc["id"], ("RESOLVED", "ESCALATED"))
            print(f"   After Approval -> {resolved['status']} | {resolved['resolution_notes']}")


if __name__ == "__main__":
    main()
