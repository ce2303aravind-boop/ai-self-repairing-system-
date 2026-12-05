"""Wazuh Real-Time Runtime Security Bridge & Active Response Adapter.

Accepts standard Wazuh Manager / Integrator JSON webhook payloads (rule.id,
rule.level, rule.description, data.srcip, syscheck.path, full_log) and also
provides realistic Wazuh alert synthesis when running without an external
Wazuh Manager VM.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any


def parse_wazuh_alert(payload: dict[str, Any]) -> dict[str, Any]:
    """Normalize a Wazuh Manager JSON alert into Sentinel's security & incident format."""
    rule = payload.get("rule", {}) if isinstance(payload.get("rule"), dict) else {}
    data = payload.get("data", {}) if isinstance(payload.get("data"), dict) else {}
    agent = payload.get("agent", {}) if isinstance(payload.get("agent"), dict) else {}
    syscheck = payload.get("syscheck", {}) if isinstance(payload.get("syscheck"), dict) else {}

    rule_id = str(rule.get("id") or payload.get("rule_id") or "100001")
    level = int(rule.get("level") or payload.get("level") or 10)
    description = str(rule.get("description") or payload.get("description") or "Wazuh runtime security alert")
    groups = rule.get("groups") or []
    src_ip = str(data.get("srcip") or payload.get("src_ip") or "")
    file_path = str(syscheck.get("path") or payload.get("file_path") or "")
    full_log = str(payload.get("full_log") or description)
    agent_name = str(agent.get("name") or payload.get("agent_name") or "target-vm-01")

    if level >= 12 or "sqli" in " ".join(groups).lower() or "rootcheck" in " ".join(groups).lower():
        severity = "CRITICAL"
    elif level >= 8:
        severity = "HIGH"
    elif level >= 5:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    # Determine category & safe active response hint
    desc_lower = f"{description} {full_log}".lower()
    if file_path or "integrity checksum changed" in desc_lower or "syscheck" in " ".join(groups).lower():
        category = "wazuh_file_tampering"
        recommended_action = "rollback_deployment"
        requires_approval = True
    elif "sql" in desc_lower or "31103" == rule_id:
        category = "wazuh_sqli_probe"
        recommended_action = "block_ip"
        requires_approval = False
    elif src_ip or "authentication_failed" in " ".join(groups).lower() or "brute" in desc_lower or rule_id in ("5710", "5712", "5763"):
        category = "wazuh_brute_force"
        recommended_action = "block_ip"
        requires_approval = False
    else:
        category = "wazuh_runtime_alert"
        recommended_action = "enable_rate_limit"
        requires_approval = False

    finding = {
        "id": f"wazuh-{rule_id}-{uuid.uuid4().hex[:6]}",
        "tool": "wazuh",
        "package_or_rule": f"{agent_name} (rule {rule_id}, lvl {level})",
        "cve_or_rule_id": f"WAZUH-{rule_id}",
        "severity": severity,
        "title": description,
        "remediation": (
            f"Active Response: {recommended_action}"
            + (f" ({src_ip})" if src_ip else (f" ({file_path})" if file_path else ""))
        ),
        "status": "OPEN",
        "raw_payload": payload,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    return {
        "finding": finding,
        "incident_seed": {
            "title": f"[Wazuh {severity}] {description}",
            "source": "wazuh_webhook",
            "category": category,
            "severity": severity,
            "src_ip": src_ip,
            "file_path": file_path,
            "recommended_action": recommended_action,
            "requires_approval": requires_approval,
            "logs": [{"ts": finding["created_at"], "level": severity, "component": "wazuh-agent", "message": full_log}],
        },
    }


def build_simulated_wazuh_payload(attack_type: str = "ssh_bruteforce", src_ip: str = "185.220.101.47") -> dict[str, Any]:
    """Generate a realistic Wazuh Manager alert JSON payload for live demos."""
    now = datetime.now(timezone.utc).isoformat()
    if attack_type == "file_tampering":
        return {
            "timestamp": now,
            "agent": {"id": "001", "name": "aws-ec2-sentinelpay-01"},
            "rule": {
                "id": "550",
                "level": 13,
                "description": "Integrity checksum changed on /app/app.py (Wazuh FIM)",
                "groups": ["ossec", "syscheck", "pci_dss_11.5"],
            },
            "syscheck": {"path": "/app/app.py", "event": "modified"},
            "full_log": "File '/app/app.py' checksum changed from sha256:9f82a1... to sha256:bad99e... outside deploy window",
        }
    if attack_type == "sqli":
        return {
            "timestamp": now,
            "agent": {"id": "001", "name": "aws-ec2-sentinelpay-01"},
            "rule": {
                "id": "31103",
                "level": 12,
                "description": "SQL injection attempt detected on /api/v1/login",
                "groups": ["web", "attack", "sqli"],
            },
            "data": {"srcip": src_ip, "url": "/api/v1/login?user=admin' OR 1=1--"},
            "full_log": f"{src_ip} - POST /api/v1/login payload=\"admin' OR 1=1 --\" HTTP/1.1 500",
        }
    return {
        "timestamp": now,
        "agent": {"id": "001", "name": "aws-ec2-sentinelpay-01"},
        "rule": {
            "id": "5712",
            "level": 10,
            "description": "SSHD brute force trying to get access to the system",
            "groups": ["syslog", "sshd", "authentication_failures"],
        },
        "data": {"srcip": src_ip, "dstuser": "admin"},
        "full_log": f"sshd[4821]: Failed password for invalid user admin from {src_ip} port 51942 ssh2 (24 attempts in 4s)",
    }
