"""Unit tests for HybridAnomalyDetector, Wazuh parser, and Snyk/OSV scanner."""

from __future__ import annotations

from sentinel.ml_detector import HybridAnomalyDetector
from sentinel.security.crowdsec_cti import is_public_ip, normalize_crowdsec_response
from sentinel.security.snyk_scanner import (
    build_pypi_purl,
    parse_snyk_webhook,
    verify_snyk_hmac_signature,
)
from sentinel.security.wazuh_bridge import build_simulated_wazuh_payload, parse_wazuh_alert


def test_healthy_baseline_not_flagged() -> None:
    detector = HybridAnomalyDetector()
    res = detector.evaluate(
        healthy=True,
        status_code=200,
        cpu_percent=18.0,
        memory_percent=44.0,
        latency_ms=35.0,
        error_rate=0.0,
        recent_logs=[{"component": "api", "message": "GET /normal-work 200 OK"}],
    )
    assert res.is_anomaly is False
    assert res.category == "healthy"


def test_cpu_spike_and_log_classification() -> None:
    detector = HybridAnomalyDetector()
    res = detector.evaluate(
        healthy=True,
        status_code=200,
        cpu_percent=94.5,
        memory_percent=45.0,
        latency_ms=1900.0,
        error_rate=0.0,
        recent_logs=[{"component": "worker-pool", "message": "Runaway regex loop pinned >90% CPU"}],
    )
    assert res.is_anomaly is True
    assert res.category == "cpu_spike"
    assert res.severity == "HIGH"
    assert res.anomaly_score >= 0.8


def test_wazuh_alert_parser() -> None:
    payload = build_simulated_wazuh_payload("ssh_bruteforce", src_ip="203.0.113.99")
    parsed = parse_wazuh_alert(payload)
    assert parsed["finding"]["tool"] == "wazuh"
    assert parsed["incident_seed"]["category"] == "wazuh_brute_force"
    assert parsed["incident_seed"]["recommended_action"] == "block_ip"
    assert parsed["incident_seed"]["src_ip"] == "203.0.113.99"

    fim_payload = build_simulated_wazuh_payload("file_tampering")
    fim_parsed = parse_wazuh_alert(fim_payload)
    assert fim_parsed["incident_seed"]["category"] == "wazuh_file_tampering"
    assert fim_parsed["incident_seed"]["requires_approval"] is True


def test_snyk_webhook_parser() -> None:
    sample = {
        "projectName": "sentinelpay-api",
        "vulnerabilities": [
            {
                "id": "SNYK-PYTHON-REQUESTS-6928867",
                "packageName": "requests",
                "version": "2.32.2",
                "severity": "medium",
                "title": "Cert verification bypass",
                "fixedIn": ["2.32.4"],
            }
        ],
    }
    findings = parse_snyk_webhook(sample)
    assert len(findings) == 1
    assert findings[0]["tool"] == "snyk"
    assert findings[0]["severity"] == "MEDIUM"
    assert "2.32.4" in findings[0]["remediation"]


def test_snyk_purl_hmac_and_new_issues_webhook() -> None:
    import hashlib
    import hmac

    purl = build_pypi_purl("requests", "2.32.2")
    assert purl == "pkg%3Apypi%2Frequests%402.32.2"

    body = b'{"project":{"name":"sentinelpay"},"newIssues":[{"id":"1","pkgName":"fastapi","pkgVersions":["0.115.6"],"issueData":{"id":"SNYK-PYTHON-FASTAPI-1","severity":"critical","title":"Critical RCE demo"},"fixInfo":{"fixedIn":["0.115.12"]}}]}'
    sig = "sha256=" + hmac.new(b"sentinel-dev-secret", body, hashlib.sha256).hexdigest()
    assert verify_snyk_hmac_signature(body, sig, "sentinel-dev-secret") is True
    assert verify_snyk_hmac_signature(body, "sha256=bad", "sentinel-dev-secret") is False

    import json
    parsed = parse_snyk_webhook(json.loads(body))
    assert len(parsed) == 1
    assert parsed[0]["severity"] == "CRITICAL"
    assert parsed[0]["cve_or_rule_id"] == "SNYK-PYTHON-FASTAPI-1"


def test_crowdsec_cti_normalization_and_ip_filter() -> None:
    assert is_public_ip("185.220.101.47") is True
    assert is_public_ip("127.0.0.1") is False
    assert is_public_ip("10.0.0.5") is False

    sample = {
        "ip": "185.220.101.47",
        "as_name": "TOR-EXIT-AS",
        "location": {"country": "DE", "city": "Frankfurt"},
        "is_tor": True,
        "scores": {"overall": {"aggressiveness": 4, "threat": 3, "trust": 5, "anomaly": 1, "total": 4}},
        "behaviours": [{"name": "ssh-bf", "label": "SSH Bruteforce"}],
        "attack_details": [{"name": "ssh-bf", "label": "SSH Brute Force"}],
        "classification": None,
    }
    res = normalize_crowdsec_response("185.220.101.47", sample)
    assert res["verdict"] == "MALICIOUS"
    assert res["severity"] == "CRITICAL"
    assert res["is_tor"] is True
    assert res["finding"]["tool"] == "crowdsec-cti"
    assert res["finding"]["cve_or_rule_id"] == "CROWDSEC-MALICIOUS"
