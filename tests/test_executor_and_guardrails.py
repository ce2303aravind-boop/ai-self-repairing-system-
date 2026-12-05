"""Unit tests for AI policy guardrails and executor safety checks."""

from __future__ import annotations

import asyncio
from pathlib import Path

from sentinel.ai_brain import RCAResult, _enforce_policy_guardrails, analyze_incident_with_ai
from sentinel.config import settings
from sentinel.db import SentinelDatabase
from sentinel.executor import GuardedExecutor, TargetProcessManager


def test_guardrail_blocks_unwhitelisted_action() -> None:
    bad = RCAResult(
        root_cause="test",
        severity="HIGH",
        recommended_action="rm -rf /",
        requires_approval=False,
    )
    safe = _enforce_policy_guardrails(bad)
    assert safe.recommended_action == "recover_runtime"


def test_guardrail_forces_hitl_for_high_risk_actions() -> None:
    llm_tried_auto = RCAResult(
        root_cause="Bad release schema mismatch",
        severity="CRITICAL",
        recommended_action="rollback_deployment",
        requires_approval=False,
    )
    enforced = _enforce_policy_guardrails(llm_tried_auto)
    assert enforced.recommended_action == "rollback_deployment"
    assert enforced.requires_approval is True


def test_offline_ai_brain_returns_structured_rca(monkeypatch) -> None:
    monkeypatch.setattr(settings, "gemini_api_key", "")
    rca = asyncio.run(
        analyze_incident_with_ai(
            category="wazuh_sqli_probe",
            severity="CRITICAL",
            reasons=["SQL injection attempt on /api/v1/login"],
            metrics={"cpu_percent": 20.0, "memory_mb": 55.0, "latency_ms": 40.0, "error_rate": 0.1},
            logs=[{"src_ip": "198.51.100.42", "message": "SQL Injection probe from 198.51.100.42"}],
            security_findings=[],
        )
    )
    assert rca.recommended_action == "block_ip"
    assert rca.action_params.get("ip") == "198.51.100.42"
    assert rca.requires_approval is False


def test_executor_blocks_tampered_unwhitelisted_db_action(tmp_path: Path) -> None:
    db = SentinelDatabase(db_path=str(tmp_path / "test.db"), neon_url="")
    inc = db.create_incident(
        {
            "title": "Tampered action",
            "source": "test",
            "category": "cpu_spike",
            "severity": "HIGH",
            "recommended_action": "arbitrary_bash_exec",
        }
    )
    executor = GuardedExecutor(db=db, process_manager=TargetProcessManager())
    res = asyncio.run(executor.execute_and_verify(inc["id"], wait_override=0.0))
    assert res is not None
    assert res["status"] == "ESCALATED"
    audits = db.list_audit_logs()
    assert audits[0]["outcome"] == "BLOCKED_UNWHITELISTED"
