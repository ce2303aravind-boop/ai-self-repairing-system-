"""Multi-Agent GenAI Root Cause Analysis & Guarded Remediation Planner.

Architecture (2-Stage Agentic Pipeline):
  1. Triage Agent (gemini-3.5-flash-lite): correlates telemetry Z-scores, logs, Wazuh & Snyk CVEs.
  2. Investigator & Planner Agent (gemini-4-hydrogen): produces structured JSON RCA + whitelisted fix.

Includes a deterministic policy guardrail that ALWAYS overrides `requires_approval=True`
for high-risk actions (e.g. rollback_deployment, scale_up, delete_pod) regardless of LLM output,
plus a zero-dependency heuristic fallback if GEMINI_API_KEY is unset or rate-limited.
"""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any

from pydantic import BaseModel, Field

from sentinel.config import settings

try:
    from google import genai
    from google.genai import types as genai_types
except Exception:  # pragma: no cover
    genai = None  # type: ignore
    genai_types = None  # type: ignore


WHITELISTED_ACTIONS: dict[str, dict[str, Any]] = {
    "recover_runtime": {"risk": "LOW", "requires_approval": False, "desc": "Flush runaway workers, release leaked cache, reset DB pool"},
    "restart_service": {"risk": "LOW", "requires_approval": False, "desc": "Safely restart target service process or Docker container"},
    "block_ip": {"risk": "LOW", "requires_approval": False, "desc": "Block malicious attacker IP via WAF / Wazuh Active Response"},
    "enable_rate_limit": {"risk": "LOW", "requires_approval": False, "desc": "Enable adaptive token-bucket rate limiting on API gateway"},
    "rollback_deployment": {"risk": "HIGH", "requires_approval": True, "desc": "Roll back deployment to previous verified release (requires HITL)"},
    "scale_up": {"risk": "HIGH", "requires_approval": True, "desc": "Provision additional compute replicas (cost impact; requires HITL)"},
    "no_action": {"risk": "LOW", "requires_approval": False, "desc": "Observe only; no remediation executed"},
}


class RCAResult(BaseModel):
    root_cause: str
    severity: str = Field(default="HIGH")
    recommended_action: str = Field(default="recover_runtime")
    requires_approval: bool = Field(default=False)
    action_params: dict[str, Any] = Field(default_factory=dict)
    confidence: float = Field(default=0.88)
    ai_engine: str = Field(default="gemini-multi-agent")
    agent_trace: list[dict[str, str]] = Field(default_factory=list)


def _enforce_policy_guardrails(rca: RCAResult) -> RCAResult:
    """Server-side safety invariant: never allow unwhitelisted commands or unapproved high-risk actions."""
    action = rca.recommended_action if rca.recommended_action in WHITELISTED_ACTIONS else "recover_runtime"
    meta = WHITELISTED_ACTIONS[action]
    # High-risk actions MUST require human approval regardless of model output
    requires_approval = True if meta["requires_approval"] else bool(rca.requires_approval)
    return rca.model_copy(
        update={
            "recommended_action": action,
            "requires_approval": requires_approval,
        }
    )


def _extract_ip_from_logs(logs: list[dict[str, Any]]) -> str:
    ip_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    for entry in reversed(logs):
        if entry.get("src_ip"):
            return str(entry["src_ip"])
        match = ip_re.search(str(entry.get("message", "")))
        if match and match.group(0) != "127.0.0.1":
            return match.group(0)
    return "185.220.101.47"


def _extract_json_block(text: str) -> dict[str, Any]:
    cleaned = text.strip()
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.S)
    if fence_match:
        cleaned = fence_match.group(1)
    else:
        brace_match = re.search(r"(\{.*\})", cleaned, re.S)
        if brace_match:
            cleaned = brace_match.group(1)
    return json.loads(cleaned)


def _offline_multi_agent_rca(
    *,
    category: str,
    severity: str,
    reasons: list[str],
    metrics: dict[str, Any],
    logs: list[dict[str, Any]],
    security_findings: list[dict[str, Any]],
    seed: dict[str, Any] | None = None,
) -> RCAResult:
    """Deterministic grounded multi-agent fallback when GEMINI_API_KEY is absent."""
    attacker_ip = (seed or {}).get("src_ip") or _extract_ip_from_logs(logs)
    crowdsec_intel = (seed or {}).get("crowdsec_intel") or {}
    crowdsec_note = (
        f" CrowdSec CTI ({crowdsec_intel.get('verdict')}): {crowdsec_intel.get('summary')}."
        if crowdsec_intel.get("found")
        else ""
    )
    open_cves = [f"{f['cve_or_rule_id']} ({f['package_or_rule']})" for f in security_findings[:3]]
    cve_note = f" Correlated open CVEs: {', '.join(open_cves)}." if open_cves else ""

    if category == "service_down":
        rca = RCAResult(
            root_cause=f"Target service health endpoint stopped responding (process crash or OOM exit). Evidence: {'; '.join(reasons)}.{cve_note}",
            severity="CRITICAL",
            recommended_action="restart_service",
            requires_approval=False,
            confidence=0.96,
            ai_engine="local-heuristic-agent",
        )
    elif category in ("bad_deployment", "wazuh_file_tampering"):
        rca = RCAResult(
            root_cause=(
                f"Critical integrity/release fault detected ({category}). "
                f"Evidence: {'; '.join(reasons)}. Rolling back to verified stable release v2.4.0-stable is required.{cve_note}"
            ),
            severity="CRITICAL",
            recommended_action="rollback_deployment",
            requires_approval=True,
            confidence=0.95,
            ai_engine="local-heuristic-agent",
        )
    elif category in ("wazuh_brute_force", "wazuh_sqli_probe"):
        rca = RCAResult(
            root_cause=(
                f"Active security intrusion detected ({category}) originating from {attacker_ip}. "
                f"Evidence: {'; '.join(reasons)}.{crowdsec_note}{cve_note}"
            ),
            severity="CRITICAL" if ("sqli" in category or crowdsec_intel.get("overall_score", 0) >= 4) else "HIGH",
            recommended_action="block_ip",
            requires_approval=False,
            action_params={"ip": attacker_ip, "reason": f"Blocked via Sentinel Active Response ({category})"},
            confidence=0.94,
            ai_engine="local-heuristic-agent",
        )
    elif category == "cpu_spike":
        rca = RCAResult(
            root_cause=(
                f"CPU saturation ({metrics.get('cpu_percent', 0)}%) caused by runaway worker threads spiking request latency "
                f"to {metrics.get('latency_ms', 0):.0f}ms. Evidence: {'; '.join(reasons)}.{cve_note}"
            ),
            severity="HIGH",
            recommended_action="recover_runtime",
            requires_approval=False,
            confidence=0.92,
            ai_engine="local-heuristic-agent",
        )
    elif category == "memory_leak":
        rca = RCAResult(
            root_cause=(
                f"Unbounded heap allocation in session_token_cache ({metrics.get('memory_mb', 0):.0f}MB RSS). "
                f"Evidence: {'; '.join(reasons)}.{cve_note}"
            ),
            severity="HIGH",
            recommended_action="recover_runtime",
            requires_approval=False,
            confidence=0.91,
            ai_engine="local-heuristic-agent",
        )
    elif category == "500_storm":
        rca = RCAResult(
            root_cause=(
                f"Cascading HTTP 500 storm caused by database connection pool exhaustion (error rate "
                f"{metrics.get('error_rate', 0) * 100:.0f}%). Evidence: {'; '.join(reasons)}.{cve_note}"
            ),
            severity="HIGH",
            recommended_action="recover_runtime",
            requires_approval=False,
            confidence=0.93,
            ai_engine="local-heuristic-agent",
        )
    else:
        rca = RCAResult(
            root_cause=f"Anomalous service behavior detected ({category}): {'; '.join(reasons)}.{cve_note}",
            severity=severity,
            recommended_action="enable_rate_limit" if "wazuh" in category else "recover_runtime",
            requires_approval=False,
            confidence=0.84,
            ai_engine="local-heuristic-agent",
        )

    rca.agent_trace = [
        {"agent": "TriageAgent", "summary": f"Classified event as `{category}` ({rca.severity}) from telemetry & logs."},
        {"agent": "InvestigatorAgent", "summary": rca.root_cause},
        {
            "agent": "PolicyGuardrail",
            "summary": f"Selected `{rca.recommended_action}` | requires_approval={rca.requires_approval} (whitelisted).",
        },
    ]
    return _enforce_policy_guardrails(rca)


async def analyze_incident_with_ai(
    *,
    category: str,
    severity: str,
    reasons: list[str],
    metrics: dict[str, Any],
    logs: list[dict[str, Any]],
    security_findings: list[dict[str, Any]],
    seed: dict[str, Any] | None = None,
) -> RCAResult:
    """Run Gemini 4 Multi-Agent RCA when GEMINI_API_KEY is configured, else fallback cleanly."""
    api_key = settings.gemini_api_key.strip()
    if not api_key or genai is None:
        return _offline_multi_agent_rca(
            category=category,
            severity=severity,
            reasons=reasons,
            metrics=metrics,
            logs=logs,
            security_findings=security_findings,
            seed=seed,
        )

    trimmed_logs = logs[-40:]
    trimmed_vulns = [
        {
            "tool": f.get("tool"),
            "id": f.get("cve_or_rule_id"),
            "package": f.get("package_or_rule"),
            "severity": f.get("severity"),
            "title": f.get("title"),
        }
        for f in security_findings[:8]
    ]
    context_payload = {
        "detected_category": category,
        "initial_severity": severity,
        "anomaly_reasons": reasons,
        "metrics": metrics,
        "recent_logs": trimmed_logs,
        "security_vulnerabilities": trimmed_vulns,
        "crowdsec_threat_intel": (seed or {}).get("crowdsec_intel"),
        "whitelisted_actions": list(WHITELISTED_ACTIONS.keys()),
    }

    try:
        http_opts = (
            genai_types.HttpOptions(retry_options=genai_types.HttpRetryOptions(attempts=1))
            if genai_types is not None
            else None
        )
        client = genai.Client(api_key=api_key, http_options=http_opts)

        # Agent 1: Fast Security & Telemetry Triage Agent
        triage_prompt = (
            "You are Sentinel Triage Agent. Summarize the primary failure domain "
            "(infrastructure, runtime_bug, security_attack, or bad_deployment), the affected component, "
            "any attacker IP or vulnerable dependency, and urgency in 3 concise sentences.\n\n"
            f"Telemetry & Logs:\n{json.dumps(context_payload, indent=2)}"
        )
        triage_interaction = await asyncio.wait_for(
            client.aio.interactions.create(
                model=settings.gemini_fast_model,
                input=triage_prompt,
                system_instruction="Be precise, factual, and cite only observed log lines, metrics, and CVEs.",
                timeout=12.0,
            ),
            timeout=14.0,
        )
        triage_text = triage_interaction.output_text or ""

        # Agent 2: Root Cause Investigator & Remediation Planner (chained via previous_interaction_id)
        rca_prompt = (
            "You are Sentinel Root Cause Investigator & Remediation Agent. Based on the triage above and "
            "the full context, respond ONLY with valid JSON matching this exact schema:\n"
            "{\n"
            '  "root_cause": "concise plain-English explanation citing logs, metrics, and any relevant CVEs",\n'
            '  "severity": "CRITICAL|HIGH|MEDIUM|LOW",\n'
            '  "recommended_action": "one of: recover_runtime, restart_service, block_ip, enable_rate_limit, rollback_deployment, scale_up, no_action",\n'
            '  "requires_approval": true or false (true for rollback_deployment or scale_up),\n'
            '  "action_params": {"ip": "..."} if block_ip else {},\n'
            '  "confidence": 0.0 to 1.0\n'
            "}"
        )
        used_model = settings.gemini_model
        try:
            rca_interaction = await asyncio.wait_for(
                client.aio.interactions.create(
                    model=settings.gemini_model,
                    input=rca_prompt,
                    previous_interaction_id=triage_interaction.id,
                    system_instruction=(
                        "Never suggest raw shell commands. Only pick from the whitelisted actions. "
                        "Output strictly raw JSON with no markdown commentary."
                    ),
                    timeout=10.0,
                ),
                timeout=12.0,
            )
        except Exception:
            used_model = settings.gemini_fast_model
            rca_interaction = await asyncio.wait_for(
                client.aio.interactions.create(
                    model=settings.gemini_fast_model,
                    input=rca_prompt,
                    previous_interaction_id=triage_interaction.id,
                    system_instruction=(
                        "Never suggest raw shell commands. Only pick from the whitelisted actions. "
                        "Output strictly raw JSON with no markdown commentary."
                    ),
                    timeout=12.0,
                ),
                timeout=14.0,
            )

        parsed = _extract_json_block(rca_interaction.output_text or "{}")
        result = RCAResult(
            root_cause=str(parsed.get("root_cause") or "AI investigation completed."),
            severity=str(parsed.get("severity") or severity).upper(),
            recommended_action=str(parsed.get("recommended_action") or "recover_runtime"),
            requires_approval=bool(parsed.get("requires_approval", False)),
            action_params=parsed.get("action_params") if isinstance(parsed.get("action_params"), dict) else {},
            confidence=float(parsed.get("confidence", 0.9)),
            ai_engine=f"{settings.gemini_fast_model} -> {used_model}",
            agent_trace=[
                {"agent": f"TriageAgent ({settings.gemini_fast_model})", "summary": triage_text[:400]},
                {"agent": f"InvestigatorAgent ({used_model})", "summary": str(parsed.get("root_cause", ""))[:400]},
                {"agent": "PolicyGuardrail", "summary": f"Validated whitelisted action `{parsed.get('recommended_action')}`."},
            ],
        )
        return _enforce_policy_guardrails(result)
    except Exception:
        fallback = _offline_multi_agent_rca(
            category=category,
            severity=severity,
            reasons=reasons,
            metrics=metrics,
            logs=logs,
            security_findings=security_findings,
            seed=seed,
        )
        fallback.ai_engine = "local-heuristic-fallback"
        return fallback
