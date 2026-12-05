# Project Sentinel — Architecture & AI Design

## 1. Closed-Loop Autonomous Architecture (Observe → Think → Act → Verify)

```mermaid
flowchart LR
    subgraph CloudVM["Cloud VM / Local Sandbox (EC2 Free Tier / Docker)"]
        Target["Breakable Target App (FastAPI :8001)"]
        Wazuh["Wazuh Agent + Active Response"]
        Target -->|"Logs & Auth Events"| Wazuh
    end

    subgraph SecuritySupplyChain["Proactive Security"]
        Snyk["Snyk CLI / Webhook + OSV.dev"]
    end

    subgraph SentinelBrain["Project Sentinel Control Plane (FastAPI :8000)"]
        Monitor["Monitor & Collector (psutil + /health)"]
        ML["ML Anomaly Detector (IsolationForest + Z-Score)"]
        Triage["Agent 1: Triage (Gemini 3.5 Flash-Lite)"]
        Investigator["Agent 2: RCA & Planner (Gemini 4 Hydrogen)"]
        Guardrail["Policy Guardrail (Whitelist + HITL Gate)"]
        Executor["Guarded Executor & 10s Verifier"]

        Monitor --> ML
        ML -->|"Anomaly"| Triage
        Wazuh -->|"JSON Webhook"| Triage
        Snyk -->|"CVE Context"| Triage
        Triage --> Investigator
        Investigator --> Guardrail
        Guardrail -->|"Low Risk"| Executor
        Guardrail -->|"High Risk"| HITL["Human-in-the-Loop Approval"]
        HITL -->|"Approved"| Executor
        Executor -->|"Verify /health"| Target
    end

    subgraph CloudDataAndUI["Cloud Data & Live Dashboard"]
        Supabase[("Supabase Postgres + Realtime")]
        Dashboard["Next.js Ops Dashboard (Vercel Hobby) / Built-in UI"]
        SentinelBrain --> Supabase
        Supabase -->|"Realtime Push"| Dashboard
        SentinelBrain -->|"SSE Stream"| Dashboard
    end
```

## 2. Why This Tech Stack Wins (100% Free-Tier Verified)

| Pillar | Component | Free-Tier / Open-Source Verification |
|---|---|---|
| **Target Sandbox** | FastAPI + Docker (`target_app/`) | Runs locally as managed process or in Docker on AWS EC2 `t2.micro` / GCP `e2-micro` free tier |
| **Runtime Security** | Wazuh Webhook & Active Response (`sentinel/security/wazuh_bridge.py`) | Wazuh is 100% free/open-source; catches SSH brute-force, SQLi, and FIM file tampering |
| **Vulnerability Context** | Snyk Webhook + Google OSV.dev (`sentinel/security/snyk_scanner.py`) | Snyk Free Tier + zero-key OSV.dev API correlates live runtime incidents with package CVEs |
| **Anomaly Detection** | `scikit-learn` `IsolationForest` + Z-Score (`sentinel/ml_detector.py`) | Unsupervised multivariate ML trained continuously on live healthy telemetry baselines |
| **GenAI Multi-Agent RCA** | `google-genai` SDK (`gemini-3.5-flash-lite` → `gemini-4-hydrogen`) | Free Google AI Studio tier + chained Interactions API + automatic local heuristic fallback |
| **Database & Realtime** | Supabase Postgres + Realtime (`supabase/schema.sql`) | Free 500MB Postgres + Realtime WebSockets + RLS; local SQLite + SSE runs zero-config |
| **Ops Dashboard** | Vercel-ready Next.js (`frontend/`) + zero-Node UI (`dashboard_static/`) | Vercel Hobby free tier for cloud URL + local instant UI on `:8000` |

## 3. Safety Guardrails & Cost Awareness

1. **Zero Arbitrary Shell Execution**: The LLM outputs only structured JSON selecting an action from `WHITELISTED_ACTIONS` (`recover_runtime`, `restart_service`, `block_ip`, `enable_rate_limit`, `rollback_deployment`, `scale_up`, `no_action`). Raw shell strings from AI are never executed.
2. **Deterministic HITL Override**: `_enforce_policy_guardrails()` in `sentinel/ai_brain.py` forces `requires_approval = True` for high-risk or cost-impacting actions (`rollback_deployment`, `scale_up`), even if an LLM tries to mark them auto-approved.
3. **Cooldown & Deduplication**: Prevents remediation loops or runaway LLM token bills by deduplicating active incident categories and enforcing cooldown windows.
4. **Post-Heal Verification**: Every action transitions through `REMEDIATING → VERIFYING` and re-polls `/health` before marking `RESOLVED` (or escalating with a fallback recommendation).
