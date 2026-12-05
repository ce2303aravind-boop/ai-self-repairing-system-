# Project Sentinel — Autonomous AI Security & Self-Healing AIOps

Project Sentinel implements a complete **Observe → Think → Act → Verify** self-healing operations and security loop using modern, 100% free-tier tools:

- **Target App (`target_app/`)**: Breakable FastAPI microservice ("SentinelPay API") with live `/health`, `/normal-work`, `/logs`, and demo fault triggers (`/trigger-cpu-spike`, `/trigger-memory-leak`, `/trigger-500-storm`, `/trigger-security-attack`, `/trigger-bad-deploy`, `/crash`).
- **Hybrid ML & Security Monitoring (`sentinel/monitor.py`, `sentinel/ml_detector.py`)**: Polls health, latency, CPU, RAM, error rate, and logs; runs `scikit-learn` `IsolationForest` + rolling Z-score + security log classification.
- **Wazuh + Snyk/OSV Integration (`sentinel/security/`)**: Real Wazuh JSON alert webhook + Active Response + Snyk webhook + zero-key OSV.dev PyPI CVE scanner.
- **Multi-Agent AI Brain (`sentinel/ai_brain.py`)**: Two-stage agent pipeline (`gemini-3.5-flash-lite` Triage → `gemini-4-hydrogen` RCA & Remediation via `google-genai` Interactions API) with automatic offline fallback.
- **Guarded Executor & Verifier (`sentinel/executor.py`)**: Whitelisted Python remediations only, deterministic Human-in-the-Loop (HITL) gate for high-risk fixes (`rollback_deployment`, `scale_up`), and automatic post-fix `/health` verification.
- **Dual Persistence & Realtime (`sentinel/db.py`, `supabase/schema.sql`)**: Local SQLite + SSE stream out-of-the-box, plus one-env-var sync to **Supabase Postgres + Realtime**.
- **Ops Dashboards**: Instant zero-Node dashboard served at `http://127.0.0.1:8000/` AND a Vercel-ready Next.js + Recharts + Supabase Realtime app in `frontend/`.

## Quick Start (Local Demo in 30 Seconds)

```powershell
# 1. Create & activate environment (already created in .venv if running locally)
.\.venv\Scripts\python.exe -m uvicorn sentinel.main:app --host 127.0.0.1 --port 8000
```

Then open **http://127.0.0.1:8000/** in your browser!
- Sentinel automatically launches the Target Microservice on port `8001`, runs an initial OSV/Snyk CVE scan, and starts the live Observe → Think → Act → Verify loop.
- Click any **Judge Demo Control** button (`CPU Spike`, `Memory Leak`, `DB 500 Storm`, `Crash Process`, `Wazuh SSH Brute`, `Wazuh SQLi Probe`, `Bad Deploy (HITL)`) and watch the live graphs, AI RCA explanation, HITL approval banner, and automatic verification in real time.

Or run the automated CLI demo:
```powershell
.\.venv\Scripts\python.exe scripts\demo_attack_and_heal.py
```

## Optional Free-Tier Cloud Setup

1. **Google Gemini Free Tier**: Create a key in Google AI Studio and set `GEMINI_API_KEY` in `.env`.
2. **Supabase Free Tier**: Create a Supabase project, run `supabase/schema.sql` in SQL Editor, and set `SUPABASE_URL`, `SUPABASE_PUBLISHABLE_KEY`, `SUPABASE_SECRET_KEY` in `.env`.
3. **Cloud VM (AWS EC2 / GCP Free Tier)**: Run `docker compose up -d --build` (or `infra/aws-ec2-user-data.sh`) and install the Wazuh snippet from `infra/wazuh/`.
4. **Vercel Ops Dashboard**: Deploy `frontend/` to Vercel Hobby with `NEXT_PUBLIC_SENTINEL_API_URL`, `NEXT_PUBLIC_SUPABASE_URL`, and `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY`.
5. **Snyk CI Integration**: Enable `infra/snyk-scan.yml` in GitHub Actions with `SNYK_TOKEN` from a free Snyk account.

## Run Automated Verification Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
