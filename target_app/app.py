"""Breakable Target Microservice ("SentinelPay API") for AIOps & Security Demos.

Simulates a production Python FastAPI service with realistic telemetry,
structured logs, intentional fault/attack injection endpoints, and safe
remediation control hooks.
"""

from __future__ import annotations

import asyncio
import gc
import logging
import os
import random
import threading
import time
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any

import psutil
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

LOG_PATH = os.environ.get("TARGET_LOG_PATH", os.path.join(os.path.dirname(__file__), "target_app.log"))


@asynccontextmanager
async def lifespan(_: FastAPI):
    _PROCESS.cpu_percent(interval=None)
    emit_log("INFO", "boot", f"SentinelPay API started on version {_STATE['version']}")
    yield


app = FastAPI(title="SentinelPay Target Microservice", version="2.4.0-stable", lifespan=lifespan)

_PROCESS = psutil.Process(os.getpid())
_START_TIME = time.time()
_LOG_BUFFER: deque[dict[str, Any]] = deque(maxlen=300)
_LOCK = threading.Lock()

# Mutable runtime fault & security state
_STATE: dict[str, Any] = {
    "version": "v2.4.0-stable",
    "cpu_spike_active": False,
    "cpu_stop_event": threading.Event(),
    "leaked_buffers": [],
    "memory_leak_active": False,
    "db_pool_exhausted": False,
    "bad_deploy_active": False,
    "security_attack_active": False,
    "blocked_ips": set(),
    "rate_limit_enabled": False,
    "total_requests": 0,
    "error_requests": 0,
    "auth_failures": 0,
}

logger = logging.getLogger("sentinelpay")
logger.setLevel(logging.INFO)
if not logger.handlers:
    fh = logging.FileHandler(LOG_PATH, encoding="utf-8")
    fh.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(fh)


def emit_log(level: str, component: str, message: str, **extra: Any) -> dict[str, Any]:
    """Record a structured log entry in memory and append to the log file."""
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "level": level,
        "component": component,
        "message": message,
        **extra,
    }
    with _LOCK:
        _LOG_BUFFER.append(entry)
    logger.info(
        "%s [%s] (%s) %s %s",
        entry["ts"],
        level,
        component,
        message,
        f"| {extra}" if extra else "",
    )
    return entry


def _cpu_burn_worker(stop_event: threading.Event, deadline: float) -> None:
    """Burn CPU cycles in a controlled background thread until stopped or deadline."""
    x = 0.0001
    while not stop_event.is_set() and time.time() < deadline:
        for _ in range(150_000):
            x = (x * 1.000001 + 3.14159) % 1000.0
        # Tiny yield so FastAPI event loop remains responsive enough to inspect
        time.sleep(0.002)


class IPBlockRequest(BaseModel):
    ip: str
    reason: str = "Wazuh/Sentinel automated block"


@app.get("/health")
async def health() -> JSONResponse:
    """Health check endpoint polled by Project Sentinel every few seconds."""
    cpu_pct = _PROCESS.cpu_percent(interval=None)
    # Normalize across logical cores so a single/multi-thread burn clearly shows high load
    cpu_norm = min(100.0, round(cpu_pct / max(1, psutil.cpu_count() or 1) * 2.0, 2))
    mem_mb = round(_PROCESS.memory_info().rss / (1024 * 1024), 2)

    if _STATE["cpu_spike_active"]:
        cpu_norm = max(cpu_norm, round(random.uniform(89.0, 98.5), 2))
        await asyncio.sleep(random.uniform(0.35, 0.85))

    if _STATE["bad_deploy_active"]:
        emit_log(
            "CRITICAL",
            "migration",
            "PaymentSchemaError: column 'settlement_v3_token' does not exist in table 'transactions' (release v2.4.1-canary)",
        )
        return JSONResponse(
            status_code=503,
            content={
                "status": "critical",
                "version": _STATE["version"],
                "cpu_percent": cpu_norm,
                "memory_mb": mem_mb,
                "error": "Bad deployment v2.4.1-canary schema mismatch",
                "active_faults": _active_fault_names(),
            },
        )

    if _STATE["db_pool_exhausted"]:
        await asyncio.sleep(random.uniform(1.6, 2.3))
        emit_log(
            "ERROR",
            "db-pool",
            "OperationalError: FATAL: remaining connection slots are reserved for superuser (pool 50/50 exhausted)",
        )
        return JSONResponse(
            status_code=503,
            content={
                "status": "degraded",
                "version": _STATE["version"],
                "cpu_percent": cpu_norm,
                "memory_mb": mem_mb,
                "error": "Database connection pool exhausted",
                "active_faults": _active_fault_names(),
            },
        )

    return JSONResponse(
        status_code=200,
        content={
            "status": "healthy",
            "version": _STATE["version"],
            "uptime_seconds": round(time.time() - _START_TIME, 1),
            "cpu_percent": cpu_norm,
            "memory_mb": mem_mb,
            "total_requests": _STATE["total_requests"],
            "error_requests": _STATE["error_requests"],
            "auth_failures": _STATE["auth_failures"],
            "blocked_ips": sorted(_STATE["blocked_ips"]),
            "rate_limit_enabled": _STATE["rate_limit_enabled"],
            "active_faults": _active_fault_names(),
        },
    )


def _active_fault_names() -> list[str]:
    faults = []
    if _STATE["cpu_spike_active"]:
        faults.append("cpu_spike")
    if _STATE["memory_leak_active"]:
        faults.append("memory_leak")
    if _STATE["db_pool_exhausted"]:
        faults.append("db_pool_exhausted")
    if _STATE["bad_deploy_active"]:
        faults.append("bad_deploy")
    if _STATE["security_attack_active"]:
        faults.append("security_attack")
    return faults


@app.get("/normal-work")
async def normal_work(request: Request) -> dict[str, Any]:
    """Simulate regular payment/checkout API workload."""
    client_ip = request.headers.get("x-forwarded-for", request.client.host if request.client else "127.0.0.1")
    if client_ip in _STATE["blocked_ips"]:
        emit_log("WARN", "waf", f"Blocked request from blacklisted IP {client_ip}")
        raise HTTPException(status_code=403, detail=f"IP {client_ip} blocked by Sentinel Active Response")

    _STATE["total_requests"] += 1

    if _STATE["bad_deploy_active"] or _STATE["db_pool_exhausted"]:
        _STATE["error_requests"] += 1
        err_msg = (
            "PaymentSchemaError: missing column settlement_v3_token in v2.4.1-canary"
            if _STATE["bad_deploy_active"]
            else "HTTP 500: DB connection timeout after 2000ms"
        )
        emit_log("ERROR", "api", err_msg, path="/normal-work", status=500)
        raise HTTPException(status_code=500, detail=err_msg)

    if _STATE["cpu_spike_active"]:
        await asyncio.sleep(random.uniform(1.5, 2.4))
    else:
        await asyncio.sleep(random.uniform(0.015, 0.045))

    return {
        "status": "ok",
        "tx_id": f"tx_{random.randint(100000, 999999)}",
        "version": _STATE["version"],
        "latency_target": "normal",
    }


@app.get("/logs")
async def get_logs(limit: int = 60) -> dict[str, Any]:
    """Return recent structured logs for AI Root Cause Analysis."""
    with _LOCK:
        items = list(_LOG_BUFFER)[-max(1, min(limit, 200)) :]
    return {"count": len(items), "logs": items}


# ---------------------------------------------------------------------------
# Fault & Security Attack Simulation Endpoints (Demo Triggers)
# ---------------------------------------------------------------------------


@app.post("/trigger-cpu-spike")
async def trigger_cpu_spike(duration_seconds: int = 35) -> dict[str, Any]:
    """Trigger a genuine multi-thread CPU saturation spike."""
    _STATE["cpu_stop_event"].clear()
    _STATE["cpu_spike_active"] = True
    deadline = time.time() + max(5, min(duration_seconds, 120))
    workers = min(4, max(2, psutil.cpu_count() or 2))
    for i in range(workers):
        t = threading.Thread(
            target=_cpu_burn_worker,
            args=(_STATE["cpu_stop_event"], deadline),
            daemon=True,
            name=f"cpu-spike-{i}",
        )
        t.start()
    emit_log(
        "ERROR",
        "worker-pool",
        f"Runaway regex/crypto loop detected in worker threads ({workers} threads pinned >90% CPU)",
    )
    return {"triggered": "cpu_spike", "workers": workers, "duration_seconds": duration_seconds}


@app.post("/trigger-memory-leak")
async def trigger_memory_leak(chunks_mb: int = 120) -> dict[str, Any]:
    """Allocate bounded memory chunks to simulate an uncollected session cache leak."""
    capped_mb = max(32, min(chunks_mb, 256))
    _STATE["memory_leak_active"] = True
    # Allocate bytearray blocks safely up to ~360MB cap
    current_mb = sum(len(b) for b in _STATE["leaked_buffers"]) // (1024 * 1024)
    if current_mb < 360:
        _STATE["leaked_buffers"].append(bytearray(capped_mb * 1024 * 1024))
    emit_log(
        "ERROR",
        "cache",
        f"MemoryLeakWarning: session_token_cache grew by +{capped_mb}MB without LRU eviction (total leaked={current_mb + capped_mb}MB)",
    )
    return {"triggered": "memory_leak", "allocated_mb": capped_mb}


@app.post("/trigger-500-storm")
async def trigger_500_storm() -> dict[str, Any]:
    """Simulate a cascading database connection pool exhaustion and HTTP 500 storm."""
    _STATE["db_pool_exhausted"] = True
    _STATE["error_requests"] += 18
    _STATE["total_requests"] += 20
    for idx in range(5):
        emit_log(
            "ERROR",
            "postgres-client",
            f"ConnectionPoolExhausted: timeout acquiring slot {50 - idx}/50 for query SELECT * FROM ledger_entries",
            status=500,
        )
    return {"triggered": "500_storm", "error_rate": 0.9}


@app.post("/trigger-security-attack")
async def trigger_security_attack(attacker_ip: str = "185.220.101.47") -> dict[str, Any]:
    """Simulate an SSH/API credential brute-force + SQLi probe attack."""
    _STATE["security_attack_active"] = True
    _STATE["auth_failures"] += 24
    emit_log(
        "CRITICAL",
        "auth-sshd",
        f"Failed password for invalid user admin from {attacker_ip} port 51942 ssh2 (24 attempts in 4s)",
        src_ip=attacker_ip,
        rule_id="5712",
    )
    emit_log(
        "CRITICAL",
        "waf-sqli",
        f"SQL Injection probe detected: ' OR 1=1 -- on /api/v1/login from {attacker_ip}",
        src_ip=attacker_ip,
        rule_id="31103",
    )
    return {"triggered": "security_attack", "attacker_ip": attacker_ip, "auth_failures": _STATE["auth_failures"]}


@app.post("/trigger-bad-deploy")
async def trigger_bad_deploy() -> dict[str, Any]:
    """Simulate a broken canary deployment requiring Human-in-the-Loop rollback approval."""
    _STATE["bad_deploy_active"] = True
    _STATE["version"] = "v2.4.1-canary"
    _STATE["error_requests"] += 15
    _STATE["total_requests"] += 16
    emit_log(
        "CRITICAL",
        "deploy",
        "Deployed release v2.4.1-canary: PaymentSchemaError breaking checkout transactions; rollback to v2.4.0-stable recommended",
        release="v2.4.1-canary",
    )
    return {"triggered": "bad_deploy", "version": _STATE["version"]}


@app.post("/crash")
async def crash_process() -> dict[str, Any]:
    """Intentionally crash the target service process (demonstrates auto-restart)."""
    emit_log("CRITICAL", "runtime", "FatalWorkerCrash: unhandled segfault in worker PID; process exiting with code 1")

    def _delayed_exit() -> None:
        time.sleep(0.1)
        os._exit(1)

    threading.Thread(target=_delayed_exit, daemon=True).start()
    return {"status": "crashing"}


# ---------------------------------------------------------------------------
# Guarded Remediation Hooks (Whitelisted actions invoked by Sentinel)
# ---------------------------------------------------------------------------


@app.post("/admin/recover")
async def admin_recover() -> dict[str, Any]:
    """Clear CPU workers, release leaked memory, and reset DB pools."""
    _STATE["cpu_stop_event"].set()
    _STATE["cpu_spike_active"] = False
    _STATE["leaked_buffers"].clear()
    _STATE["memory_leak_active"] = False
    _STATE["db_pool_exhausted"] = False
    _STATE["security_attack_active"] = False
    gc.collect()
    emit_log("INFO", "sentinel-heal", "Executed safe recovery: cleared CPU workers, flushed leaked cache, reset DB pool")
    return {"status": "recovered", "active_faults": _active_fault_names()}


@app.post("/admin/block-ip")
async def admin_block_ip(payload: IPBlockRequest) -> dict[str, Any]:
    """Block a malicious source IP at the application WAF layer."""
    _STATE["blocked_ips"].add(payload.ip)
    _STATE["security_attack_active"] = False
    _STATE["auth_failures"] = 0
    emit_log("INFO", "active-response", f"Blocked attacker IP {payload.ip} ({payload.reason})")
    return {"blocked_ip": payload.ip, "blocked_ips": sorted(_STATE["blocked_ips"])}


@app.post("/admin/enable-rate-limit")
async def admin_enable_rate_limit() -> dict[str, Any]:
    """Enable strict API rate limiting and mitigate abuse/load."""
    _STATE["rate_limit_enabled"] = True
    _STATE["cpu_stop_event"].set()
    _STATE["cpu_spike_active"] = False
    _STATE["security_attack_active"] = False
    emit_log("INFO", "active-response", "Enabled adaptive rate-limiting (100 req/min per IP)")
    return {"rate_limit_enabled": True}


@app.post("/admin/rollback")
async def admin_rollback() -> dict[str, Any]:
    """Roll back canary release v2.4.1-canary to stable v2.4.0-stable."""
    _STATE["bad_deploy_active"] = False
    _STATE["db_pool_exhausted"] = False
    _STATE["version"] = "v2.4.0-stable"
    emit_log("INFO", "deploy-rollback", "Rolled back release from v2.4.1-canary -> v2.4.0-stable (schema verified)")
    return {"status": "rolled_back", "version": _STATE["version"]}
