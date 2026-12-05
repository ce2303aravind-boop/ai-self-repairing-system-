"""Hybrid ML + Statistical Anomaly & Security Log Detector.

Combines:
1. scikit-learn IsolationForest trained on rolling healthy telemetry baselines
2. Rolling Z-score spike detection (CPU, memory, latency)
3. Hard safety SLO thresholds (unhealthy /health, 5xx storm, OOM, CPU > 80%)
4. Security log signature scanner (Wazuh-aligned rules: brute-force, SQLi, tamper)
"""

from __future__ import annotations

import math
import re
from collections import deque
from dataclasses import dataclass, field
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest

from sentinel.config import settings


@dataclass
class AnomalyEvaluation:
    is_anomaly: bool
    anomaly_score: float
    reasons: list[str] = field(default_factory=list)
    category: str = "healthy"
    severity: str = "LOW"
    z_scores: dict[str, float] = field(default_factory=dict)
    model_used: str = "zscore+thresholds"


class HybridAnomalyDetector:
    """Unsupervised ML + statistical detector with zero pre-training required."""

    SECURITY_PATTERNS: list[tuple[re.Pattern[str], str, str]] = [
        (re.compile(r"FatalWorkerCrash|process exiting with code 1", re.I), "service_down", "CRITICAL"),
        (re.compile(r"Failed password|authentication failure|brute[- ]?force", re.I), "wazuh_brute_force", "HIGH"),
        (re.compile(r"SQL Injection|UNION SELECT|' OR 1=1", re.I), "wazuh_sqli_probe", "CRITICAL"),
        (re.compile(r"PaymentSchemaError|bad deployment|canary", re.I), "bad_deployment", "CRITICAL"),
        (re.compile(r"MemoryLeakWarning|OutOfMemory|OOMPanic", re.I), "memory_leak", "HIGH"),
        (re.compile(r"ConnectionPoolExhausted|remaining connection slots|HTTP 500", re.I), "500_storm", "HIGH"),
        (re.compile(r"Runaway .* loop|pinned >90% CPU", re.I), "cpu_spike", "HIGH"),
    ]

    def __init__(self, window_size: int = 80) -> None:
        self._healthy_window: deque[list[float]] = deque(maxlen=window_size)
        self._model: IsolationForest | None = None
        self._samples_since_fit = 0
        # Seed minimal baseline priors covering idle through normal load
        seed_vectors = [
            [0.5, 34.0, 8.0, 0.0],
            [2.0, 36.0, 12.0, 0.0],
            [5.0, 38.0, 18.0, 0.0],
            [12.0, 42.0, 28.0, 0.0],
            [15.0, 44.0, 35.0, 0.0],
            [18.0, 43.0, 31.0, 0.0],
            [14.0, 45.0, 40.0, 0.0],
            [20.0, 46.0, 38.0, 0.0],
            [16.0, 44.0, 33.0, 0.0],
            [22.0, 45.0, 42.0, 0.0],
        ]
        for v in seed_vectors:
            self._healthy_window.append(v)
        self._fit_model()

    def _fit_model(self) -> None:
        if len(self._healthy_window) < 10:
            return
        arr = np.array(list(self._healthy_window), dtype=float)
        model = IsolationForest(
            n_estimators=60,
            contamination=0.05,
            random_state=42,
        )
        model.fit(arr)
        self._model = model
        self._samples_since_fit = 0

    def _compute_z_scores(self, vector: list[float]) -> dict[str, float]:
        arr = np.array(list(self._healthy_window), dtype=float)
        names = ["cpu_percent", "memory_percent", "latency_ms", "error_rate"]
        z_out: dict[str, float] = {}
        for idx, name in enumerate(names):
            col = arr[:, idx]
            mean = float(np.mean(col))
            std = float(np.std(col))
            # Prevent division by zero on near-constant baselines
            floor_std = {"cpu_percent": 5.0, "memory_percent": 3.0, "latency_ms": 25.0, "error_rate": 0.02}[name]
            effective_std = max(std, floor_std)
            z_out[name] = round((vector[idx] - mean) / effective_std, 2)
        return z_out

    def evaluate(
        self,
        *,
        healthy: bool,
        status_code: int,
        cpu_percent: float,
        memory_percent: float,
        latency_ms: float,
        error_rate: float,
        recent_logs: list[dict[str, Any]] | None = None,
    ) -> AnomalyEvaluation:
        vector = [float(cpu_percent), float(memory_percent), float(latency_ms), float(error_rate)]
        z_scores = self._compute_z_scores(vector)

        ml_anomaly = False
        ml_score = 0.0
        model_used = "zscore+thresholds"
        if self._model is not None:
            model_used = "IsolationForest+zscore+thresholds"
            raw_decision = float(self._model.decision_function([vector])[0])
            # Convert decision_function (negative = outlier) into 0..1 risk score
            ml_score = round(min(1.0, max(0.0, 0.5 - raw_decision)), 3)
            ml_anomaly = self._model.predict([vector])[0] == -1 and ml_score >= 0.62

        reasons: list[str] = []
        category = "healthy"
        severity = "LOW"

        # 1. Inspect logs for high-signal security/application faults first
        log_hits: list[tuple[str, str, str]] = []
        for entry in (recent_logs or [])[-15:]:
            msg = f"{entry.get('component', '')} {entry.get('message', '')}"
            for pattern, hit_cat, hit_sev in self.SECURITY_PATTERNS:
                if pattern.search(msg):
                    log_hits.append((hit_cat, hit_sev, entry.get("message", "")))

        if not healthy or status_code == 0 or status_code >= 500:
            if status_code == 0:
                reasons.append("Target /health unreachable (service down or crashed)")
                category = "service_down"
                severity = "CRITICAL"
            else:
                reasons.append(f"/health returned HTTP {status_code}")
                category = "service_degraded"
                severity = "HIGH"

        if cpu_percent >= settings.cpu_threshold_percent or z_scores["cpu_percent"] >= 4.0:
            reasons.append(f"CPU spike detected ({cpu_percent:.1f}%, z={z_scores['cpu_percent']})")
            if category == "healthy":
                category = "cpu_spike"
                severity = "HIGH"

        if memory_percent >= settings.memory_threshold_percent or z_scores["memory_percent"] >= 4.5:
            reasons.append(f"Memory pressure detected ({memory_percent:.1f}%, z={z_scores['memory_percent']})")
            if category == "healthy":
                category = "memory_leak"
                severity = "HIGH"

        if latency_ms >= settings.latency_threshold_ms or z_scores["latency_ms"] >= 5.0:
            reasons.append(f"Latency surge ({latency_ms:.0f}ms, z={z_scores['latency_ms']})")
            if category == "healthy":
                category = "latency_spike"
                severity = "HIGH"

        if error_rate >= settings.error_rate_threshold:
            reasons.append(f"Elevated 5xx error rate ({error_rate * 100:.0f}%)")
            if category in ("healthy", "service_degraded", "latency_spike"):
                category = "500_storm"
                severity = "HIGH"

        if log_hits:
            top_cat, top_sev, top_msg = log_hits[-1]
            reasons.append(f"Log signature match [{top_cat}]: {top_msg[:110]}")
            # Security or bad-deploy log evidence takes precedence for accurate RCA
            if top_cat in ("service_down", "bad_deployment", "wazuh_sqli_probe", "wazuh_brute_force", "memory_leak", "500_storm", "cpu_spike"):
                category = top_cat
                severity = top_sev

        elevated_load = cpu_percent > 30.0 or memory_percent > 60.0 or latency_ms > 200.0 or error_rate > 0.02
        if ml_anomaly and elevated_load and not reasons:
            reasons.append(f"IsolationForest multivariate outlier (score={ml_score})")
            category = "ml_multivariate_anomaly"
            severity = "MEDIUM"

        is_anomaly = len(reasons) > 0

        # Composite anomaly score 0..1
        max_z = max(0.0, max(z_scores.values()))
        stat_score = min(1.0, max_z / 6.0)
        composite_score = round(
            max(
                ml_score,
                stat_score,
                0.98 if severity == "CRITICAL" else (0.85 if is_anomaly else 0.0),
            ),
            3,
        )

        # Update healthy baseline only on truly healthy samples
        if not is_anomaly and healthy and status_code == 200:
            self._healthy_window.append(vector)
            self._samples_since_fit += 1
            if self._samples_since_fit >= 12:
                self._fit_model()

        return AnomalyEvaluation(
            is_anomaly=is_anomaly,
            anomaly_score=composite_score if not math.isnan(composite_score) else 0.0,
            reasons=reasons,
            category=category,
            severity=severity,
            z_scores=z_scores,
            model_used=model_used,
        )
