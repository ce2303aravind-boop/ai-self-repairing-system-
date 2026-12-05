"""CrowdSec CTI API v2 Threat Intelligence Integration.

Enriches detected attacker IPs (from Wazuh, logs, or manual lookup) with live
CrowdSec community threat intelligence (`GET https://cti.api.crowdsec.net/v2/smoke/{ip}`),
caching lookups in memory to conserve free-tier daily quota.
"""

from __future__ import annotations

import hashlib
import ipaddress
import time
from datetime import datetime, timezone
from typing import Any

import httpx

from sentinel.config import settings

# Cache IP lookups for 15 minutes to preserve CrowdSec Free CTI daily quota
_CACHE_TTL_SECONDS = 900.0
_IP_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}


def is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip.strip())
        return not (addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_multicast)
    except ValueError:
        return False


def normalize_crowdsec_response(ip: str, data: dict[str, Any]) -> dict[str, Any]:
    """Normalize CrowdSec CTI v2 `/smoke/{ip}` JSON payload."""
    scores = data.get("scores") or {}
    overall_raw = scores.get("overall")
    if isinstance(overall_raw, dict):
        overall = int(overall_raw.get("total") or overall_raw.get("threat") or 0)
        aggressiveness = int(overall_raw.get("aggressiveness") or 0)
        threat_num = int(overall_raw.get("threat") or 0)
        threat = "high" if threat_num >= 4 else ("medium" if threat_num >= 2 else "low")
    else:
        overall = int(overall_raw or 0)
        aggressiveness = int(scores.get("aggressiveness") or 0)
        threat = str(scores.get("threat") or ("high" if overall >= 4 else "medium" if overall >= 2 else "low"))

    location = data.get("location") or {}
    country = str(location.get("country") or "Unknown")
    city = str(location.get("city") or "")

    behaviours = [b.get("label") or b.get("name") for b in (data.get("behaviours") or []) if isinstance(b, dict)]
    attacks = [a.get("label") or a.get("name") for a in (data.get("attack_details") or []) if isinstance(a, dict)]

    raw_class = data.get("classifications") or data.get("classification") or {}
    if isinstance(raw_class, dict):
        false_positive = bool(raw_class.get("false_positive", False))
        classifications = raw_class.get("classifications") or []
    else:
        false_positive = False
        classifications = []

    is_tor = bool(data.get("is_tor", False)) or ("tor" in " ".join(str(x).lower() for x in behaviours + classifications))
    is_vpn = bool(data.get("is_vpn", False))
    as_name = str(data.get("as_name") or "Unknown AS")

    if false_positive:
        verdict = "FALSE_POSITIVE"
        severity = "LOW"
    elif overall >= 3 or len(attacks) > 0 or (is_tor and overall >= 2):
        verdict = "MALICIOUS"
        severity = "CRITICAL" if overall >= 4 else "HIGH"
    elif overall >= 1 or len(behaviours) > 0:
        verdict = "SUSPICIOUS"
        severity = "MEDIUM"
    else:
        verdict = "CLEAN"
        severity = "LOW"

    now = datetime.now(timezone.utc).isoformat()
    summary_parts = [f"verdict={verdict}", f"score={overall}/5", f"AS={as_name}", f"country={country}"]
    if is_tor:
        summary_parts.append("Tor-exit")
    if attacks:
        summary_parts.append(f"attacks={', '.join(attacks[:4])}")
    elif behaviours:
        summary_parts.append(f"behaviours={', '.join(behaviours[:4])}")

    finding = {
        "id": f"crowdsec-{hashlib.sha1(ip.encode()).hexdigest()[:10]}",
        "tool": "crowdsec-cti",
        "package_or_rule": f"{ip} ({as_name}, {country})",
        "cve_or_rule_id": f"CROWDSEC-{verdict}",
        "severity": severity,
        "title": f"CrowdSec CTI: {', '.join(summary_parts)}",
        "remediation": (
            f"Block {ip} immediately at WAF / Wazuh Active Response"
            if verdict in ("MALICIOUS", "SUSPICIOUS")
            else f"No block needed for {ip}"
        ),
        "status": "OPEN" if verdict in ("MALICIOUS", "SUSPICIOUS") else "INFO",
        "raw_payload": data,
        "created_at": now,
    }

    return {
        "ip": ip,
        "found": True,
        "source": "crowdsec-cti-v2",
        "verdict": verdict,
        "severity": severity,
        "overall_score": overall,
        "aggressiveness": aggressiveness,
        "threat": threat,
        "as_name": as_name,
        "country": country,
        "city": city,
        "is_tor": is_tor,
        "is_vpn": is_vpn,
        "behaviours": behaviours,
        "attack_details": attacks,
        "classifications": classifications,
        "false_positive": false_positive,
        "summary": ", ".join(summary_parts),
        "finding": finding,
    }


async def lookup_ip_reputation(ip: str, api_key: str | None = None, use_cache: bool = True) -> dict[str, Any]:
    """Query CrowdSec CTI API v2 `/smoke/{ip}` with safe caching and graceful fallback."""
    clean_ip = ip.strip()
    if not is_public_ip(clean_ip):
        return {
            "ip": clean_ip,
            "found": False,
            "source": "local-filter",
            "verdict": "PRIVATE_OR_LOOPBACK",
            "severity": "LOW",
            "overall_score": 0,
            "summary": f"{clean_ip} is private/loopback; CrowdSec CTI lookup skipped",
            "finding": None,
        }

    now_mono = time.monotonic()
    if use_cache and clean_ip in _IP_CACHE:
        cached_at, cached_val = _IP_CACHE[clean_ip]
        if now_mono - cached_at < _CACHE_TTL_SECONDS:
            return cached_val

    key = (api_key if api_key is not None else settings.crowdsec_cti_api_key).strip()
    if not key:
        return {
            "ip": clean_ip,
            "found": False,
            "source": "crowdsec-unconfigured",
            "verdict": "UNKNOWN",
            "severity": "MEDIUM",
            "overall_score": 0,
            "summary": "CROWDSEC_CTI_API_KEY not configured",
            "finding": None,
        }

    url = f"{settings.crowdsec_cti_url.rstrip('/')}/{clean_ip}"
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(
                url,
                headers={"accept": "application/json", "x-api-key": key},
            )
            if resp.status_code == 200:
                normalized = normalize_crowdsec_response(clean_ip, resp.json())
                _IP_CACHE[clean_ip] = (now_mono, normalized)
                return normalized
            if resp.status_code == 404:
                not_found = {
                    "ip": clean_ip,
                    "found": False,
                    "source": "crowdsec-cti-v2",
                    "verdict": "CLEAN",
                    "severity": "LOW",
                    "overall_score": 0,
                    "summary": f"{clean_ip} has no reported malicious history in CrowdSec CTI",
                    "finding": None,
                }
                _IP_CACHE[clean_ip] = (now_mono, not_found)
                return not_found
            return {
                "ip": clean_ip,
                "found": False,
                "source": f"crowdsec-http-{resp.status_code}",
                "verdict": "UNKNOWN",
                "severity": "MEDIUM",
                "overall_score": 0,
                "summary": f"CrowdSec CTI returned HTTP {resp.status_code}",
                "finding": None,
            }
    except Exception as exc:
        return {
            "ip": clean_ip,
            "found": False,
            "source": "crowdsec-error",
            "verdict": "UNKNOWN",
            "severity": "MEDIUM",
            "overall_score": 0,
            "summary": f"CrowdSec CTI lookup error: {exc}",
            "finding": None,
        }
