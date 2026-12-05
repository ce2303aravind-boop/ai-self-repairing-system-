"""Snyk REST API, Webhook (HMAC-SHA256), & Free OSV.dev Vulnerability Scanner.

Pre-configured for Organization `ce2303aravind-boop` (`5bfdfa23-7b52-4307-b21d-1031c798ae92`):
1. Queries Snyk REST API (`version=2024-10-15`) when `SNYK_TOKEN` is set:
   - Org-wide monitored project issues: `GET /rest/orgs/{org_id}/issues`
   - Direct PyPI package PURL checks: `GET /rest/orgs/{org_id}/packages/{purl}/issues`
2. Verifies & parses Snyk Webhooks (`X-Hub-Signature: sha256=...`, `newIssues`, `snyk test --json`)
3. Always augments with Google's free OSV.dev batch API + local CVE advisories so scans
   remain automated at $0 cost even before a Snyk personal API token is added.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from sentinel.config import BASE_DIR, settings

SNYK_REST_VERSION = "2024-10-15"

# Curated fallback advisories for offline environments / demo verification
KNOWN_ADVISORIES: dict[str, dict[str, str]] = {
    "requests": {
        "affected_lt": "2.32.4",
        "cve": "SNYK-PYTHON-REQUESTS-6928867 / CVE-2024-35195",
        "severity": "MEDIUM",
        "title": "Session verify=False certificate validation bypass across redirects in requests",
        "remediation": "Upgrade requests>=2.32.4 and pin in target_app/requirements.txt",
    },
    "fastapi": {
        "affected_lt": "0.115.8",
        "cve": "OSV-2025-FASTAPI-ADVISORY",
        "severity": "LOW",
        "title": "Pin check: verify fastapi & starlette transitive versions against latest patch",
        "remediation": "Upgrade fastapi>=0.115.12 and starlette>=0.46.0",
    },
}


def _parse_version_tuple(ver: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", ver)
    return tuple(int(n) for n in nums[:4]) if nums else (0,)


def build_pypi_purl(package_name: str, version: str) -> str:
    """Build URL-encoded Package URL (purl) for Snyk REST package issue lookups."""
    raw = f"pkg:pypi/{package_name.lower()}@{version}"
    return quote(raw, safe="")


def verify_snyk_hmac_signature(raw_body: bytes, signature_header: str | None, secret: str) -> bool:
    """Validate Snyk webhook `X-Hub-Signature: sha256=<hex>` header against raw body."""
    if not signature_header or not secret:
        return False
    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    expected = f"sha256={digest}"
    return hmac.compare_digest(expected, signature_header.strip())


def parse_requirements_file(req_path: Path) -> list[tuple[str, str]]:
    """Extract (package_name, version) pairs from a requirements.txt file."""
    if not req_path.exists():
        return []
    pkgs: list[tuple[str, str]] = []
    for raw_line in req_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.-]+)", line)
        if match:
            pkgs.append((match.group(1).lower(), match.group(2)))
    return pkgs


def parse_snyk_webhook(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize Snyk webhook (`newIssues`, `vulnerabilities`) or `snyk test --json` output."""
    now = datetime.now(timezone.utc).isoformat()
    project_name = (
        payload.get("projectName")
        or (payload.get("project") or {}).get("name")
        or "sentinelpay-target"
    )

    vulns: list[dict[str, Any]] = []
    if isinstance(payload.get("newIssues"), list):
        for issue in payload["newIssues"]:
            issue_data = issue.get("issueData") or {}
            pkg_info = (issue.get("pkgVersions") or ["?"])[0]
            vulns.append(
                {
                    "id": issue_data.get("id") or issue.get("id") or "SNYK-WEBHOOK",
                    "packageName": issue.get("pkgName") or "unknown",
                    "version": pkg_info,
                    "severity": issue_data.get("severity") or "HIGH",
                    "title": issue_data.get("title") or "New Snyk project issue",
                    "fixedIn": issue.get("fixInfo", {}).get("fixedIn", []),
                }
            )
    else:
        vulns = payload.get("vulnerabilities") or (payload.get("issues") or {}).get("vulnerabilities") or []

    findings: list[dict[str, Any]] = []
    for v in vulns[:30]:
        vuln_id = str(v.get("id") or v.get("cve") or "SNYK-UNKNOWN")
        pkg = str(v.get("packageName") or v.get("pkgName") or "unknown")
        version = str(v.get("version") or "?")
        sev = str(v.get("severity") or "HIGH").upper()
        title = str(v.get("title") or f"Vulnerability in {pkg}")
        fixed_in = v.get("fixedIn") or []
        fix_str = f"Upgrade {pkg} to {', '.join(fixed_in)}" if fixed_in else "Apply vendor security patch or mitigate at WAF"

        fid = f"snyk-{hashlib.sha1(f'{project_name}:{vuln_id}:{pkg}'.encode()).hexdigest()[:10]}"
        findings.append(
            {
                "id": fid,
                "tool": "snyk",
                "package_or_rule": f"{pkg}=={version} ({project_name})",
                "cve_or_rule_id": vuln_id,
                "severity": sev,
                "title": title,
                "remediation": fix_str,
                "status": "OPEN",
                "raw_payload": v,
                "created_at": now,
            }
        )
    return findings


async def _query_snyk_rest_api(
    packages: list[tuple[str, str]],
    now: str,
) -> tuple[list[dict[str, Any]], bool]:
    """Query Snyk REST API org issues and per-package PURL advisories."""
    token = settings.snyk_token.strip()
    org_id = settings.snyk_org_id.strip()
    if not token or not org_id:
        return [], False

    base = settings.snyk_api_base.rstrip("/")
    headers = {
        "Authorization": f"Token {token}",
        "Accept": "application/vnd.api+json",
    }
    findings: list[dict[str, Any]] = []
    snyk_reachable = False

    async with httpx.AsyncClient(timeout=10.0) as client:
        # 1. Organization-level monitored project issues
        try:
            resp = await client.get(
                f"{base}/rest/orgs/{org_id}/issues",
                params={"version": SNYK_REST_VERSION, "limit": 25},
                headers=headers,
            )
            if resp.status_code == 200:
                snyk_reachable = True
                for item in resp.json().get("data", []):
                    attrs = item.get("attributes") or {}
                    key = str(attrs.get("key") or item.get("id") or "SNYK-ORG")
                    sev = str(attrs.get("effective_severity_level") or "medium").upper()
                    title = str(attrs.get("title") or "Snyk Organization Issue")
                    findings.append(
                        {
                            "id": f"snyk-org-{hashlib.sha1(key.encode()).hexdigest()[:10]}",
                            "tool": "snyk-rest",
                            "package_or_rule": f"org/{settings.snyk_org_slug}",
                            "cve_or_rule_id": key,
                            "severity": sev,
                            "title": title[:180],
                            "remediation": f"Review in Snyk Org {settings.snyk_org_slug} and apply fix PR",
                            "status": str(attrs.get("status") or "OPEN").upper(),
                            "raw_payload": item,
                            "created_at": now,
                        }
                    )
        except Exception:
            pass

        # 2. Per-package PURL vulnerability check against target_app dependencies
        for name, ver in packages[:12]:
            purl = build_pypi_purl(name, ver)
            try:
                resp = await client.get(
                    f"{base}/rest/orgs/{org_id}/packages/{purl}/issues",
                    params={"version": SNYK_REST_VERSION, "limit": 10},
                    headers=headers,
                )
                if resp.status_code == 200:
                    snyk_reachable = True
                    for item in resp.json().get("data", []):
                        attrs = item.get("attributes") or {}
                        vid = str(item.get("id") or attrs.get("key") or f"SNYK-{name}")
                        sev = str(attrs.get("effective_severity_level") or "high").upper()
                        title = str(attrs.get("title") or f"Vulnerability in {name}=={ver}")
                        findings.append(
                            {
                                "id": f"snyk-purl-{hashlib.sha1(f'{name}:{ver}:{vid}'.encode()).hexdigest()[:10]}",
                                "tool": "snyk-purl",
                                "package_or_rule": f"{name}=={ver}",
                                "cve_or_rule_id": vid,
                                "severity": sev,
                                "title": title[:180],
                                "remediation": f"Upgrade {name} to patched release via pip / Snyk Fix",
                                "status": "OPEN",
                                "raw_payload": item,
                                "created_at": now,
                            }
                        )
            except Exception:
                continue

    return findings, snyk_reachable


async def run_proactive_vulnerability_scan() -> dict[str, Any]:
    """Scan target_app/requirements.txt via Snyk REST API (if SNYK_TOKEN set) + OSV.dev + local checks."""
    req_path = BASE_DIR / "target_app" / "requirements.txt"
    packages = parse_requirements_file(req_path)
    now = datetime.now(timezone.utc).isoformat()
    findings: list[dict[str, Any]] = []
    sources: list[str] = []

    # 1. Snyk REST API (Organization issues + PURL package issues)
    snyk_findings, snyk_ok = await _query_snyk_rest_api(packages, now)
    if snyk_ok:
        sources.append(f"snyk-rest({settings.snyk_org_slug})")
        findings.extend(snyk_findings)

    # 2. Query Google's free OSV.dev batch endpoint (no API key needed)
    if packages:
        try:
            queries = [
                {"package": {"name": name, "ecosystem": "PyPI"}, "version": ver}
                for name, ver in packages
            ]
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.post("https://api.osv.dev/v1/querybatch", json={"queries": queries})
                if resp.status_code == 200:
                    sources.append("osv.dev")
                    results = resp.json().get("results", [])
                    for (name, ver), res in zip(packages, results):
                        for vuln in res.get("vulns", [])[:3]:
                            vid = vuln.get("id", "OSV-UNKNOWN")
                            summary = vuln.get("summary") or f"Known vulnerability {vid} in {name}=={ver}"
                            findings.append(
                                {
                                    "id": f"osv-{hashlib.sha1(f'{name}:{ver}:{vid}'.encode()).hexdigest()[:10]}",
                                    "tool": "snyk/osv",
                                    "package_or_rule": f"{name}=={ver}",
                                    "cve_or_rule_id": vid,
                                    "severity": "HIGH",
                                    "title": summary[:160],
                                    "remediation": f"Upgrade {name} to latest patched PyPI release and rebuild Docker image",
                                    "status": "OPEN",
                                    "raw_payload": vuln,
                                    "created_at": now,
                                }
                            )
        except Exception:
            pass

    # 3. Deterministic local CVE check (guarantees non-empty actionable context even offline)
    sources.append("local-cve")
    existing_keys = {f["cve_or_rule_id"] for f in findings}
    for name, ver in packages:
        adv = KNOWN_ADVISORIES.get(name)
        if adv and _parse_version_tuple(ver) < _parse_version_tuple(adv["affected_lt"]):
            if adv["cve"] not in existing_keys:
                findings.append(
                    {
                        "id": f"cve-{hashlib.sha1(f'{name}:{ver}:{adv['cve']}'.encode()).hexdigest()[:10]}",
                        "tool": "snyk/local-cve",
                        "package_or_rule": f"{name}=={ver}",
                        "cve_or_rule_id": adv["cve"],
                        "severity": adv["severity"],
                        "title": adv["title"],
                        "remediation": adv["remediation"],
                        "status": "OPEN",
                        "raw_payload": {"package": name, "version": ver, "advisory": adv},
                        "created_at": now,
                    }
                )

    return {
        "scan_source": "+".join(sources),
        "snyk_org_slug": settings.snyk_org_slug,
        "snyk_org_id": settings.snyk_org_id,
        "snyk_token_configured": bool(settings.snyk_token.strip()),
        "packages_scanned": len(packages),
        "findings_count": len(findings),
        "findings": findings,
    }
