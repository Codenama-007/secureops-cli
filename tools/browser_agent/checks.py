"""Security checks executed by the Phase 3 Browser Agent."""

from __future__ import annotations

import re
import uuid
from typing import Any

from tools.frontend.models import Finding

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Generic Bearer/JWT", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("Private Key", re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----")),
    ("Generic API Key", re.compile(r"(?i)(?:api_key|apikey|secret_key)\s*[:=]\s*['\"]([A-Za-z0-9_\-]{16,})['\"]")),
]


def _redact(value: str) -> str:
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}****{value[-4:]}"


def _make_finding(
    category: str,
    severity: str,
    confidence: str,
    location: str,
    evidence: str,
    description: str,
    remediation: str,
    references: list[str] | None = None,
) -> Finding:
    return Finding(
        id=f"ba-{uuid.uuid4().hex[:8]}",
        module="browser_agent",
        category=category,
        severity=severity,  # type: ignore[arg-type]
        confidence=confidence,  # type: ignore[arg-type]
        location=location,
        evidence=evidence,
        description=description,
        remediation=remediation,
        references=references or [],
    )


def scan_runtime_secrets(location: str, dom_text: str, network_bodies: list[str] | None = None) -> list[Finding]:
    """Scan runtime DOM and captured network response bodies for exposed secrets."""
    findings: list[Finding] = []
    corpus = [("DOM", dom_text)] + [("Network response", b) for b in (network_bodies or [])]
    seen: set[tuple[str, str]] = set()

    for source_label, text in corpus:
        if not text:
            continue
        for secret_name, pattern in _SECRET_PATTERNS:
            for match in pattern.finditer(text):
                raw = match.group(1) if match.lastindex else match.group(0)
                redacted = _redact(raw)
                key = (secret_name, redacted)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    _make_finding(
                        category="A02:2021 - Cryptographic Failures",
                        severity="high",
                        confidence="confirmed",
                        location=location,
                        evidence=f"{secret_name} found in {source_label}: {redacted}",
                        description=f"Runtime {secret_name} exposed in {source_label.lower()}.",
                        remediation="Remove secrets from client-side responses and rotate exposed credentials.",
                        references=["https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"],
                    )
                )
    return findings


def check_admin_routes(context: Any, admin_urls: list[str]) -> list[Finding]:
    """Request admin routes as a low-privilege user and flag accessible responses."""
    findings: list[Finding] = []
    page = context.new_page()
    try:
        for admin_url in admin_urls:
            try:
                resp = page.goto(admin_url, wait_until="domcontentloaded", timeout=10000)
            except Exception:
                continue
            if resp is None:
                continue
            status = resp.status
            if 200 <= status < 300 and "login" not in page.url.lower():
                findings.append(
                    _make_finding(
                        category="A01:2021 - Broken Access Control",
                        severity="high",
                        confidence="confirmed",
                        location=admin_url,
                        evidence=f"HTTP {status} returned at {page.url} for low-privilege session.",
                        description="Admin route is accessible without administrative privileges.",
                        remediation="Enforce server-side role-based access control on all admin routes.",
                        references=["https://owasp.org/Top10/A01_2021-Broken_Access_Control/"],
                    )
                )
    finally:
        page.close()
    return findings


def check_idor(context_b: Any, account_a_resources: list[str]) -> list[Finding]:
    """Attempt to access Account A's resource URLs using Account B's browser context."""
    findings: list[Finding] = []
    page = context_b.new_page()
    try:
        for res_url in account_a_resources:
            try:
                resp = page.goto(res_url, wait_until="domcontentloaded", timeout=10000)
            except Exception:
                continue
            if resp is None:
                continue
            if 200 <= resp.status < 300 and "login" not in page.url.lower():
                findings.append(
                    _make_finding(
                        category="A01:2021 - Broken Access Control",
                        severity="critical",
                        confidence="confirmed",
                        location=res_url,
                        evidence=f"Account B received HTTP {resp.status} for Account A resource {res_url}.",
                        description="Insecure Direct Object Reference (IDOR): Account B can access Account A's resource.",
                        remediation="Verify object ownership on the server for every resource request.",
                        references=["https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"],
                    )
                )
    finally:
        page.close()
    return findings


def check_session_invalidation(
    browser: Any,
    protected_url: str,
    captured_cookies: list[dict[str, Any]],
) -> list[Finding]:
    """Replay captured session cookies in a fresh browser context after logout."""
    if not captured_cookies:
        return []

    findings: list[Finding] = []
    fresh_context = browser.new_context()
    try:
        fresh_context.add_cookies(captured_cookies)
        page = fresh_context.new_page()
        try:
            resp = page.goto(protected_url, wait_until="domcontentloaded", timeout=10000)
            if resp is not None and 200 <= resp.status < 300 and "login" not in page.url.lower():
                findings.append(
                    _make_finding(
                        category="A07:2021 - Identification and Authentication Failures",
                        severity="medium",
                        confidence="likely",
                        location=protected_url,
                        evidence=f"Captured session cookies still returned HTTP {resp.status} in a fresh context.",
                        description="Session token remained valid when replayed from a fresh browser context.",
                        remediation="Invalidate session tokens server-side upon logout and enforce short expiry.",
                        references=["https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/"],
                    )
                )
        finally:
            page.close()
    finally:
        fresh_context.close()
    return findings
