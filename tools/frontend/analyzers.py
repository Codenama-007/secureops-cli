"""Frontend vulnerability analyzers covering all 10 check groups from plan.md."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from tools.frontend.models import CrawlData, Finding

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("Generic API Key/Token", re.compile(r"(?i)(?:api[_-]?key|secret|token|bearer)\s*[:=]\s*['\"]([A-Za-z0-9_\-]{12,})['\"]")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----")),
]

_XSS_SINK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("innerHTML assignment", re.compile(r"\.innerHTML\s*=")),
    ("eval() call", re.compile(r"\beval\s*\(")),
    ("document.write() call", re.compile(r"\bdocument\.write\s*\(")),
    ("postMessage listener", re.compile(r"addEventListener\s*\(\s*['\"]message['\"]")),
]

_STORAGE_SENSITIVE_KEYS = re.compile(r"(?i)(token|jwt|auth|session|secret|password|ssn|email|phone)")
_CSRF_TOKEN_NAMES = re.compile(r"(?i)(csrf|xsrf|_token|authenticity_token)")
_OUTDATED_JQUERY = re.compile(r"jquery[-.]([12]\.\d+\.\d+|3\.[0-4]\.\d+)", re.IGNORECASE)
_CLIENT_GUARD_PATTERN = re.compile(r"(?i)(isAdmin|role\s*===?\s*['\"]admin['\"]|hasRole\s*\(|canActivate)")


def redact_secret(value: str) -> str:
    """Mask secret values, keeping only a short prefix and suffix."""
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}****{value[-3:]}"


def _extract_context(text: str, start: int, end: int, radius: int = 200) -> str:
    """Extract ~radius chars before and after a match."""
    return text[max(0, start - radius) : min(len(text), end + radius)]


def check_security_headers(data: CrawlData) -> list[Finding]:
    """1. Security headers: CSP, X-Frame-Options/frame-ancestors, HSTS, X-Content-Type-Options, Referrer-Policy, Permissions-Policy."""
    findings: list[Finding] = []
    headers = {k.lower(): v for k, v in data.headers.items()}
    csp = headers.get("content-security-policy", "")

    required = [
        ("content-security-policy", "Missing Content-Security-Policy (CSP) header", "medium", "A05:2021-Security Misconfiguration"),
        ("strict-transport-security", "Missing Strict-Transport-Security (HSTS) header", "medium", "A05:2021-Security Misconfiguration"),
        ("x-content-type-options", "Missing X-Content-Type-Options header", "low", "A05:2021-Security Misconfiguration"),
        ("referrer-policy", "Missing Referrer-Policy header", "low", "A05:2021-Security Misconfiguration"),
        ("permissions-policy", "Missing Permissions-Policy header", "info", "A05:2021-Security Misconfiguration"),
    ]
    for idx, (hdr, desc, sev, cat) in enumerate(required, start=1):
        if hdr not in headers:
            findings.append(Finding(
                id=f"FE-HDR-{idx:03d}",
                category=cat,
                severity=sev,
                confidence="potential",
                location=data.final_url,
                evidence=f"Response header '{hdr}' is absent.",
                description=desc,
                remediation=f"Configure the server to send a secure '{hdr}' header.",
                references=["https://owasp.org/www-project-secure-headers/"],
            ))

    if "x-frame-options" not in headers and "frame-ancestors" not in csp.lower():
        findings.append(Finding(
            id="FE-HDR-006",
            category="A05:2021-Security Misconfiguration",
            severity="medium",
            confidence="potential",
            location=data.final_url,
            evidence="Neither X-Frame-Options nor CSP frame-ancestors is set.",
            description="Potential clickjacking exposure due to missing framing protections.",
            remediation="Set 'X-Frame-Options: DENY' or CSP 'frame-ancestors' directive.",
            references=["https://owasp.org/www-community/attacks/Clickjacking"],
        ))
    return findings


def check_cookies(data: CrawlData) -> list[Finding]:
    """2. Cookies: Secure, HttpOnly, and SameSite attributes."""
    findings: list[Finding] = []
    for idx, cookie in enumerate(data.cookies, start=1):
        name = cookie.get("name", "<unknown>")
        missing = []
        if not cookie.get("secure", False):
            missing.append("Secure")
        if not cookie.get("httpOnly", False):
            missing.append("HttpOnly")
        if not cookie.get("sameSite"):
            missing.append("SameSite")
        if missing:
            findings.append(Finding(
                id=f"FE-COOKIE-{idx:03d}",
                category="A07:2021-Identification and Authentication Failures",
                severity="medium",
                confidence="confirmed",
                location=data.final_url,
                evidence=f"Cookie '{name}' is missing attributes: {', '.join(missing)}.",
                description=f"Cookie '{name}' lacks recommended security flags.",
                remediation="Set Secure, HttpOnly, and SameSite=Lax/Strict on sensitive cookies.",
                references=["https://owasp.org/www-community/controls/SecureCookieAttribute"],
            ))
    return findings


def check_csrf_signals(data: CrawlData) -> list[Finding]:
    """3. CSRF signals: token presence in state-changing forms."""
    findings: list[Finding] = []
    for idx, form in enumerate(data.forms, start=1):
        method = form.get("method", "GET").upper()
        if method in {"POST", "PUT", "DELETE", "PATCH"}:
            inputs = form.get("inputs", [])
            has_token = any(_CSRF_TOKEN_NAMES.search(inp.get("name", "")) for inp in inputs)
            if not has_token:
                findings.append(Finding(
                    id=f"FE-CSRF-{idx:03d}",
                    category="A01:2021-Broken Access Control",
                    severity="medium",
                    confidence="potential",
                    location=form.get("action") or data.final_url,
                    evidence=f"{method} form lacks a recognizable anti-CSRF token input.",
                    description="State-changing form may be vulnerable to Cross-Site Request Forgery (CSRF).",
                    remediation="Include an unpredictable, per-session anti-CSRF token in state-changing forms.",
                    references=["https://owasp.org/www-community/attacks/csrf"],
                ))
    return findings


def check_third_party_sri(data: CrawlData) -> list[Finding]:
    """4. Third-party scripts: missing Subresource Integrity (SRI) attributes."""
    findings: list[Finding] = []
    page_host = urlparse(data.final_url).netloc
    for idx, script in enumerate(data.external_scripts, start=1):
        src = script.get("src", "")
        script_host = urlparse(src).netloc
        if script_host and script_host != page_host and not script.get("integrity"):
            findings.append(Finding(
                id=f"FE-SRI-{idx:03d}",
                category="A08:2021-Software and Data Integrity Failures",
                severity="medium",
                confidence="confirmed",
                location=src,
                evidence=f"External script '{src}' loaded without 'integrity' attribute.",
                description="Third-party script lacks Subresource Integrity (SRI) verification.",
                remediation="Add 'integrity' and 'crossorigin=\"anonymous\"' attributes to third-party scripts.",
                references=["https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity"],
            ))
    return findings


def check_mixed_content_and_libs(data: CrawlData) -> list[Finding]:
    """5. Mixed content and outdated libraries (e.g., old jQuery)."""
    findings: list[Finding] = []
    if data.final_url.startswith("https://"):
        for idx, res in enumerate(data.resource_urls, start=1):
            if res.startswith("http://"):
                findings.append(Finding(
                    id=f"FE-MIXED-{idx:03d}",
                    category="A02:2021-Cryptographic Failures",
                    severity="medium",
                    confidence="confirmed",
                    location=res,
                    evidence=f"Insecure HTTP resource '{res}' loaded on HTTPS page.",
                    description="Mixed content weakens transport security and enables MitM tampering.",
                    remediation="Serve all subresources over HTTPS.",
                    references=["https://owasp.org/www-community/vulnerabilities/Mixed_Content"],
                ))
    for idx, script in enumerate(data.external_scripts, start=1):
        src = script.get("src", "")
        match = _OUTDATED_JQUERY.search(src)
        if match:
            findings.append(Finding(
                id=f"FE-LIB-{idx:03d}",
                category="A06:2021-Vulnerable and Outdated Components",
                severity="medium",
                confidence="likely",
                location=src,
                evidence=f"Detected potentially outdated jQuery version ({match.group(1)}) in '{src}'.",
                description="Outdated JavaScript library may contain known XSS or prototype pollution vulnerabilities.",
                remediation="Upgrade jQuery to the latest stable 3.x release.",
                references=["https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/"],
            ))
    return findings


def check_xss_sinks(data: CrawlData) -> list[Finding]:
    """6. Client-side XSS sinks: innerHTML, eval, document.write, unsafe postMessage."""
    findings: list[Finding] = []
    for s_idx, script in enumerate(data.inline_scripts, start=1):
        for p_idx, (label, pattern) in enumerate(_XSS_SINK_PATTERNS, start=1):
            match = pattern.search(script)
            if match:
                findings.append(Finding(
                    id=f"FE-XSS-{s_idx:02d}{p_idx:02d}",
                    category="A03:2021-Injection",
                    severity="medium",
                    confidence="potential",
                    location=f"{data.final_url} (inline script #{s_idx})",
                    evidence=f"Detected {label} in inline script.",
                    description=f"Potential DOM-based XSS sink ({label}) found in client-side script.",
                    remediation="Avoid dangerous DOM sinks; use textContent or sanitize untrusted input.",
                    references=["https://owasp.org/www-community/attacks/DOM_Based_XSS"],
                    context=_extract_context(script, match.start(), match.end()),
                ))
    return findings


def check_client_storage(data: CrawlData) -> list[Finding]:
    """7. Client-side storage: tokens or PII in localStorage or sessionStorage."""
    findings: list[Finding] = []
    for storage_name, store in (("localStorage", data.local_storage), ("sessionStorage", data.session_storage)):
        for idx, (key, val) in enumerate(store.items(), start=1):
            if _STORAGE_SENSITIVE_KEYS.search(key):
                findings.append(Finding(
                    id=f"FE-STOR-{storage_name[:3].upper()}-{idx:03d}",
                    category="A04:2021-Insecure Design",
                    severity="medium",
                    confidence="likely",
                    location=f"{data.final_url} ({storage_name})",
                    evidence=f"{storage_name}['{key}'] = '{redact_secret(str(val))}'",
                    description=f"Sensitive key '{key}' stored in {storage_name}, accessible to any XSS payload.",
                    remediation="Store session tokens in HttpOnly, Secure cookies instead of Web Storage.",
                    references=["https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html"],
                ))
    return findings


def check_source_maps(data: CrawlData) -> list[Finding]:
    """8. Source maps exposed in production."""
    findings: list[Finding] = []
    for idx, sm_url in enumerate(data.source_maps, start=1):
        findings.append(Finding(
            id=f"FE-MAP-{idx:03d}",
            category="A05:2021-Security Misconfiguration",
            severity="low",
            confidence="potential",
            location=sm_url,
            evidence=f"Potential source map reference for bundle: {sm_url}",
            description="Exposed source maps can reveal original unminified frontend source code.",
            remediation="Disable source map generation or restrict .map access in production.",
            references=["https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"],
        ))
    return findings


def check_js_secrets(data: CrawlData) -> list[Finding]:
    """9. Secrets in loaded JavaScript bundles and inline scripts."""
    findings: list[Finding] = []
    for s_idx, script in enumerate(data.inline_scripts, start=1):
        for p_idx, (label, pattern) in enumerate(_SECRET_PATTERNS, start=1):
            for match in pattern.finditer(script):
                raw = match.group(1) if match.lastindex else match.group(0)
                redacted = redact_secret(raw)
                snippet = _extract_context(script, match.start(), match.end()).replace(raw, redacted)
                findings.append(Finding(
                    id=f"FE-SEC-{s_idx:02d}{p_idx:02d}",
                    category="A02:2021-Cryptographic Failures",
                    severity="high",
                    confidence="likely",
                    location=f"{data.final_url} (inline script #{s_idx})",
                    evidence=f"Potential {label}: {redacted}",
                    description="Hardcoded secret or API key detected in client-side JavaScript.",
                    remediation="Remove secrets from frontend code and move sensitive calls to the backend.",
                    references=["https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"],
                    context=snippet,
                ))
    return findings


def check_client_only_access_control(data: CrawlData) -> list[Finding]:
    """10. Client-only access control: route guards with no server check."""
    findings: list[Finding] = []
    for s_idx, script in enumerate(data.inline_scripts, start=1):
        match = _CLIENT_GUARD_PATTERN.search(script)
        if match:
            findings.append(Finding(
                id=f"FE-AUTHZ-{s_idx:03d}",
                category="A01:2021-Broken Access Control",
                severity="low",
                confidence="potential",
                location=f"{data.final_url} (inline script #{s_idx})",
                evidence="Client-side role/admin guard pattern detected in script.",
                description="Client-side access control must be backed by server-side authorization.",
                remediation="Enforce all authorization checks on the server; treat client guards as UI-only.",
                references=["https://owasp.org/Top10/A01_2021-Broken_Access_Control/"],
                context=_extract_context(script, match.start(), match.end()),
            ))
    return findings


def run_all_analyzers(data: CrawlData) -> list[Finding]:
    """Run all 10 frontend analyzers and return combined findings."""
    analyzers = [
        check_security_headers,
        check_cookies,
        check_csrf_signals,
        check_third_party_sri,
        check_mixed_content_and_libs,
        check_xss_sinks,
        check_client_storage,
        check_source_maps,
        check_js_secrets,
        check_client_only_access_control,
    ]
    findings: list[Finding] = []
    for analyzer in analyzers:
        findings.extend(analyzer(data))
    return findings
