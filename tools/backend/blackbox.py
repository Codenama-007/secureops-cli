"""Non-destructive black-box backend probes using httpx."""

from __future__ import annotations

import re
from urllib.parse import urlencode, urlparse, urlunparse, parse_qs

from tools.backend.http_client import ScopedHttpClient
from tools.frontend.models import Finding

_STACK_TRACE_PATTERNS = re.compile(
    r"(Traceback \(most recent call last\)|SQLSyntaxErrorException|Fatal error:|at [a-zA-Z0-9_.]+\([a-zA-Z0-9_.]+:\d+\)|"
    r"werkzeug\.debug|Django Version:|Express\s+500)"
)
_SQL_ERROR_PATTERNS = re.compile(
    r"(you have an error in your sql syntax|warning: mysql|unclosed quotation mark after the character string|"
    r"quoted string not properly terminated|sqlite3\.operationalerror|pg_query\(\)|ora-\d{5})",
    re.IGNORECASE,
)
_TRAVERSAL_MARKERS = re.compile(r"(root:x:0:0:|\[boot loader\]|\[extensions\])", re.IGNORECASE)
_CMD_MARKER = "secops_echo_probe_9f3a"


def _with_query_param(url: str, key: str, value: str) -> str:
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    qs[key] = [value]
    new_query = urlencode(qs, doseq=True)
    return urlunparse(parsed._replace(query=new_query))


def probe_input_validation(client: ScopedHttpClient, endpoints: list[str]) -> list[Finding]:
    """1. Input validation: malformed and boundary values."""
    findings: list[Finding] = []
    for idx, url in enumerate(endpoints, start=1):
        try:
            resp = client.request("GET", _with_query_param(url, "id", "A" * 512))
            if resp.status_code >= 500:
                findings.append(Finding(
                    id=f"BE-VAL-{idx:03d}",
                    module="backend",
                    category="A03:2021-Injection",
                    severity="low",
                    confidence="potential",
                    location=url,
                    evidence=f"Server returned HTTP {resp.status_code} on oversized boundary input.",
                    description="Endpoint failed to gracefully validate oversized input.",
                    remediation="Enforce strict input length and type validation.",
                    references=["https://owasp.org/Top10/A03_2021-Injection/"],
                ))
        except Exception:
            continue
    return findings


def probe_error_handling(client: ScopedHttpClient, endpoints: list[str]) -> list[Finding]:
    """2. Error handling: trigger errors and check for stack traces or debug output."""
    findings: list[Finding] = []
    for idx, url in enumerate(endpoints, start=1):
        try:
            resp = client.request("GET", _with_query_param(url, "debug", "1"))
            if _STACK_TRACE_PATTERNS.search(resp.text):
                findings.append(Finding(
                    id=f"BE-ERR-{idx:03d}",
                    module="backend",
                    category="A05:2021-Security Misconfiguration",
                    severity="medium",
                    confidence="confirmed",
                    location=url,
                    evidence="Stack trace or debug output detected in HTTP response.",
                    description="Verbose error handling exposes internal implementation details.",
                    remediation="Disable debug mode in production and return generic error responses.",
                    references=["https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"],
                ))
        except Exception:
            continue
    return findings


def probe_sql_injection(client: ScopedHttpClient, endpoints: list[str]) -> list[Finding]:
    """3. SQL injection: safe quote and boolean tests only, no data extraction."""
    findings: list[Finding] = []
    for idx, url in enumerate(endpoints, start=1):
        try:
            resp = client.request("GET", _with_query_param(url, "id", "'"))
            if _SQL_ERROR_PATTERNS.search(resp.text):
                findings.append(Finding(
                    id=f"BE-SQLI-{idx:03d}",
                    module="backend",
                    category="A03:2021-Injection",
                    severity="high",
                    confidence="likely",
                    location=url,
                    evidence="SQL syntax error message returned when probing with a single quote.",
                    description="Potential SQL injection vulnerability detected via error-based probe.",
                    remediation="Use parameterized queries / prepared statements for all database access.",
                    references=["https://owasp.org/www-community/attacks/SQL_Injection"],
                ))
        except Exception:
            continue
    return findings


def probe_path_traversal(client: ScopedHttpClient, endpoints: list[str]) -> list[Finding]:
    """4. Path traversal: ../ variants checking for sensitive file markers."""
    findings: list[Finding] = []
    for idx, url in enumerate(endpoints, start=1):
        for payload in ("../../../../etc/passwd", "..\\..\\..\\..\\windows\\win.ini"):
            try:
                resp = client.request("GET", _with_query_param(url, "file", payload))
                if _TRAVERSAL_MARKERS.search(resp.text):
                    findings.append(Finding(
                        id=f"BE-PATH-{idx:03d}",
                        module="backend",
                        category="A01:2021-Broken Access Control",
                        severity="high",
                        confidence="confirmed",
                        location=url,
                        evidence=f"System file marker returned for traversal payload '{payload}'.",
                        description="Path traversal vulnerability allows reading arbitrary server files.",
                        remediation="Validate and canonicalize file paths against an allowlisted base directory.",
                        references=["https://owasp.org/www-community/attacks/Path_Traversal"],
                    ))
                    break
            except Exception:
                continue
    return findings


def probe_command_injection(client: ScopedHttpClient, endpoints: list[str]) -> list[Finding]:
    """5. Command injection: harmless unique echo marker, never destructive."""
    findings: list[Finding] = []
    for idx, url in enumerate(endpoints, start=1):
        try:
            resp = client.request("GET", _with_query_param(url, "cmd", f";echo {_CMD_MARKER}"))
            if _CMD_MARKER in resp.text:
                findings.append(Finding(
                    id=f"BE-CMDI-{idx:03d}",
                    module="backend",
                    category="A03:2021-Injection",
                    severity="critical",
                    confidence="confirmed",
                    location=url,
                    evidence=f"Harmless echo marker '{_CMD_MARKER}' reflected in response.",
                    description="OS command injection vulnerability detected.",
                    remediation="Avoid shell execution; use parameterized APIs and strict input allowlists.",
                    references=["https://owasp.org/www-community/attacks/Command_Injection"],
                ))
        except Exception:
            continue
    return findings


def probe_broken_auth(client: ScopedHttpClient, endpoints: list[str]) -> list[Finding]:
    """6. Broken auth signals: sensitive-looking endpoints responding 200 without a session."""
    findings: list[Finding] = []
    sensitive_hints = ("admin", "profile", "account", "orders", "settings", "users", "api/")
    for idx, url in enumerate(endpoints, start=1):
        if any(hint in url.lower() for hint in sensitive_hints):
            try:
                resp = client.request("GET", url)
                if resp.status_code == 200:
                    findings.append(Finding(
                        id=f"BE-AUTH-{idx:03d}",
                        module="backend",
                        category="A01:2021-Broken Access Control",
                        severity="medium",
                        confidence="potential",
                        location=url,
                        evidence="Unauthenticated GET request returned HTTP 200 OK.",
                        description="Sensitive endpoint responded without authentication.",
                        remediation="Enforce authentication and authorization middleware on all protected routes.",
                        references=["https://owasp.org/Top10/A01_2021-Broken_Access_Control/"],
                    ))
            except Exception:
                continue
    return findings


def run_blackbox_probes(
    target_url: str,
    endpoints: list[str],
    transport=None,
) -> list[Finding]:
    """Run all 6 black-box probe categories against discovered endpoints."""
    allowed_host = urlparse(target_url).netloc
    unique_endpoints = list(dict.fromkeys(endpoints or [target_url]))
    findings: list[Finding] = []
    with ScopedHttpClient(allowed_host=allowed_host, transport=transport) as client:
        for probe in (
            probe_input_validation,
            probe_error_handling,
            probe_sql_injection,
            probe_path_traversal,
            probe_command_injection,
            probe_broken_auth,
        ):
            findings.extend(probe(client, unique_endpoints))
    return findings
