"""Unit tests for Phase 2 backend black-box probes and white-box config checks."""

import httpx

from tools.backend.blackbox import run_blackbox_probes
from tools.backend.whitebox import check_config_files


def test_blackbox_probes_detect_all_categories():
    def handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if "debug=1" in url_str:
            return httpx.Response(500, text="Traceback (most recent call last): error")
        if "id=%27" in url_str or "id='" in url_str:
            return httpx.Response(500, text="You have an error in your SQL syntax")
        if "etc%2Fpasswd" in url_str or "etc/passwd" in url_str:
            return httpx.Response(200, text="root:x:0:0:root:/root:/bin/bash")
        if "secops_echo_probe_9f3a" in url_str:
            return httpx.Response(200, text="output: secops_echo_probe_9f3a")
        if "A" * 50 in url_str:
            return httpx.Response(500, text="Internal Server Error")
        if "/api/admin" in url_str:
            return httpx.Response(200, text='{"admin": true}')
        return httpx.Response(200, text="ok")

    transport = httpx.MockTransport(handler)
    findings = run_blackbox_probes(
        "https://example.com",
        ["https://example.com/api/admin"],
        transport=transport,
    )
    ids = {f.id for f in findings}
    assert any(i.startswith("BE-VAL-") for i in ids)
    assert any(i.startswith("BE-ERR-") for i in ids)
    assert any(i.startswith("BE-SQLI-") for i in ids)
    assert any(i.startswith("BE-PATH-") for i in ids)
    assert any(i.startswith("BE-CMDI-") for i in ids)
    assert any(i.startswith("BE-AUTH-") for i in ids)


def test_whitebox_config_checks(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("DATABASE_URL=postgres://user:supersecret123@localhost/db\n", encoding="utf-8")
    findings = check_config_files(tmp_path)
    assert len(findings) == 1
    assert findings[0].id == "BE-CFG-001"
    assert "supersecret123" not in findings[0].evidence
