"""Unit tests for Phase 1 frontend analyzers."""

from tools.frontend.analyzers import run_all_analyzers
from tools.frontend.models import CrawlData


def test_run_all_analyzers_detects_all_categories():
    data = CrawlData(
        url="https://example.com",
        final_url="https://example.com",
        headers={},
        cookies=[{"name": "sessionid", "secure": False, "httpOnly": False}],
        external_scripts=[{"src": "https://cdn.other.com/jquery-2.1.4.min.js", "integrity": ""}],
        inline_scripts=[
            "document.getElementById('x').innerHTML = userInput;",
            "const apiKey = 'AKIAIOSFODNN7EXAMPLE';",
            "if (isAdmin) { showAdminPanel(); }",
        ],
        forms=[{"action": "/transfer", "method": "POST", "inputs": [{"name": "amount", "type": "text"}]}],
        local_storage={"auth_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"},
        resource_urls=["http://insecure.example.com/app.js"],
        source_maps=["https://example.com/app.js.map"],
    )

    findings = run_all_analyzers(data)
    ids = {f.id for f in findings}

    assert any(i.startswith("FE-HDR-") for i in ids)
    assert any(i.startswith("FE-COOKIE-") for i in ids)
    assert any(i.startswith("FE-CSRF-") for i in ids)
    assert any(i.startswith("FE-SRI-") for i in ids)
    assert any(i.startswith("FE-MIXED-") for i in ids)
    assert any(i.startswith("FE-LIB-") for i in ids)
    assert any(i.startswith("FE-XSS-") for i in ids)
    assert any(i.startswith("FE-STOR-") for i in ids)
    assert any(i.startswith("FE-MAP-") for i in ids)
    assert any(i.startswith("FE-SEC-") for i in ids)
    assert any(i.startswith("FE-AUTHZ-") for i in ids)
