"""Unit tests for Phase 3 Browser Agent."""

from __future__ import annotations

from types import SimpleNamespace

from tools.browser_agent.checks import (
    check_admin_routes,
    check_idor,
    check_session_invalidation,
    scan_runtime_secrets,
)
from tools.browser_agent.models import AgentAction, AgentMemory, TestAccount
from tools.browser_agent.planner import RuleBasedPlanner


def test_planner_generates_actions_and_respects_memory():
    planner = RuleBasedPlanner()
    accounts = [
        TestAccount(label="account_a", username="a@example.com", password="pwA"),
        TestAccount(label="account_b", username="b@example.com", password="pwB"),
    ]
    memory = AgentMemory()
    actions = planner.plan("https://example.com", accounts=accounts, memory=memory)

    types = [a.action_type for a in actions]
    assert "runtime_secret_scan" in types
    assert types.count("login") == 2
    assert "admin_route_check" in types
    assert "idor_check" in types
    assert "session_check" in types

    login_actions = [a for a in actions if a.action_type == "login"]
    assert all(a.requires_approval for a in login_actions)

    # Mark all completed and verify planner skips them
    for a in actions:
        memory.mark_completed(a.action_id)
    assert planner.plan("https://example.com", accounts=accounts, memory=memory) == []


def test_scan_runtime_secrets_redacts_evidence():
    dom = '<script>const key = "AKIA1234567890ABCDEF";</script>'
    findings = scan_runtime_secrets("https://example.com", dom)
    assert len(findings) == 1
    f = findings[0]
    assert f.module == "browser_agent"
    assert f.severity == "high"
    assert "AKIA****CDEF" in f.evidence
    assert "AKIA1234567890ABCDEF" not in f.evidence


def test_check_admin_routes_flags_accessible_admin_page():
    class FakePage:
        url = "https://example.com/admin"

        def goto(self, url, wait_until=None, timeout=None):
            return SimpleNamespace(status=200)

        def close(self):
            pass

    class FakeContext:
        def new_page(self):
            return FakePage()

    findings = check_admin_routes(FakeContext(), ["https://example.com/admin"])
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert findings[0].location == "https://example.com/admin"


def test_check_idor_flags_cross_account_access():
    class FakePage:
        url = "https://example.com/api/orders/101"

        def goto(self, url, wait_until=None, timeout=None):
            return SimpleNamespace(status=200)

        def close(self):
            pass

    class FakeContext:
        def new_page(self):
            return FakePage()

    findings = check_idor(FakeContext(), ["https://example.com/api/orders/101"])
    assert len(findings) == 1
    assert findings[0].severity == "critical"
    assert "IDOR" in findings[0].description


def test_check_session_invalidation_flags_reused_cookie():
    class FakePage:
        url = "https://example.com/dashboard"

        def goto(self, url, wait_until=None, timeout=None):
            return SimpleNamespace(status=200)

        def close(self):
            pass

    class FakeContext:
        def add_cookies(self, cookies):
            self.cookies = cookies

        def new_page(self):
            return FakePage()

        def close(self):
            pass

    class FakeBrowser:
        def new_context(self):
            return FakeContext()

    findings = check_session_invalidation(
        FakeBrowser(),
        "https://example.com/dashboard",
        [{"name": "sid", "value": "abc", "domain": "example.com", "path": "/"}],
    )
    assert len(findings) == 1
    assert findings[0].severity == "medium"
