"""Unit tests for the optional LLM triage layer (no network calls)."""

import json

from tools.frontend.models import Finding
from llm import TriageClient, get_llm_with_tools, get_tools, run_tool_agent, triage_all, triage_finding


class FakeProvider:
    def __init__(self, response_text: str) -> None:
        self.model_name = "fake-model"
        self.response_text = response_text
        self.called = 0

    def complete(self, system: str, user: str) -> str:
        self.called += 1
        return self.response_text


def _make_finding(context: str | None = "el.innerHTML = 'hello';", severity: str = "medium") -> Finding:
    return Finding(
        id="FE-XSS-0101",
        category="A03:2021-Injection",
        severity=severity,  # type: ignore[arg-type]
        confidence="potential",
        location="https://example.com (inline script #1)",
        evidence="Detected innerHTML assignment in inline script.",
        description="Potential DOM-based XSS sink.",
        remediation="Use textContent.",
        context=context,
    )


def test_valid_json_produces_triage_and_attaches():
    payload = json.dumps({
        "finding_id": "FE-XSS-0101",
        "verdict": "true_positive",
        "adjusted_severity": "high",
        "reason": "User input flows into innerHTML.",
        "evidence_quote": "el.innerHTML = 'hello';",
        "priority": 1,
    })
    client = TriageClient(FakeProvider(payload))
    active, suppressed = triage_all([_make_finding()], client)
    assert len(active) == 1
    assert len(suppressed) == 0
    assert active[0].triage is not None
    assert active[0].triage["verdict"] == "true_positive"


def test_malformed_json_returns_none_and_leaves_unchanged():
    client = TriageClient(FakeProvider("{not valid json"))
    finding = _make_finding()
    assert triage_finding(finding, client) is None
    active, suppressed = triage_all([finding], client)
    assert len(active) == 1
    assert active[0].triage is None
    assert suppressed == []


def test_evidence_quote_not_in_context_returns_none():
    payload = json.dumps({
        "finding_id": "FE-XSS-0101",
        "verdict": "true_positive",
        "adjusted_severity": "high",
        "reason": "Hallucinated quote.",
        "evidence_quote": "document.write(evil)",
        "priority": 1,
    })
    client = TriageClient(FakeProvider(payload))
    assert triage_finding(_make_finding(), client) is None


def test_finding_with_none_context_is_skipped():
    provider = FakeProvider("{}")
    client = TriageClient(provider)
    finding = _make_finding(context=None)
    assert triage_finding(finding, client) is None
    assert provider.called == 0


def test_false_positive_moves_to_suppressed_without_deleting():
    payload = json.dumps({
        "finding_id": "FE-XSS-0101",
        "verdict": "false_positive",
        "adjusted_severity": "info",
        "reason": "Constant string assigned to innerHTML.",
        "evidence_quote": "el.innerHTML = 'hello';",
        "priority": 3,
    })
    client = TriageClient(FakeProvider(payload))
    active, suppressed = triage_all([_make_finding()], client)
    assert active == []
    assert len(suppressed) == 1
    assert suppressed[0]["id"] == "FE-XSS-0101"
    assert suppressed[0]["triage"]["verdict"] == "false_positive"


def test_needs_review_never_raises_severity_above_analyzer():
    payload = json.dumps({
        "finding_id": "FE-XSS-0101",
        "verdict": "needs_review",
        "adjusted_severity": "critical",
        "reason": "Insufficient context.",
        "evidence_quote": "el.innerHTML = 'hello';",
        "priority": 2,
    })
    client = TriageClient(FakeProvider(payload))
    result = triage_finding(_make_finding(severity="low"), client)
    assert result is not None
    assert result.adjusted_severity == "low"


def test_get_tools_returns_all_security_tools():
    tools = get_tools()
    names = {t.name for t in tools}
    assert names == {
        "frontend_scan_tool",
        "backend_blackbox_tool",
        "backend_whitebox_tool",
        "browser_agent_tool",
    }


def test_get_llm_with_tools_binds_tools(monkeypatch):
    bound = {}

    class FakeChatOllama:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def bind_tools(self, tools):
            bound["tools"] = [t.name for t in tools]
            return self

    monkeypatch.setattr("llm.ChatOllama", FakeChatOllama)
    llm_with_tools = get_llm_with_tools(model="llama3.2:3b")
    assert llm_with_tools is not None
    assert set(bound["tools"]) == {
        "frontend_scan_tool",
        "backend_blackbox_tool",
        "backend_whitebox_tool",
        "browser_agent_tool",
    }


def test_run_tool_agent_dispatches_tool_calls(monkeypatch):
    class FakeResponse:
        tool_calls = [{"name": "backend_whitebox_tool", "args": {"source_path": "/tmp/src"}}]

    class FakeBoundLLM:
        def invoke(self, messages):
            return FakeResponse()

    monkeypatch.setattr("llm.get_llm_with_tools", lambda model=None, base_url=None: FakeBoundLLM())
    monkeypatch.setattr("llm.run_whitebox_scans", lambda source_path: [])

    results = run_tool_agent("Scan source_path /tmp/src")
    assert results == [{"tool": "backend_whitebox_tool", "output": []}]


def test_extract_url_from_natural_language():
    from main import extract_url

    assert extract_url("here is the url https://example.com") == "https://example.com"
    assert extract_url("https://example.com --source ./app") == "https://example.com"
    assert extract_url("no url here") is None


def test_tool_agent_tools_and_optional_endpoints(monkeypatch):
    from llm import backend_blackbox_tool, get_tools

    tool_names = {t.name for t in get_tools()}
    assert "backend_blackbox_tool" in tool_names
    assert "browser_agent_tool" in tool_names

    called = {}

    def fake_probes(base_url, endpoints):
        called["base_url"] = base_url
        called["endpoints"] = endpoints
        return []

    monkeypatch.setattr("llm.run_blackbox_probes", fake_probes)
    result = backend_blackbox_tool.invoke({"base_url": "http://localhost:8000/api"})
    assert result == []
    assert called["base_url"] == "http://localhost:8000/api"
    assert called["endpoints"] == ["http://localhost:8000/api"]
