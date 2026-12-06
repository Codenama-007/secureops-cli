"""Centralized LangChain Ollama LLM client, tool bindings, and triage helpers."""

from __future__ import annotations

import os
from typing import Any, Literal, Protocol

from langchain_core.messages import HumanMessage, SystemMessage
from langchain_core.tools import BaseTool, tool
from langchain_ollama import ChatOllama
from pydantic import BaseModel, Field, ValidationError

from prompts import SYSTEM_PROMPT, TOOL_AGENT_SYSTEM_PROMPT, build_payload
from tools.backend.blackbox import run_blackbox_probes
from tools.backend.whitebox import run_whitebox_scans
from tools.browser_agent.agent import run_browser_agent
from tools.frontend.analyzers import run_all_analyzers
from tools.frontend.collector import collect_frontend_data
from tools.frontend.models import Finding

DEFAULT_OLLAMA_MODEL = "llama3.2:3b"
DEFAULT_OLLAMA_URL = "http://localhost:11434"

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class LLMProvider(Protocol):
    """Provider interface for LLM completions."""

    model_name: str

    def complete(self, system: str, user: str) -> str:
        """Return raw text completion from the model."""
        ...


class OllamaProvider:
    """Local Ollama provider using langchain-ollama ChatOllama (default: llama3.2:3b)."""

    def __init__(self, model: str | None = None, base_url: str | None = None) -> None:
        self.model_name = model or os.environ.get("SECOPS_TRIAGE_MODEL", DEFAULT_OLLAMA_MODEL)
        ollama_url = (base_url or os.environ.get("OLLAMA_HOST", DEFAULT_OLLAMA_URL)).rstrip("/")
        self._llm = ChatOllama(model=self.model_name, base_url=ollama_url, temperature=0)

    def complete(self, system: str, user: str) -> str:
        response = self._llm.invoke([SystemMessage(content=system), HumanMessage(content=user)])
        return str(response.content)


class TriageClient:
    """Thin client wrapper delegating to an LLMProvider."""

    def __init__(self, provider: LLMProvider) -> None:
        self._provider = provider

    @property
    def model_name(self) -> str:
        return getattr(self._provider, "model_name", "unknown")

    def complete(self, system: str, user: str) -> str:
        return self._provider.complete(system, user)


class Triage(BaseModel):
    """Structured triage verdict for a single finding."""

    finding_id: str
    verdict: Literal["true_positive", "false_positive", "needs_review"]
    adjusted_severity: Literal["critical", "high", "medium", "low", "info"]
    reason: str = Field(max_length=400)
    evidence_quote: str = Field(max_length=200)
    priority: int = Field(ge=1)


def triage_finding(finding: Finding, client: TriageClient) -> Triage | None:
    """Judge a single finding using the LLM client. Returns None on skip/invalid."""
    if finding.context is None:
        return None

    raw = client.complete(SYSTEM_PROMPT, build_payload(finding))
    try:
        result = Triage.model_validate_json(raw)
    except ValidationError:
        return None

    # Hallucination guard: evidence_quote must be an exact substring of finding.context
    if result.evidence_quote not in finding.context:
        return None

    # Never raise severity above what the analyzer set when verdict is needs_review
    if result.verdict == "needs_review":
        if _SEVERITY_RANK[result.adjusted_severity] > _SEVERITY_RANK[finding.severity]:
            result = result.model_copy(update={"adjusted_severity": finding.severity})

    return result


def triage_all(findings: list[Finding], client: TriageClient) -> tuple[list[Finding], list[dict]]:
    """Triage all findings, returning (active_findings, suppressed_findings)."""
    active: list[Finding] = []
    suppressed: list[dict] = []

    for finding in findings:
        result = triage_finding(finding, client)
        if result is None:
            active.append(finding)
            continue

        updated = finding.model_copy(update={"triage": result.model_dump()})
        if result.verdict == "false_positive":
            suppressed.append(updated.model_dump())
        else:
            active.append(updated)

    return active, suppressed


@tool
def frontend_scan_tool(url: str) -> list[dict[str, Any]]:
    """Collect frontend data from a URL and run all frontend vulnerability analyzers."""
    crawl_data = collect_frontend_data(url)
    return [f.model_dump() for f in run_all_analyzers(crawl_data)]


@tool
def backend_blackbox_tool(base_url: str, endpoints: list[str] | None = None) -> list[dict[str, Any]]:
    """Run Phase 2 black-box HTTP probes against discovered endpoints (defaults to [base_url])."""
    targets = endpoints if endpoints else [base_url]
    return [f.model_dump() for f in run_blackbox_probes(base_url, targets)]


@tool
def backend_whitebox_tool(source_path: str) -> list[dict[str, Any]]:
    """Run Phase 2 white-box static analysis tools against a local source directory."""
    return [f.model_dump() for f in run_whitebox_scans(source_path)]


@tool
def browser_agent_tool(url: str) -> list[dict[str, Any]]:
    """Run Phase 3 Playwright Browser Agent for auth, IDOR, admin-route, session, and runtime secret checks."""
    return [f.model_dump() for f in run_browser_agent(url)]


def get_tools() -> list[BaseTool]:
    """Return all security tools available for ChatOllama tool binding."""
    return [frontend_scan_tool, backend_blackbox_tool, backend_whitebox_tool, browser_agent_tool]


def get_llm_with_tools(model: str | None = None, base_url: str | None = None) -> Any:
    """Return a ChatOllama instance with all security tools bound."""
    provider = OllamaProvider(model=model, base_url=base_url)
    return provider._llm.bind_tools(get_tools())


def invoke_tool_call(tool_call: dict[str, Any]) -> Any:
    """Dispatch a single tool call dict (name + args) to the matching @tool."""
    tool_map = {t.name: t for t in get_tools()}
    name = tool_call.get("name", "")
    if name not in tool_map:
        raise ValueError(f"Unknown tool: {name}")
    return tool_map[name].invoke(tool_call.get("args", {}))


def run_tool_agent(task_prompt: str, model: str | None = None, base_url: str | None = None) -> list[dict[str, Any]]:
    """Invoke ChatOllama with bound security tools and execute any requested tool calls."""
    llm = get_llm_with_tools(model=model, base_url=base_url)
    response = llm.invoke([
        SystemMessage(content=TOOL_AGENT_SYSTEM_PROMPT),
        HumanMessage(content=task_prompt),
    ])
    results: list[dict[str, Any]] = []
    for tc in getattr(response, "tool_calls", []) or []:
        output = invoke_tool_call(tc)
        results.append({"tool": tc.get("name"), "output": output})
    return results
