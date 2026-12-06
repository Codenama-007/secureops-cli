"""LangGraph nodes and StateGraph for Phase 1 frontend vulnerability scanning."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from tools.backend.blackbox import run_blackbox_probes
from tools.backend.whitebox import run_whitebox_scans
from tools.browser_agent.agent import run_browser_agent
from tools.frontend.analyzers import run_all_analyzers
from tools.frontend.collector import collect_frontend_data
from tools.frontend.models import CrawlData, Finding
from prompts import PROMPT_VERSION, REASONING_SYSTEM_PROMPT
from llm import triage_all


class ScanState(TypedDict):
    """State passed between LangGraph nodes."""

    url: str
    source_path: str | None
    crawl_data: CrawlData | None
    findings: list[Finding]
    suppressed_findings: list[dict]
    triage_enabled: bool
    triage_client: Any | None
    browser_agent_enabled: bool
    reasoning_summary: str | None
    error: str | None


def collect_node(state: ScanState) -> dict:
    """Collect frontend data from the target URL using Selenium."""
    try:
        crawl_data = collect_frontend_data(state["url"])
        return {"crawl_data": crawl_data, "error": None}
    except Exception as exc:
        return {"crawl_data": None, "error": f"Collection failed: {exc}"}


def analyze_node(state: ScanState) -> dict:
    """Run all frontend vulnerability analyzers on collected data."""
    if state.get("error") or state.get("crawl_data") is None:
        return {"findings": []}
    findings = run_all_analyzers(state["crawl_data"])
    return {"findings": findings}


def reason_node(state: ScanState) -> dict:
    """Use the reasoning LLM (ChatOllama) to summarize findings and guide next steps."""
    if state.get("error") or not state.get("triage_enabled") or state.get("triage_client") is None:
        return {"reasoning_summary": None}

    if state.get("reasoning_summary"):
        print(f"\n[Agent Reasoning]\n{state['reasoning_summary']}")

    findings = state.get("findings", [])
    summary_input = json.dumps({
        "url": state["url"],
        "finding_count": len(findings),
        "categories": sorted({f.category for f in findings}),
    })
    try:
        reasoning = state["triage_client"].complete(
            REASONING_SYSTEM_PROMPT,
            summary_input,
        )
        return {"reasoning_summary": reasoning}
    except Exception as exc:
        return {"reasoning_summary": f"Reasoning skipped: {exc}"}


def backend_node(state: ScanState) -> dict:
    """Run Phase 2 black-box probes and optional white-box scans."""
    if state.get("error"):
        return {}
    crawl = state.get("crawl_data")
    endpoints: list[str] = [state["url"]]
    if crawl is not None:
        endpoints.append(crawl.final_url)
        for form in crawl.forms:
            action = form.get("action")
            if action and action.startswith("http"):
                endpoints.append(action)

    backend_findings = run_blackbox_probes(state["url"], endpoints)
    if state.get("source_path"):
        backend_findings.extend(run_whitebox_scans(state["source_path"]))

    existing = list(state.get("findings", []))
    existing.extend(backend_findings)
    return {"findings": existing}


def browser_agent_node(state: ScanState) -> dict:
    """Run Phase 3 Playwright Browser Agent when enabled."""
    if state.get("error") or not state.get("browser_agent_enabled"):
        return {}
    agent_findings = run_browser_agent(
        url=state["url"],
        crawl_data=state.get("crawl_data"),
        findings=state.get("findings", []),
    )
    existing = list(state.get("findings", []))
    existing.extend(agent_findings)
    return {"findings": existing}


def triage_node(state: ScanState) -> dict:
    """Optionally triage findings with an LLM client."""
    if state.get("error") or not state.get("triage_enabled") or state.get("triage_client") is None:
        return {"suppressed_findings": []}

    active, suppressed = triage_all(state.get("findings", []), state["triage_client"])
    return {"findings": active, "suppressed_findings": suppressed}


def _write_audit_log(state: ScanState, path: Path = Path("audit_log.json")) -> None:
    """Record scan findings and triage metadata to audit_log.json."""
    client = state.get("triage_client")
    model_name = getattr(client, "model_name", None) if state.get("triage_enabled") else None
    all_findings = [f.model_dump() for f in state.get("findings", [])] + list(state.get("suppressed_findings", []))
    triage_records = [
        {
            "finding_id": item["id"],
            "verdict": item["triage"]["verdict"],
            "reason": item["triage"]["reason"],
        }
        for item in all_findings
        if item.get("triage")
    ]
    record = {
        "url": state["url"],
        "triage_enabled": bool(state.get("triage_enabled")),
        "model_name": model_name,
        "prompt_version": PROMPT_VERSION if state.get("triage_enabled") else None,
        "triage_results": triage_records,
        "findings": all_findings,
    }
    path.write_text(json.dumps(record, indent=2), encoding="utf-8")


def report_node(state: ScanState) -> dict:
    """Print a concise summary of scan findings."""
    if state.get("error"):
        print(f"[ERROR] {state['error']}")
        return {}

    if state.get("reasoning_summary"):
        print(f"\n[Agent Reasoning]\n{state['reasoning_summary']}")

    findings = state.get("findings", [])
    suppressed = state.get("suppressed_findings", [])
    print(f"\nScan complete for {state['url']} — {len(findings)} finding(s):")
    for f in findings:
        triage_info = ""
        if f.triage:
            triage_info = f" | Triage: {f.triage['verdict']} ({f.triage['adjusted_severity']})"
        print(f"  - [{f.severity.upper()} | {f.confidence}{triage_info}] {f.id}: {f.description}")
        print(f"    Location: {f.location}")
        print(f"    Evidence: {f.evidence}")

    if suppressed:
        print(f"\nSuppressed as false positive ({len(suppressed)}):")
        for item in suppressed:
            t = item.get("triage") or {}
            print(f"  - {item['id']}: {item['description']} (Reason: {t.get('reason', '')})")
    print()

    if state.get("triage_enabled"):
        _write_audit_log(state)
    return {}


def build_scan_graph():
    """Compile and return the Phase 1 LangGraph StateGraph."""
    builder = StateGraph(ScanState)
    builder.add_node("collect", collect_node)
    builder.add_node("analyze", analyze_node)
    builder.add_node("reason", reason_node)
    builder.add_node("backend", backend_node)
    builder.add_node("browser_agent", browser_agent_node)
    builder.add_node("triage", triage_node)
    builder.add_node("report", report_node)

    builder.add_edge(START, "collect")
    builder.add_edge("collect", "analyze")
    builder.add_edge("analyze", "reason")
    builder.add_edge("reason", "backend")
    builder.add_edge("backend", "browser_agent")
    builder.add_edge("browser_agent", "triage")
    builder.add_edge("triage", "report")
    builder.add_edge("report", END)
    return builder.compile()


scan_graph = build_scan_graph()
