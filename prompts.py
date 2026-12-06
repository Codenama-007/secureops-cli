"""Centralized prompts and payload builders for Secure Ops LLM tasks."""

from __future__ import annotations

import json

from tools.frontend.models import Finding

PROMPT_VERSION = "1.0"

SYSTEM_PROMPT = """You are a security triage assistant reviewing a single static/dynamic finding.
Rules:
1. Judge ONLY from the provided code snippet (`context`). If the snippet is insufficient to decide, return verdict "needs_review".
2. Copy the supporting text from `context` EXACTLY into `evidence_quote` (must be a verbatim substring of `context`).
3. Do NOT invent code, URLs, or details not present in the payload.
4. Respond with JSON ONLY, matching this schema:
{
  "finding_id": "<string>",
  "verdict": "true_positive" | "false_positive" | "needs_review",
  "adjusted_severity": "critical" | "high" | "medium" | "low" | "info",
  "reason": "<string, max 400 chars>",
  "evidence_quote": "<exact substring of context, max 200 chars>",
  "priority": <int >= 1>
}"""

REASONING_SYSTEM_PROMPT = (
    "You are a security assessment planner. "
    "Briefly summarize the risk profile and recommend next checks in 2-3 sentences."
)

TOOL_AGENT_SYSTEM_PROMPT = (
    "You are a security assessment agent. "
    "Select and invoke all tools relevant to the assigned scan task: "
    "use backend_blackbox_tool for backend/API URLs or server-side HTTP endpoint probing (endpoints is optional), "
    "frontend_scan_tool for web pages/SPAs and client-side checks, "
    "backend_whitebox_tool when a local source_path is provided, "
    "and browser_agent_tool for auth, IDOR, admin-route, session, and runtime secret checks."
)


def build_payload(finding: Finding) -> str:
    """Build a minimal, redacted JSON payload for triage."""
    payload = {
        "finding_id": finding.id,
        "category": finding.category,
        "description": finding.description,
        "context": finding.context,
    }
    return json.dumps(payload)
