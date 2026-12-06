"""Interactive CLI entry point for Secure Ops."""

from __future__ import annotations

import argparse
import re

from nodes import scan_graph
from llm import OllamaProvider, TriageClient, run_tool_agent

EXIT_COMMANDS = {"good bye", "exit", "quit"}
_URL_RE = re.compile(r"https?://\S+")


def extract_url(user_input: str) -> str | None:
    """Extract a target URL from natural-language or plain CLI input."""
    match = _URL_RE.search(user_input)
    if match:
        return match.group(0).rstrip(".,);]")
    for token in user_input.split():
        if token.startswith("--"):
            continue
        if "." in token or token.startswith("localhost"):
            return token.rstrip(".,);]")
    return None


def init_triage_client(triage_requested: bool) -> tuple[bool, TriageClient | None]:
    """Initialize TriageClient with local Ollama (llama3.2:3b) if --triage is set."""
    if not triage_requested:
        return False, None
    provider = OllamaProvider(model="llama3.2:3b")
    client = TriageClient(provider)
    print(f"[INFO] LLM triage enabled using local Ollama model: {client.model_name}")
    return True, client


def main() -> None:
    """Run an interactive loop that scans URLs until the user exits."""
    parser = argparse.ArgumentParser(description="Secure Ops CLI")
    parser.add_argument("--triage", action="store_true", help="Enable optional LLM triage")
    parser.add_argument("--agent", action="store_true", help="Let ChatOllama select and invoke tools")
    parser.add_argument("--browser-agent", action="store_true", help="Run Phase 3 Playwright Browser Agent")
    args = parser.parse_args()

    triage_enabled, triage_client = init_triage_client(args.triage)

    while True:
        user_input = input("Enter URL to scan (or 'good bye', 'exit', 'quit'): ").strip()
        if user_input.lower() in EXIT_COMMANDS:
            print("Goodbye!")
            break
        if not user_input:
            continue

        parts = user_input.split()
        url = extract_url(user_input)
        if not url:
            print("[WARN] No valid URL found in input. Please include a URL (e.g. https://example.com).")
            continue
        source_path = None
        if "--source" in parts:
            idx = parts.index("--source")
            if idx + 1 < len(parts):
                source_path = parts[idx + 1]

        if args.agent:
            task = f"Scan target URL: {url}" + (f" with source_path: {source_path}" if source_path else "")
            results = run_tool_agent(task)
            print(f"[Agent] Executed {len(results)} tool(s).")
            for item in results:
                print(f" - {item['tool']}: {len(item['output'])} finding(s)")
            continue

        scan_graph.invoke({
            "url": url,
            "source_path": source_path,
            "crawl_data": None,
            "findings": [],
            "suppressed_findings": [],
            "triage_enabled": triage_enabled,
            "triage_client": triage_client,
            "browser_agent_enabled": args.browser_agent,
            "reasoning_summary": None,
            "error": None,
        })


if __name__ == "__main__":
    main()
