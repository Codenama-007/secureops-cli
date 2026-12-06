"""Playwright Browser Agent runner with confirmation gates and memory."""

from __future__ import annotations

import os
from typing import Any, Callable

from tools.browser_agent.checks import (
    check_admin_routes,
    check_idor,
    check_session_invalidation,
    scan_runtime_secrets,
)
from tools.browser_agent.models import AgentAction, AgentMemory, TestAccount
from tools.browser_agent.planner import RuleBasedPlanner
from tools.frontend.models import CrawlData, Finding

ApprovalCallback = Callable[[AgentAction], bool]


def default_approval_callback(action: AgentAction) -> bool:
    """Prompt the user in the terminal before performing sensitive actions."""
    reply = input(
        f"[APPROVAL REQUIRED] Allow {action.action_type} on {action.target} "
        f"(params={action.params})? [y/N]: "
    ).strip().lower()
    return reply in {"y", "yes"}


def load_accounts_from_env() -> list[TestAccount]:
    """Load optional test accounts from environment variables."""
    accounts: list[TestAccount] = []
    for label, u_var, p_var in [
        ("account_a", "SECOPS_USER_A", "SECOPS_PASS_A"),
        ("account_b", "SECOPS_USER_B", "SECOPS_PASS_B"),
    ]:
        username = os.getenv(u_var)
        password = os.getenv(p_var)
        if username and password:
            accounts.append(TestAccount(label=label, username=username, password=password))
    return accounts


class BrowserAgent:
    """Executes planned Playwright browser checks with confirmation gates."""

    def __init__(
        self,
        planner: RuleBasedPlanner | None = None,
        approval_callback: ApprovalCallback | None = None,
        memory: AgentMemory | None = None,
    ) -> None:
        self.planner = planner or RuleBasedPlanner()
        self.approval_callback = approval_callback or default_approval_callback
        self.memory = memory or AgentMemory()

    def run(
        self,
        url: str,
        crawl_data: CrawlData | None = None,
        findings: list[Finding] | None = None,
        accounts: list[TestAccount] | None = None,
    ) -> list[Finding]:
        """Run the browser agent against the target URL and return findings."""
        from playwright.sync_api import sync_playwright

        acct_list = accounts if accounts is not None else load_accounts_from_env()
        acct_map = {a.label: a for a in acct_list}
        actions = self.planner.plan(
            url=url,
            crawl_data=crawl_data,
            findings=findings,
            accounts=acct_list,
            memory=self.memory,
        )

        collected_findings: list[Finding] = []
        contexts: dict[str, Any] = {}

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            default_ctx = browser.new_context()
            try:
                for action in actions:
                    if self.memory.is_completed(action.action_id):
                        continue
                    if action.requires_approval and not self.approval_callback(action):
                        self.memory.mark_completed(action.action_id)
                        continue

                    if action.action_type == "runtime_secret_scan":
                        collected_findings.extend(self._run_secret_scan(default_ctx, action.target))
                    elif action.action_type == "login":
                        label = action.params.get("account_label", "")
                        acct = acct_map.get(label)
                        if acct:
                            ctx = browser.new_context()
                            if self._perform_login(ctx, action.target, acct):
                                contexts[label] = ctx
                                self.memory.captured_sessions[label] = ctx.cookies()
                            else:
                                ctx.close()
                    elif action.action_type == "admin_route_check":
                        ctx = contexts.get("account_a") or default_ctx
                        collected_findings.extend(
                            check_admin_routes(ctx, action.params.get("admin_urls", []))
                        )
                    elif action.action_type == "idor_check":
                        ctx_b = contexts.get("account_b")
                        resources = self.memory.account_a_resources or action.params.get("candidate_urls", [])
                        if ctx_b and resources:
                            collected_findings.extend(check_idor(ctx_b, resources))
                    elif action.action_type == "session_check":
                        label = action.params.get("account_label", "account_a")
                        cookies = self.memory.captured_sessions.get(label, [])
                        collected_findings.extend(
                            check_session_invalidation(browser, action.target, cookies)
                        )

                    self.memory.mark_completed(action.action_id)
            finally:
                for ctx in contexts.values():
                    ctx.close()
                default_ctx.close()
                browser.close()

        return collected_findings

    @staticmethod
    def _run_secret_scan(context: Any, url: str) -> list[Finding]:
        page = context.new_page()
        network_bodies: list[str] = []

        def _on_response(resp: Any) -> None:
            try:
                ctype = resp.headers.get("content-type", "")
                if any(t in ctype for t in ("javascript", "json", "text")):
                    network_bodies.append(resp.text())
            except Exception:
                pass

        page.on("response", _on_response)
        try:
            page.goto(url, wait_until="domcontentloaded", timeout=15000)
            dom_text = page.content()
        except Exception:
            dom_text = ""
        finally:
            page.close()

        return scan_runtime_secrets(url, dom_text, network_bodies)

    @staticmethod
    def _perform_login(context: Any, login_url: str, account: TestAccount) -> bool:
        page = context.new_page()
        try:
            page.goto(login_url, wait_until="domcontentloaded", timeout=15000)
            user_input = page.locator("input[type='email'], input[name*='user'], input[name*='email'], input[type='text']").first
            pass_input = page.locator("input[type='password']").first
            if user_input.count() == 0 or pass_input.count() == 0:
                return False
            user_input.fill(account.username)
            pass_input.fill(account.password)
            submit = page.locator("button[type='submit'], input[type='submit']").first
            if submit.count() > 0:
                submit.click()
            else:
                pass_input.press("Enter")
            page.wait_for_load_state("domcontentloaded", timeout=10000)
            return True
        except Exception:
            return False
        finally:
            page.close()


def run_browser_agent(
    url: str,
    crawl_data: CrawlData | None = None,
    findings: list[Finding] | None = None,
    accounts: list[TestAccount] | None = None,
    approval_callback: ApprovalCallback | None = None,
) -> list[Finding]:
    """Convenience wrapper to run the Phase 3 Browser Agent."""
    agent = BrowserAgent(approval_callback=approval_callback)
    return agent.run(url=url, crawl_data=crawl_data, findings=findings, accounts=accounts)
