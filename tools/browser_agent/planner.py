"""Rule-based planner for the Phase 3 Browser Agent."""

from __future__ import annotations

from urllib.parse import urljoin

from tools.browser_agent.models import AgentAction, AgentMemory, TestAccount
from tools.frontend.models import CrawlData, Finding

DEFAULT_ADMIN_PATHS = [
    "/admin",
    "/admin/dashboard",
    "/api/admin",
    "/api/admin/users",
    "/dashboard/admin",
]


class RuleBasedPlanner:
    """Generates an ordered list of non-redundant security actions."""

    def plan(
        self,
        url: str,
        crawl_data: CrawlData | None = None,
        findings: list[Finding] | None = None,
        accounts: list[TestAccount] | None = None,
        memory: AgentMemory | None = None,
    ) -> list[AgentAction]:
        """Build the action plan from Phase 1/2 outputs and available test accounts."""
        mem = memory or AgentMemory()
        accts = accounts or []
        actions: list[AgentAction] = []

        # 1. Runtime secret scan on the target page & network responses
        secret_id = f"runtime_secret_scan:{url}"
        if not mem.is_completed(secret_id):
            actions.append(
                AgentAction(
                    action_id=secret_id,
                    action_type="runtime_secret_scan",
                    target=url,
                    requires_approval=False,
                )
            )

        # 2. Login as Account A (requires user confirmation)
        login_url = self._find_login_url(url, crawl_data)
        if accts:
            acct_a = accts[0]
            login_a_id = f"login:{acct_a.label}:{login_url}"
            if not mem.is_completed(login_a_id):
                actions.append(
                    AgentAction(
                        action_id=login_a_id,
                        action_type="login",
                        target=login_url,
                        requires_approval=True,
                        params={"account_label": acct_a.label},
                    )
                )

        # 3. Admin route checks as low-privilege user
        admin_id = f"admin_route_check:{url}"
        if not mem.is_completed(admin_id):
            admin_targets = [urljoin(url.rstrip("/") + "/", p.lstrip("/")) for p in DEFAULT_ADMIN_PATHS]
            actions.append(
                AgentAction(
                    action_id=admin_id,
                    action_type="admin_route_check",
                    target=url,
                    requires_approval=False,
                    params={"admin_urls": admin_targets},
                )
            )

        # 4. Two-account IDOR check if at least two accounts are available
        if len(accts) >= 2:
            acct_b = accts[1]
            login_b_id = f"login:{acct_b.label}:{login_url}"
            if not mem.is_completed(login_b_id):
                actions.append(
                    AgentAction(
                        action_id=login_b_id,
                        action_type="login",
                        target=login_url,
                        requires_approval=True,
                        params={"account_label": acct_b.label},
                    )
                )

            idor_id = f"idor_check:{url}"
            if not mem.is_completed(idor_id):
                candidate_urls = self._extract_resource_urls(url, crawl_data, findings)
                actions.append(
                    AgentAction(
                        action_id=idor_id,
                        action_type="idor_check",
                        target=url,
                        requires_approval=False,
                        params={
                            "account_a": accts[0].label,
                            "account_b": acct_b.label,
                            "candidate_urls": candidate_urls,
                        },
                    )
                )

        # 5. Session invalidation check if we have at least one account
        if accts:
            session_id = f"session_check:{url}"
            if not mem.is_completed(session_id):
                actions.append(
                    AgentAction(
                        action_id=session_id,
                        action_type="session_check",
                        target=url,
                        requires_approval=False,
                        params={"account_label": accts[0].label},
                    )
                )

        return actions

    @staticmethod
    def _find_login_url(base_url: str, crawl_data: CrawlData | None) -> str:
        if crawl_data:
            for form in crawl_data.forms:
                action = str(form.get("action") or "")
                if "login" in action.lower() or "signin" in action.lower():
                    return urljoin(base_url, action)
        return urljoin(base_url.rstrip("/") + "/", "login")

    @staticmethod
    def _extract_resource_urls(
        base_url: str,
        crawl_data: CrawlData | None,
        findings: list[Finding] | None,
    ) -> list[str]:
        urls: list[str] = []
        if crawl_data:
            for r in crawl_data.resource_urls:
                if any(tok in r.lower() for tok in ("/api/", "/orders", "/users", "/profile", "/account")):
                    urls.append(r)
        if findings:
            for f in findings:
                if f.location.startswith("http") and f.location not in urls:
                    urls.append(f.location)
        if not urls:
            urls.append(base_url)
        return urls
