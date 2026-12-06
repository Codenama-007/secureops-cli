# Secure Ops: Phase-Wise Build Plan (CLI Version)

## 1. Overview

Secure Ops is a security assessment tool that checks web applications for common vulnerabilities. It is built in four phases. Each phase produces a working tool before the next one starts.

The first version runs from the command line. Once the engine is proven, the same engine is connected to the web-based project later.

Assumptions used in this plan:
- Project is a fresh repository. The reference repo (SecureScan AI) is used for ideas only, since it has no license.
- Language is Python.
- Frontend checks use Selenium. The browser agent uses Playwright.

## 2. Guiding Principles

- **Authorized targets only.** Every scan requires a scope file and an authorization confirmation.
- **Detect, don't exploit.** Probes are non-destructive. No data is changed or extracted beyond proof of exposure.
- **Evidence over guesses.** A finding must include the evidence that produced it. Missing headers alone are "potential" issues, not confirmed ones.
- **Shared output format.** Every module writes the same `Finding` object, so one report and one audit log cover everything.
- **Engine first, interface second.** Scanning logic lives in `core/`. The CLI is a thin wrapper, so the web version can reuse the engine unchanged.
- **Secrets are redacted.** Reports show partial values only, such as `AKIA****XYZ`.

## 3. Repository Layout

```
secure-ops/
├── core/
│   ├── models.py          # Finding, Scan, Target schemas
│   ├── scope.py           # scope.yaml checks and authorization
│   ├── ratelimit.py       # request throttling
│   ├── redact.py          # secret masking
│   ├── audit.py           # JSON audit log
│   └── engine.py          # runs modules in order and collects findings
├── modules/
│   ├── frontend/          # Phase 1 (Selenium)
│   ├── backend/           # Phase 2 (httpx + optional white-box tools)
│   └── browser_agent/     # Phase 3 (Playwright)
├── guardrails/            # Phase 4 policy rules and checks
├── evaluation/            # Phase 4 benchmarks and regression tests
├── cli/
│   └── main.py            # secops init / scan / report commands
├── reports/               # HTML, JSON, and Markdown renderers
├── samples/               # intentionally vulnerable test apps
├── tests/
└── scope.yaml             # created by `secops init`
```

## 4. Shared Data Model

Every finding uses this structure:

- `id`: unique identifier
- `module`: frontend, backend, or browser_agent
- `category`: mapped to OWASP Top 10
- `severity`: critical, high, medium, low, or info
- `confidence`: confirmed, likely, or potential
- `location`: URL, file path, or endpoint
- `evidence`: redacted proof of the issue
- `description`: what the issue is
- `remediation`: how to fix it
- `references`: links to OWASP or CWE

The confidence field matters. It separates "header missing" (potential) from "other user's data returned" (confirmed).

## 5. Phase 1: Frontend Scanner (Selenium)

**Goal:** `secops scan https://target` produces a frontend report.

**Scope of checks:**
- Security headers: CSP, X-Frame-Options or frame-ancestors (clickjacking), HSTS, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
- Cookies: Secure, HttpOnly, and SameSite attributes
- CSRF signals: token presence in state-changing forms
- Third-party scripts: missing Subresource Integrity (SRI) attributes
- Mixed content and outdated libraries (for example, old jQuery)
- Client-side XSS sinks: `innerHTML`, `eval`, `document.write`, unsafe `postMessage` handlers
- Client-side storage: tokens or PII in `localStorage` or `sessionStorage`
- Source maps exposed in production
- Secrets in loaded JavaScript bundles and inline scripts
- Client-only access control: route guards with no server check

**Work items:**
1. Set up Selenium with headless Chrome and a clean browser profile per scan.
2. Build the collector: page HTML, response headers, cookies, loaded scripts, and network requests.
3. Write one analyzer per check group, each returning `Finding` objects.
4. Add technology fingerprinting to guide later phases.
5. Output the crawl data as JSON so Phase 2 and Phase 3 can reuse it.

**Exit criteria:** runs on a sample site, produces valid findings, and passes unit tests for each analyzer.

## 6. Phase 2: Backend Scanner

**Goal:** test server-side behavior of the endpoints found in Phase 1.

**Two modes:**

- **Black-box (default).** Uses `httpx` to send controlled requests to discovered endpoints.
  - Input validation: malformed and boundary values, checking how the server responds
  - Error handling: triggers errors and checks for stack traces or debug output
  - SQL injection: safe quote and boolean tests only, no data extraction
  - Path traversal: `../` variants, checking whether the response content changes
  - Command injection: a harmless unique marker, never a destructive command
  - Broken auth signals: endpoints that respond without a session
- **White-box (optional, when source is available).** Runs existing tools and normalizes their output.
  - Semgrep with OWASP rules for injection, deserialization, and path issues
  - Bandit for Python code
  - Gitleaks or TruffleHog for hardcoded secrets, including git history
  - OSV-Scanner or pip-audit for unsafe dependencies
  - Config checks for database URLs and passwords in `.env` and Docker files

**Work items:**
1. Read Phase 1 output to build the endpoint list.
2. Build the HTTP client with rate limiting and the scope check on every request.
3. Implement black-box probes one category at a time, each with its own tests.
4. Wrap white-box tools and map their results to `Finding`.
5. Add a `--source <path>` flag that enables white-box mode.

**Exit criteria:** detects the planted issues in the sample app, and no probe changes data on the target.

## 7. Phase 3: Browser Agent (Playwright)

**Goal:** test authentication and authorization the way a person would, with the agent choosing the next step.

**Capabilities:**
- Sign up and log in with test accounts supplied by the user
- Capture sessions and check whether they work from a fresh browser context
- **IDOR and authorization:** log in as Account A, record its resource URLs and API IDs, then log in as Account B and attempt to access A's resources
- **Admin routes:** request known admin paths and admin APIs as a low-privilege user, and flag any response that returns data or allows action
- **Session checks:** logout invalidation, token expiry, session reuse after logout
- **Runtime secret search:** scans DOM, network responses, and bundles, the way Inspect Element is searched manually

**Agent design:**
- **Planner (rule-based first):** uses Phase 1 and Phase 2 findings to choose checks. Example: a flagged `/api/orders/:id` triggers a two-account IDOR test.
- **Confirmation gates:** pauses before any login, sign-up, or form submission, and asks the user to approve.
- **Memory:** records what has been tested so the agent does not repeat work.
- **Optional LLM planning:** added only after the rule-based planner is tested. The LLM proposes the next step, and the rules decide whether it is allowed.

**Exit criteria:** on the sample app, finds the planted IDOR and admin-route issues, and asks for approval before every login.

## 8. Phase 4: Guardrails, Evaluation, and Testing

**Goal:** prove the tool works, and prove it cannot be misused.

**4a. Guardrails (policy enforcement in code, not just documentation):**
- Scope enforcement: every request, including redirects and subdomains, is checked against `scope.yaml`
- Authorization gate: scans refuse to start without a confirmed authorization
- Rate limits: per-host limits configurable in `scope.yaml`
- Destructive action block: POST, PUT, and DELETE are blocked unless explicitly allowed for a test account
- Credential handling: test credentials are read from environment variables, never stored in reports
- Audit trail: every scan records who ran it, what was scanned, what was sent, and when
- SSRF protection: refuse private IP ranges unless the scope file allows them

**4b. Evaluation:**
- Benchmark against OWASP Juice Shop, DVWA, WebGoat, and crAPI
- Measure detection rate and false-positive rate per category
- Maintain a ground-truth file listing the known vulnerabilities for each sample app
- Track results over time so regressions are visible
- Review the top false positives manually and tune the rules

**4c. Testing:**
- Unit tests for every analyzer and probe
- Integration tests that run each phase end to end against samples
- Safety tests that confirm guardrails block out-of-scope targets and destructive requests
- Tests that run in CI on every change

**Exit criteria:** the benchmark meets the target thresholds set in `evaluation/targets.yaml`, all safety tests pass, and no out-of-scope request is ever sent in the test suite.

## 9. CLI Commands

```
secops init                      # create scope.yaml and record authorization
secops scan <url>                # Phase 1 frontend scan
secops scan <url> --backend      # Phase 2 backend scan
secops scan <url> --agent        # Phase 3 browser agent (asks for approval)
secops scan <url> --full         # all phases
secops report <scan-id>          # render HTML, JSON, or Markdown report
secops eval                      # run Phase 4 benchmark
```

Exit codes: 0 when no findings meet the severity threshold, 1 when they do, 2 for errors. This allows CI use.

## 10. Milestones

| Milestone | Phase | Deliverable |
|---|---|---|
| M1 | Setup | Repo, `Finding` model, scope check, audit log |
| M2 | 1 | Frontend scan on the sample site, HTML report |
| M3 | 2 | Black-box backend probes detect planted issues |
| M4 | 2 | White-box mode wrapped and normalized |
| M5 | 3 | Browser agent finds planted IDOR and admin issues |
| M6 | 4 | Guardrails enforced, safety tests passing |
| M7 | 4 | Benchmark results meet target thresholds |
| M8 | Later | Engine packaged for the web project |

## 11. Out of Scope for This Version

- Web dashboard, user accounts, and database (added when the engine is integrated)
- Scheduled or recurring scans
- Automated exploitation or data extraction
- Testing systems without written authorization

## 12. Next Step

Start with M1: create the repository, define the `Finding` model, and implement the scope check and audit log. These are needed by every later phase.