You are working in the Secure Ops repo, a Python CLI security scanner. Read these files before making changes: main.py, tools/frontend/collector.py, tools/frontend/analyzers.py, tools/frontend/models.py, and core/scope.py if it exists.

GOAL
Create llm.py at the project root. It is a target router: given a URL, it decides whether to scan it as a frontend or a backend, then calls the matching scanner. Classification is rule-based for now. Do not add any LLM calls. Browser automation comes later.

STEP 1: Create llm.py
- Define TargetType = Literal["frontend", "backend"].
- Define a dataclass ScanResult with: target_type, url, findings (list[Finding], default empty), and notes (list[str], default empty).
- Define API_PATH_HINTS = ("/api", "/v1", "/v2", "/graphql", "/rest").
- Implement classify_target(url, timeout=10) -> TargetType:
  1. If the URL path contains any API_PATH_HINTS (case-insensitive), return "backend".
  2. Otherwise send a GET request with urllib using User-Agent "SecureOps-CLI/1.0". If the Content-Type header contains "application/json", return "backend".
  3. On any exception, or for any other response, return "frontend".
- Implement _scan_frontend(url): call collect_frontend_data(url), then run_all_analyzers(data), and return a ScanResult.
- Implement _scan_backend(url): import run_blackbox from tools.backend.blackbox. If the import fails, return a ScanResult with a note saying the backend scanner is not installed. Otherwise call run_blackbox(url) and return a ScanResult.
- Implement scan_target(url, target_type=None) -> ScanResult:
  1. Call assert_in_scope(url) from core.scope before any request is sent. If core/scope.py does not exist yet, stop and ask me. Do not skip the scope check.
  2. Use target_type if given. Otherwise call classify_target(url).
  3. Dispatch to _scan_frontend or _scan_backend.

STEP 2: Update main.py
- After the URL prompt, ask: "Type (frontend / backend / auto) [auto]: ".
- Map "auto" to None, and "frontend" or "backend" to the matching value. Reject anything else with a message and ask again.
- Call scan_target(url, target_type).
- Print "Scanned as <target_type>: <url> (<n> finding(s))". Print each note on its own indented line.
- Keep the existing report output and the exit, quit, and good bye handling unchanged.

STEP 3: Tests in tests/test_llm_router.py
Do not make network calls. Use monkeypatch to replace urllib.request.urlopen and the scanner functions. Cover:
- /api/users classifies as backend without any network call
- a JSON Content-Type response classifies as backend
- an HTML response classifies as frontend
- a network exception classifies as frontend
- an explicit target_type skips classification entirely
- a missing tools/backend/blackbox.py returns a note, not a crash
- assert_in_scope is called before any scanner runs (check call order)

ACCEPTANCE CRITERIA
- pytest tests/test_llm_router.py -v passes with no network access.
- The existing frontend scan on https://app-saturation-radar.onrender.com still produces the same findings when the type is set to frontend.
- Choosing backend with no backend scanner installed prints the note and does not crash.

Work in small steps. Run the tests after each step and show me the output before continuing. If anything conflicts with the existing code, stop and ask me instead of guessing.