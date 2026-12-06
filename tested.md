# Passed Tests

## Phase 1: Frontend Scanner (`tests/test_frontend_analyzers.py`)

- `test_run_all_analyzers_detects_all_categories` — **Not yet run in `venv`** (requires `selenium` to be installed: `venv\Scripts\pip install selenium langgraph pydantic pytest`)
  - Covers all 10 frontend check groups:
    - Security headers (`FE-HDR-*`)
    - Cookies (`FE-COOKIE-*`)
    - CSRF signals (`FE-CSRF-*`)
    - Third-party SRI (`FE-SRI-*`)
    - Mixed content (`FE-MIXED-*`) & outdated libraries (`FE-LIB-*`)
    - Client-side XSS sinks (`FE-XSS-*`)
    - Client-side storage (`FE-STOR-*`)
    - Source maps (`FE-MAP-*`)
    - JS secrets (`FE-SEC-*`)
    - Client-only access control (`FE-AUTHZ-*`)

## Phase 2: Backend Scanner (`tests/test_backend.py`)

Executed via:
```powershell
venv\Scripts\python.exe -c "import tempfile; from pathlib import Path; from tests.test_backend import test_blackbox_probes_detect_all_categories, test_whitebox_config_checks; test_blackbox_probes_detect_all_categories(); test_whitebox_config_checks(Path(tempfile.mkdtemp())); print('PHASE2_TESTS_PASSED')"
```

- `test_blackbox_probes_detect_all_categories` — **PASSED**
  - Verified all 6 black-box probe categories using `httpx.MockTransport`:
    - Input validation (`BE-VAL-*`)
    - Error handling (`BE-ERR-*`)
    - SQL injection (`BE-SQLI-*`)
    - Path traversal (`BE-PATH-*`)
    - Command injection (`BE-CMDI-*`)
    - Broken auth signals (`BE-AUTH-*`)
- `test_whitebox_config_checks` — **PASSED**
  - Verified `.env` secret detection (`BE-CFG-001`) and secret redaction.
