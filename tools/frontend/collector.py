"""Selenium headless Chrome collector for Phase 1 frontend scanning."""

from __future__ import annotations
import tempfile
from urllib.parse import urljoin
import urllib.request
from selenium import webdriver
from selenium.webdriver.chrome.options import Options

from tools.frontend.models import CrawlData


def _fetch_headers(url: str, timeout: int = 10) -> tuple[int | None, dict[str, str]]:
    """Fetch HTTP status code and response headers for the target URL."""
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "SecureOps-CLI/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}
    except Exception:
        return None, {}


def collect_frontend_data(url: str, timeout: int = 15) -> CrawlData:
    """Load `url` in a clean headless Chrome profile and collect frontend artifacts."""
    status_code, headers = _fetch_headers(url, timeout=timeout)

    with tempfile.TemporaryDirectory(prefix="secops_chrome_") as profile_dir:
        options = Options()
        options.add_argument("--headless=new")
        options.add_argument("--no-sandbox")
        options.add_argument("--disable-dev-shm-usage")
        options.add_argument(f"--user-data-dir={profile_dir}")

        driver = webdriver.Chrome(options=options)
        driver.set_page_load_timeout(timeout)
        try:
            driver.get(url)
            final_url = driver.current_url
            html = driver.page_source or ""
            cookies = driver.get_cookies() or []

            dom_data = driver.execute_script(
                """
                const externalScripts = Array.from(document.querySelectorAll('script[src]')).map(s => ({
                    src: s.getAttribute('src') || '',
                    integrity: s.getAttribute('integrity') || '',
                    crossorigin: s.getAttribute('crossorigin') || ''
                }));
                const inlineScripts = Array.from(document.querySelectorAll('script:not([src])'))
                    .map(s => s.textContent || '')
                    .filter(t => t.trim().length > 0);
                const forms = Array.from(document.querySelectorAll('form')).map(f => ({
                    action: f.getAttribute('action') || '',
                    method: (f.getAttribute('method') || 'GET').toUpperCase(),
                    inputs: Array.from(f.querySelectorAll('input')).map(i => ({
                        name: i.getAttribute('name') || '',
                        type: (i.getAttribute('type') || 'text').toLowerCase()
                    }))
                }));
                const resourceUrls = [
                    ...Array.from(document.querySelectorAll('script[src]')).map(e => e.src),
                    ...Array.from(document.querySelectorAll('link[href]')).map(e => e.href),
                    ...Array.from(document.querySelectorAll('img[src]')).map(e => e.src),
                    ...Array.from(document.querySelectorAll('iframe[src]')).map(e => e.src)
                ].filter(Boolean);
                const localStorageData = {};
                for (let i = 0; i < localStorage.length; i++) {
                    const k = localStorage.key(i);
                    localStorageData[k] = localStorage.getItem(k);
                }
                const sessionStorageData = {};
                for (let i = 0; i < sessionStorage.length; i++) {
                    const k = sessionStorage.key(i);
                    sessionStorageData[k] = sessionStorage.getItem(k);
                }
                return {
                    externalScripts,
                    inlineScripts,
                    forms,
                    resourceUrls,
                    localStorageData,
                    sessionStorageData
                };
                """
            )
        finally:
            driver.quit()

    source_maps: list[str] = []
    for script in dom_data.get("externalScripts", []):
        src = script.get("src", "")
        if src.endswith(".js"):
            source_maps.append(urljoin(final_url, src + ".map"))

    return CrawlData(
        url=url,
        final_url=final_url,
        status_code=status_code,
        html=html,
        headers=headers,
        cookies=cookies,
        external_scripts=dom_data.get("externalScripts", []),
        inline_scripts=dom_data.get("inlineScripts", []),
        forms=dom_data.get("forms", []),
        local_storage=dom_data.get("localStorageData", {}),
        session_storage=dom_data.get("sessionStorageData", {}),
        resource_urls=dom_data.get("resourceUrls", []),
        source_maps=source_maps,
    )
