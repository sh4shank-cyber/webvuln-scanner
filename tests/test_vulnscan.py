"""
test_vulnscan.py — End-to-end detection tests.

Spins up the deliberately vulnerable Flask test app on a background thread
and runs each scanner module against it directly (no subprocess/CLI), then
asserts the expected vulnerability categories are found and that a clean
endpoint does NOT produce false positives.

Run with:
    pytest tests/
"""

import os
import sys
import time
import threading

import pytest
import requests
from bs4 import BeautifulSoup

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from scanner.findings import FindingsCollector  # noqa: E402
from scanner.sqli import SQLiScanner  # noqa: E402
from scanner.xss import XSSScanner  # noqa: E402
from scanner.auth import AuthScanner  # noqa: E402

sys.path.insert(0, os.path.dirname(__file__))
from vulnerable_test_app import app, init_db  # noqa: E402

HOST, PORT = "127.0.0.1", 5099
BASE_URL = f"http://{HOST}:{PORT}"


@pytest.fixture(scope="module", autouse=True)
def live_server():
    init_db()
    thread = threading.Thread(
        target=lambda: app.run(host=HOST, port=PORT, debug=False, use_reloader=False),
        daemon=True,
    )
    thread.start()
    for _ in range(20):
        try:
            requests.get(BASE_URL, timeout=1)
            break
        except requests.RequestException:
            time.sleep(0.25)
    yield


@pytest.fixture
def collector():
    return FindingsCollector()


@pytest.fixture
def session():
    return requests.Session()


def test_sqli_detected_on_search_endpoint(session, collector):
    scanner = SQLiScanner(session, collector, delay=0.02)
    scanner.scan_url_params(f"{BASE_URL}/search?q=test")
    categories = [f.category for f in collector.all()]
    assert "SQL Injection" in categories


def test_xss_detected_on_greet_endpoint(session, collector):
    scanner = XSSScanner(session, collector, delay=0.02)
    scanner.scan_url_params(f"{BASE_URL}/greet?name=World")
    categories = [f.category for f in collector.all()]
    assert "Reflected XSS" in categories


def test_no_false_positive_on_clean_param(session, collector):
    # /search?q= is vulnerable, but a completely static page has no params to test
    scanner = SQLiScanner(session, collector, delay=0.02)
    scanner.scan_url_params(BASE_URL + "/")  # no query params at all
    assert len(collector) == 0


def test_broken_auth_checks_on_login_form(session, collector):
    resp = session.get(f"{BASE_URL}/login")
    soup = BeautifulSoup(resp.text, "html.parser")
    form = soup.find("form")

    scanner = AuthScanner(session, collector)
    scanner.scan_form(f"{BASE_URL}/login", form)

    categories_evidence = [(f.category, f.evidence) for f in collector.all()]
    assert any("plain HTTP" in ev for _, ev in categories_evidence)
    assert any("CSRF" in ev for _, ev in categories_evidence)
    assert any("enumeration" in f.description.lower() or "username" in ev.lower()
               for f, ev in zip(collector.all(), [e for _, e in categories_evidence]))


def test_findings_collector_deduplicates_identical_findings():
    from scanner.findings import Finding
    c = FindingsCollector()
    f1 = Finding(category="X", severity="high", url="http://a", evidence="same")
    f2 = Finding(category="X", severity="high", url="http://a", evidence="same")
    c.add(f1)
    c.add(f2)
    assert len(c) == 1


def test_findings_collector_keeps_distinct_findings_same_url():
    # regression test: two different broken-auth issues on the same login URL
    # with empty parameter/payload must NOT be collapsed into one finding
    from scanner.findings import Finding
    c = FindingsCollector()
    c.add(Finding(category="Broken Authentication", severity="high",
                   url="http://a/login", evidence="plaintext HTTP"))
    c.add(Finding(category="Broken Authentication", severity="medium",
                   url="http://a/login", evidence="missing CSRF token"))
    assert len(c) == 2
