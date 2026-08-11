"""
sqli.py — SQL injection detection.

Tests URL query parameters and HTML form fields with error-based and
boolean-based blind payloads. Time-based blind testing is opt-in (it adds
real latency to the target and is more intrusive).
"""

import re
import time
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from .payloads import (
    SQLI_ERROR_PAYLOADS,
    SQLI_BOOLEAN_PAYLOADS,
    SQLI_TIME_PAYLOADS,
    SQLI_TIME_DELAY_THRESHOLD_SEC,
    SQL_ERROR_SIGNATURES,
)
from .findings import Finding
from .forms import extract_form_fields, submit_form

_ERROR_RE = re.compile("|".join(SQL_ERROR_SIGNATURES), re.IGNORECASE)


class SQLiScanner:
    def __init__(self, session, collector, delay=0.3, timeout=10,
                 enable_time_based=False, logger=None):
        self.session = session
        self.collector = collector
        self.delay = delay
        self.timeout = timeout
        self.enable_time_based = enable_time_based
        self.logger = logger

    def _log(self, msg):
        if self.logger:
            self.logger.debug(msg)

    # ---- URL query parameters ----------------------------------------- #

    def scan_url_params(self, url: str):
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        if not params:
            return

        for param in params:
            self._test_param_error_based(url, parsed, params, param)
            self._test_param_boolean_based(url, parsed, params, param)
            if self.enable_time_based:
                self._test_param_time_based(url, parsed, params, param)

    def _build_url(self, parsed, params, param, value):
        new_params = {k: v[0] for k, v in params.items()}
        new_params[param] = value
        query = urlencode(new_params)
        return urlunparse(parsed._replace(query=query))

    def _test_param_error_based(self, url, parsed, params, param):
        for payload in SQLI_ERROR_PAYLOADS:
            test_url = self._build_url(parsed, params, param, payload)
            try:
                resp = self.session.get(test_url, timeout=self.timeout)
            except Exception as e:
                self._log(f"sqli error-based request failed: {e}")
                continue
            time.sleep(self.delay)
            match = _ERROR_RE.search(resp.text or "")
            if match:
                self.collector.add(Finding(
                    category="SQL Injection",
                    severity="critical",
                    url=url,
                    parameter=param,
                    payload=payload,
                    evidence=f"Database error signature matched: '{match.group(0)}'",
                    description="A database error was reflected in the response after "
                                 "injecting a SQL metacharacter, indicating unsanitised "
                                 "input reaching a SQL query (error-based SQLi).",
                ))
                return  # one confirmed hit per param is enough

    def _test_param_boolean_based(self, url, parsed, params, param):
        for true_payload, false_payload in SQLI_BOOLEAN_PAYLOADS:
            true_url = self._build_url(parsed, params, param, true_payload)
            false_url = self._build_url(parsed, params, param, false_payload)
            try:
                true_resp = self.session.get(true_url, timeout=self.timeout)
                time.sleep(self.delay)
                false_resp = self.session.get(false_url, timeout=self.timeout)
                time.sleep(self.delay)
            except Exception as e:
                self._log(f"sqli boolean-based request failed: {e}")
                continue

            if self._responses_differ_significantly(true_resp.text, false_resp.text):
                self.collector.add(Finding(
                    category="SQL Injection",
                    severity="high",
                    url=url,
                    parameter=param,
                    payload=f"{true_payload!r} vs {false_payload!r}",
                    evidence="Response content differs significantly between a "
                             "true-condition and false-condition SQL payload.",
                    description="Possible boolean-based blind SQL injection: the "
                                 "application behaves differently depending on the "
                                 "truthiness of injected SQL logic.",
                ))
                return

    def _test_param_time_based(self, url, parsed, params, param):
        for payload in SQLI_TIME_PAYLOADS:
            test_url = self._build_url(parsed, params, param, payload)
            start = time.time()
            try:
                self.session.get(test_url, timeout=self.timeout + 10)
            except Exception as e:
                self._log(f"sqli time-based request failed: {e}")
                continue
            elapsed = time.time() - start
            time.sleep(self.delay)
            if elapsed >= SQLI_TIME_DELAY_THRESHOLD_SEC:
                self.collector.add(Finding(
                    category="SQL Injection",
                    severity="high",
                    url=url,
                    parameter=param,
                    payload=payload,
                    evidence=f"Response delayed {elapsed:.1f}s after time-based payload.",
                    description="Possible time-based blind SQL injection: the response "
                                 "was significantly delayed, consistent with a database "
                                 "sleep function executing.",
                ))
                return

    @staticmethod
    def _responses_differ_significantly(text_a, text_b, threshold=0.15):
        len_a, len_b = len(text_a or ""), len(text_b or "")
        if max(len_a, len_b) == 0:
            return False
        diff = abs(len_a - len_b) / max(len_a, len_b)
        return diff >= threshold

    # ---- HTML forms ------------------------------------------------------ #

    def scan_form(self, page_url, form):
        action, method, fields = extract_form_fields(page_url, form)
        text_fields = [f for f in fields if f["type"] not in ("submit", "checkbox", "radio", "hidden", "file")]
        if not text_fields:
            return

        for target_field in text_fields:
            for payload in SQLI_ERROR_PAYLOADS:
                data = {f["name"]: (f["value"] or "test") for f in fields if f["name"]}
                data[target_field["name"]] = payload
                try:
                    resp = submit_form(self.session, action, method, data, timeout=self.timeout)
                except Exception as e:
                    self._log(f"sqli form request failed: {e}")
                    continue
                time.sleep(self.delay)
                match = _ERROR_RE.search(resp.text or "")
                if match:
                    self.collector.add(Finding(
                        category="SQL Injection",
                        severity="critical",
                        url=action,
                        parameter=target_field["name"],
                        payload=payload,
                        evidence=f"Database error signature matched: '{match.group(0)}'",
                        description=f"Form field '{target_field['name']}' on {page_url} "
                                     "reflects a database error when sent a SQL "
                                     "metacharacter (error-based SQLi).",
                    ))
                    break
