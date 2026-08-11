"""
auth.py — Broken authentication heuristics.

These are non-exploitative checks (no credential brute forcing): missing
security flags on session cookies, forms submitted over plaintext HTTP,
login forms lacking a CSRF token, and username-enumeration hints from
differing error messages.
"""

from urllib.parse import urlparse

from .payloads import LOGIN_FORM_FIELD_HINTS, WEAK_ENUMERATION_MARKERS
from .findings import Finding
from .forms import extract_form_fields, submit_form, has_csrf_token


class AuthScanner:
    def __init__(self, session, collector, timeout=10, logger=None):
        self.session = session
        self.collector = collector
        self.timeout = timeout
        self.logger = logger
        self._checked_cookies = False

    def _log(self, msg):
        if self.logger:
            self.logger.debug(msg)

    @staticmethod
    def _looks_like_login_form(fields):
        names = " ".join(f["name"].lower() for f in fields)
        has_password = any(f["type"] == "password" for f in fields)
        has_identifier = any(hint in names for hint in LOGIN_FORM_FIELD_HINTS)
        return has_password and has_identifier

    # ---- cookie security flags ------------------------------------------ #

    def check_session_cookies(self, url):
        """Inspect Set-Cookie headers seen so far for missing Secure/HttpOnly flags."""
        is_https = urlparse(url).scheme == "https"
        for cookie in self.session.cookies:
            flags_missing = []
            if not cookie.has_nonstandard_attr("HttpOnly") and not getattr(cookie, "_rest", {}).get("HttpOnly"):
                flags_missing.append("HttpOnly")
            if is_https and not cookie.secure:
                flags_missing.append("Secure")

            if flags_missing:
                self.collector.add(Finding(
                    category="Broken Authentication",
                    severity="medium",
                    url=url,
                    parameter=cookie.name,
                    evidence=f"Cookie '{cookie.name}' missing flag(s): {', '.join(flags_missing)}",
                    description="Session cookies without HttpOnly are readable by "
                                 "JavaScript (XSS-stealable); without Secure they can "
                                 "be sent over plaintext HTTP.",
                ))

    # ---- plaintext transport ------------------------------------------- #

    def check_plaintext_login(self, page_url, form_action, fields):
        if self._looks_like_login_form(fields) and urlparse(form_action).scheme == "http":
            self.collector.add(Finding(
                category="Broken Authentication",
                severity="high",
                url=page_url,
                evidence=f"Login form submits to {form_action} over plain HTTP.",
                description="Credentials submitted over unencrypted HTTP can be "
                             "intercepted in transit (network sniffing / MITM).",
            ))

    # ---- CSRF token presence -------------------------------------------- #

    def check_csrf_token(self, page_url, form_action, method, fields):
        if method == "post" and not has_csrf_token(fields):
            self.collector.add(Finding(
                category="Broken Authentication",
                severity="medium",
                url=page_url,
                evidence=f"POST form at {form_action} has no hidden CSRF-token-like field.",
                description="State-changing forms without an anti-CSRF token may be "
                             "vulnerable to cross-site request forgery.",
            ))

    # ---- username enumeration via differing error messages -------------- #

    def check_username_enumeration(self, page_url, form):
        action, method, fields = extract_form_fields(page_url, form)
        if not self._looks_like_login_form(fields):
            return

        user_field = next((f for f in fields if any(h in f["name"].lower() for h in ("user", "email", "login"))), None)
        pass_field = next((f for f in fields if f["type"] == "password"), None)
        if not user_field or not pass_field:
            return

        base_data = {f["name"]: (f["value"] or "") for f in fields if f["name"]}

        try:
            data1 = dict(base_data, **{user_field["name"]: "definitely_not_a_real_user_1", pass_field["name"]: "wrongpass"})
            resp1 = submit_form(self.session, action, method, data1, timeout=self.timeout)

            data2 = dict(base_data, **{user_field["name"]: "definitely_not_a_real_user_2", pass_field["name"]: "wrongpass"})
            resp2 = submit_form(self.session, action, method, data2, timeout=self.timeout)
        except Exception as e:
            self._log(f"auth enumeration check failed: {e}")
            return

        text1, text2 = (resp1.text or "").lower(), (resp2.text or "").lower()
        for unknown_hint, wrongpass_hint in WEAK_ENUMERATION_MARKERS:
            if unknown_hint in text1 or unknown_hint in text2 or wrongpass_hint in text1 or wrongpass_hint in text2:
                self.collector.add(Finding(
                    category="Broken Authentication",
                    severity="low",
                    url=action,
                    evidence="Login error message distinguishes 'unknown user' from "
                             "'wrong password', enabling username enumeration.",
                    description="Differing error messages for invalid username vs "
                                 "invalid password let an attacker enumerate valid "
                                 "accounts.",
                ))
                return

    # ---- orchestration --------------------------------------------------- #

    def scan_form(self, page_url, form):
        action, method, fields = extract_form_fields(page_url, form)
        self.check_plaintext_login(page_url, action, fields)
        self.check_csrf_token(page_url, action, method, fields)
        self.check_username_enumeration(page_url, form)
