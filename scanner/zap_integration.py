"""
zap_integration.py — Optional OWASP ZAP active-scan integration.

This talks to a running ZAP instance's REST API (ZAP started with its API
enabled, e.g. `zap.sh -daemon -port 8080 -config api.disablekey=false
-config api.key=<yourkey>`) to run ZAP's own spider + active scan against
the target, then pulls ZAP's alerts into our unified findings model.

This is entirely optional and the rest of the scanner works fine without
it — it complements the custom checks with ZAP's much larger, actively
maintained rule set.
"""

import time

import requests

from .findings import Finding

_ZAP_RISK_TO_SEVERITY = {
    "High": "high",
    "Medium": "medium",
    "Low": "low",
    "Informational": "info",
}


class ZapClient:
    def __init__(self, zap_url="http://127.0.0.1:8080", api_key=None, logger=None):
        self.zap_url = zap_url.rstrip("/")
        self.api_key = api_key
        self.logger = logger

    def _log(self, msg):
        if self.logger:
            self.logger.info(msg)

    def _params(self, extra=None):
        p = {"apikey": self.api_key} if self.api_key else {}
        if extra:
            p.update(extra)
        return p

    def is_available(self) -> bool:
        try:
            r = requests.get(f"{self.zap_url}/JSON/core/view/version/",
                              params=self._params(), timeout=5)
            return r.status_code == 200
        except requests.RequestException:
            return False

    def spider(self, target_url, max_wait_sec=120):
        self._log(f"ZAP: starting spider on {target_url}")
        r = requests.get(f"{self.zap_url}/JSON/spider/action/scan/",
                          params=self._params({"url": target_url}), timeout=15)
        scan_id = r.json().get("scan")

        waited = 0
        while waited < max_wait_sec:
            status = requests.get(f"{self.zap_url}/JSON/spider/view/status/",
                                   params=self._params({"scanId": scan_id}), timeout=10)
            progress = int(status.json().get("status", "0"))
            if progress >= 100:
                break
            time.sleep(2)
            waited += 2
        self._log("ZAP: spider complete")

    def active_scan(self, target_url, max_wait_sec=600):
        self._log(f"ZAP: starting active scan on {target_url}")
        r = requests.get(f"{self.zap_url}/JSON/ascan/action/scan/",
                          params=self._params({"url": target_url, "recurse": "true"}),
                          timeout=15)
        scan_id = r.json().get("scan")

        waited = 0
        while waited < max_wait_sec:
            status = requests.get(f"{self.zap_url}/JSON/ascan/view/status/",
                                   params=self._params({"scanId": scan_id}), timeout=10)
            progress = int(status.json().get("status", "0"))
            if progress >= 100:
                break
            time.sleep(3)
            waited += 3
        self._log("ZAP: active scan complete")

    def get_alerts(self, base_url):
        r = requests.get(f"{self.zap_url}/JSON/core/view/alerts/",
                          params=self._params({"baseurl": base_url}), timeout=15)
        return r.json().get("alerts", [])

    def run_full_scan(self, target_url, collector, spider_wait=120, scan_wait=600):
        """Convenience wrapper: spider, active-scan, and merge alerts into collector."""
        if not self.is_available():
            self._log("ZAP is not reachable — skipping ZAP integration. "
                       "Start ZAP with its API enabled and pass --zap-url.")
            return False

        self.spider(target_url, max_wait_sec=spider_wait)
        self.active_scan(target_url, max_wait_sec=scan_wait)
        alerts = self.get_alerts(target_url)

        for alert in alerts:
            collector.add(Finding(
                category=alert.get("name", "ZAP finding"),
                severity=_ZAP_RISK_TO_SEVERITY.get(alert.get("risk"), "info"),
                url=alert.get("url", target_url),
                parameter=alert.get("param", ""),
                payload=alert.get("attack", ""),
                evidence=alert.get("evidence", ""),
                description=alert.get("description", ""),
                source="zap",
            ))
        self._log(f"ZAP: merged {len(alerts)} alert(s) into findings")
        return True
