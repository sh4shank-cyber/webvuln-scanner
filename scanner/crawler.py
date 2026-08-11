"""
crawler.py — Same-origin site crawler.

Discovers pages and HTML forms within scope using requests + BeautifulSoup.
Stays within the target domain, respects a page budget and request delay,
and optionally honours robots.txt.
"""

import time
import urllib.robotparser
from collections import deque
from urllib.parse import urljoin, urlparse, urldefrag

import requests
from bs4 import BeautifulSoup


class Page:
    def __init__(self, url, status_code, html):
        self.url = url
        self.status_code = status_code
        self.html = html
        self.soup = BeautifulSoup(html, "html.parser") if html else None

    @property
    def forms(self):
        if not self.soup:
            return []
        return self.soup.find_all("form")

    @property
    def links(self):
        if not self.soup:
            return []
        return [a.get("href") for a in self.soup.find_all("a", href=True)]


class Crawler:
    def __init__(self, start_url, session: requests.Session, max_pages=50,
                 delay=0.5, respect_robots=True, timeout=10, logger=None):
        self.start_url = start_url
        self.domain = urlparse(start_url).netloc
        self.session = session
        self.max_pages = max_pages
        self.delay = delay
        self.timeout = timeout
        self.logger = logger
        self.visited = set()
        self.pages = []

        self.robots = None
        if respect_robots:
            self.robots = urllib.robotparser.RobotFileParser()
            robots_url = urljoin(start_url, "/robots.txt")
            try:
                self.robots.set_url(robots_url)
                self.robots.read()
            except Exception:
                self.robots = None  # fail open if robots.txt is unreachable

    def _in_scope(self, url: str) -> bool:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return False
        if parsed.netloc != self.domain:
            return False
        if self.robots and not self.robots.can_fetch("*", url):
            return False
        return True

    def _log(self, msg):
        if self.logger:
            self.logger.debug(msg)

    def crawl(self):
        queue = deque([self.start_url])
        seen_queue = {self.start_url}

        while queue and len(self.visited) < self.max_pages:
            url = queue.popleft()
            clean_url, _ = urldefrag(url)
            if clean_url in self.visited:
                continue

            try:
                resp = self.session.get(clean_url, timeout=self.timeout)
            except requests.RequestException as e:
                self._log(f"crawl error {clean_url}: {e}")
                continue

            self.visited.add(clean_url)
            content_type = resp.headers.get("Content-Type", "")
            html = resp.text if "html" in content_type or content_type == "" else ""
            page = Page(clean_url, resp.status_code, html)
            self.pages.append(page)
            self._log(f"crawled [{resp.status_code}] {clean_url} "
                       f"({len(page.forms)} forms, {len(page.links)} links)")

            for href in page.links:
                if not href or href.startswith(("mailto:", "tel:", "javascript:")):
                    continue
                absolute = urljoin(clean_url, href)
                absolute, _ = urldefrag(absolute)
                if self._in_scope(absolute) and absolute not in seen_queue:
                    seen_queue.add(absolute)
                    queue.append(absolute)

            time.sleep(self.delay)

        return self.pages
