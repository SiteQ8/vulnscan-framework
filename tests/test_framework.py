"""
Unit Tests for VulnScan Framework
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import html
import re
import runpy
import pytest
import json
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qsl, quote, urljoin, urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Page:
    """An answer of a made-up site."""

    def __init__(self, text="", kind="text/html; charset=utf-8", status=200, location=None):
        self.text, self.status_code, self.content = text, status, text.encode()
        self.headers = {"Content-Type": kind}
        if location:
            self.headers["Location"] = location


class Site:
    """Stands in for the HTTP client: keeps what it is sent, and answers with a function of the values it gets."""

    def __init__(self, answer):
        self.answer, self.sent = answer, []

    def get(self, url, allow_redirects=True, **kwargs):
        self.sent.append(url)
        page = self.answer(dict(parse_qsl(urlparse(url).query)))
        if allow_redirects and "Location" in page.headers:  # the client follows unless it is told not to
            return self.get(urljoin(url, page.headers["Location"]))
        return page

    def post(self, url, data=None, **kwargs):
        self.sent.append((url, data))
        return self.answer(data)


def run_test(module, answer, url="http://192.168.1.10/page?q=x", forms=()):
    """Runs one web test on one address of a made-up site and returns the findings and the site."""
    from core.web_scanner import WebVulnScanner
    scanner = WebVulnScanner("http://192.168.1.10")
    scanner.http, scanner.crawled_urls, scanner.forms = Site(answer), {url}, list(forms)
    getattr(scanner, f"_test_{module}")()
    return scanner.vulnerabilities, scanner.http


# Port Scanner
class TestPortScanner:
    def test_parse_port_range_simple(self):
        from core.scanner import PortScanner
        scanner = PortScanner.__new__(PortScanner)
        ports = scanner._parse_port_range("80,443,8080")
        assert 80 in ports
        assert 443 in ports
        assert 8080 in ports

    def test_parse_port_range_range(self):
        from core.scanner import PortScanner
        scanner = PortScanner.__new__(PortScanner)
        ports = scanner._parse_port_range("20-25")
        assert ports == [20, 21, 22, 23, 24, 25]

    def test_parse_port_range_mixed(self):
        from core.scanner import PortScanner
        scanner = PortScanner.__new__(PortScanner)
        ports = scanner._parse_port_range("22,80-82,443")
        assert 22 in ports
        assert 80 in ports
        assert 81 in ports
        assert 82 in ports
        assert 443 in ports

    def test_extract_version_from_banner(self):
        from core.scanner import PortScanner
        scanner = PortScanner.__new__(PortScanner)
        version = scanner._extract_version("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4")
        assert "OpenSSH_8.9p1" in version or "8.9" in version

    def test_vuln_summary_flags_redis(self):
        from core.scanner import PortScanner
        scanner = PortScanner.__new__(PortScanner)
        results = {
            6379: {"state": "open", "service": "Redis", "vulnerability": {
                "name": "Redis", "issue": "Unauthenticated", "severity": "critical"
            }}
        }
        vulns = scanner.get_vuln_summary(results)
        assert len(vulns) == 1
        assert vulns[0]["severity"] == "critical"


# Web Vulnerability Scanner
class TestWebScanner:
    def test_extract_params(self):
        from core.web_scanner import WebVulnScanner
        scanner = WebVulnScanner.__new__(WebVulnScanner)
        params = scanner._extract_params("https://example.com/page?id=1&name=test")
        assert params == {"id": "1", "name": "test"}

    def test_inject_param(self):
        from core.web_scanner import WebVulnScanner
        scanner = WebVulnScanner.__new__(WebVulnScanner)
        url = scanner._inject_param("https://example.com/page?id=1", "id", "' OR 1=1--")
        assert "' OR 1=1--" in url or "%27" in url

    def test_sqli_error_patterns_match(self):
        import re
        from core.web_scanner import SQLI_ERROR_PATTERNS
        test_outputs = [
            "You have an error in your sql syntax",
            "ORA-00942: table or view does not exist",
            "Warning: mysql_fetch_array()",
        ]
        for output in test_outputs:
            matched = any(re.search(p, output, re.IGNORECASE) for p in SQLI_ERROR_PATTERNS)
            assert matched, f"Pattern should match: {output}"

    def test_lfi_patterns_detect_passwd(self):
        import re
        from core.web_scanner import LFI_SUCCESS_PATTERNS
        sample = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
        matched = any(re.search(p, sample) for p in LFI_SUCCESS_PATTERNS)
        assert matched


# What the web tests send
class TestStringsAreHarmless:
    def test_no_sql_string_can_change_data(self):
        from core.web_scanner import SQLI_PAYLOADS
        writes = r"\b(drop|delete|update|insert|alter|create|truncate|into|exec|execute|shutdown|or)\b|xp_"
        for group in SQLI_PAYLOADS.values():
            for text in group:
                assert not re.search(writes, text, re.I), text

    def test_firewall_probe_holds_no_or(self):
        from core.recon import ReconEngine
        engine = ReconEngine("http://192.168.1.10")
        engine.http = Site(lambda values: Page())
        engine._detect_waf()
        assert len(engine.http.sent) == 1
        assert not re.search(r"\bor\b", engine.http.sent[0], re.I)

    def test_no_string_points_to_a_real_site(self):
        with open(os.path.join(ROOT, "core", "web_scanner.py"), encoding="utf-8") as f:
            names = set(re.findall(r"[\w-]+\.(?:com|net|org)\b", f.read()))
        assert names == {"example.com"}


# What counts as a finding
class TestFindings:
    def test_encoded_text_is_not_xss(self):
        pages = {
            "everything encoded": lambda v: Page(f"<p>{html.escape(v['q'])}</p>"),
            "quotes left alone": lambda v: Page(f"<p>{html.escape(v['q'], quote=False)}</p>"),
            "part of a link": lambda v: Page(f"<a href='/find?q={quote(v['q'])}'>next</a>"),
            "an answer in JSON": lambda v: Page(json.dumps(v), kind="application/json"),
        }
        for name, page in pages.items():
            assert run_test("xss", page)[0] == [], name

    def test_text_printed_as_it_came_is_xss(self):
        found, _ = run_test("xss", lambda v: Page(f"<p>{v['q']}</p>"))
        assert [v["type"] for v in found] == ["Cross-Site Scripting (Reflected)"]
        # encoding does not help when the whole address of a link comes from outside
        found, _ = run_test("xss", lambda v: Page(f'<a href="{html.escape(v["q"])}">open</a>'))
        assert [v["payload"] for v in found] == ["javascript:alert(1)"]

    def test_xss_in_a_form(self):
        field = {"name": "text", "type": "text", "value": ""}
        form = {"action": "http://192.168.1.10/comment", "method": "post", "inputs": [field]}
        assert run_test("xss", lambda v: Page(html.escape(v.get("text", ""))), forms=[form])[0] == []
        found, _ = run_test("xss", lambda v: Page(v.get("text", "")), forms=[form])
        assert [v["type"] for v in found] == ["Cross-Site Scripting (Form)"]

    def test_redirect_must_leave_the_site(self):
        at = "http://192.168.1.10/go?next=/"
        inside = run_test("open_redirect", lambda v: Page(status=302, location="/login?next=" + v["next"]), at)[0]
        away = run_test("open_redirect", lambda v: Page(status=302, location=v["next"]), at)[0]
        assert inside == []
        assert [v["type"] for v in away] == ["Open Redirect"]

    def test_repeating_the_address_is_not_ssrf(self):
        at = "http://192.168.1.10/fetch?url=x"
        assert run_test("ssrf", lambda v: Page(f"<p>{html.escape(v['url'])} was not found</p>"), at)[0] == []
        assert run_test("ssrf", lambda v: Page(f"<a href='?url={quote(v['url'], safe='')}'>again</a>"), at)[0] == []
        assert len(run_test("ssrf", lambda v: Page("ami-id\ninstance-id"), at)[0]) == 1

    def test_a_redirect_is_not_ssrf(self):
        # the site only sends the visitor on, so what stands at that address was fetched from here and not by the site
        def go(values):
            return Page(status=302, location=values["url"]) if "url" in values else Page("localhost, ami-id")
        found, site = run_test("ssrf", go, "http://192.168.1.10/go?url=/menu")
        assert found == []
        assert {urlparse(u).netloc for u in site.sent} == {"192.168.1.10"}

    def test_ssrf_is_found_behind_a_redirect_of_the_site(self):
        def fetch(values):
            return Page(status=302, location="/result?id=7") if "url" in values else Page("ami-id")
        assert len(run_test("ssrf", fetch, "http://192.168.1.10/fetch?url=x")[0]) == 1

    def test_one_hole_is_one_finding(self):
        # a parameter that lets many strings through is still one thing to mend
        read = run_test("lfi", lambda v: Page("root:x:0:0:root:/root:/bin/sh"), "http://192.168.1.10/read?file=a")[0]
        run = run_test("rce", lambda v: Page("uid=33(www)"), "http://192.168.1.10/find?query=x")[0]
        assert (len(read), len(run)) == (1, 1)

    def test_xxe_needs_lines_of_a_file(self):
        assert run_test("xxe", lambda v: Page('<a href="http://127.0.0.1/">home</a>'))[0] == []
        assert len(run_test("xxe", lambda v: Page("127.0.0.1\tlocalhost"))[0]) == 1

    def test_rce_needs_the_output_of_a_command(self):
        at = "http://192.168.1.10/find?query=x"
        assert run_test("rce", lambda v: Page("<p>In total 12 results</p>"), at)[0] == []
        listing = "<pre>total 48\ndrwx------ 2 www www 4096 index</pre>"
        assert run_test("rce", lambda v: Page(listing if v["query"] == "; ls -la" else ""), at)[0] != []


# Recon Engine
class TestReconEngine:
    def test_normalize_target_adds_https(self):
        from core.recon import ReconEngine
        engine = ReconEngine.__new__(ReconEngine)
        assert engine._normalize_target("example.com") == "https://example.com"

    def test_normalize_target_preserves_http(self):
        from core.recon import ReconEngine
        engine = ReconEngine.__new__(ReconEngine)
        assert engine._normalize_target("http://example.com") == "http://example.com"

    def test_extract_domain(self):
        from core.recon import ReconEngine
        engine = ReconEngine.__new__(ReconEngine)
        assert engine._extract_domain("https://example.com/path?q=1") == "example.com"
        assert engine._extract_domain("example.com:8080") == "example.com"

    def test_tech_signatures_not_empty(self):
        from core.recon import TECH_SIGNATURES
        assert len(TECH_SIGNATURES) > 0
        for tech, patterns in TECH_SIGNATURES.items():
            assert len(patterns) > 0, f"{tech} has no patterns"

    def test_a_server_is_known_by_its_headers(self):
        from core.recon import ReconEngine
        engine, page = ReconEngine("http://192.168.1.10"), Page("<p>Hello</p>")
        page.headers.update({"Server": "nginx/1.18.0", "X-Powered-By": "PHP/8.2"})
        engine.http = Site(lambda values: page)
        assert set(engine._fingerprint_tech()) == {"Nginx", "PHP"}

    def test_waf_signatures_not_empty(self):
        from core.recon import WAF_SIGNATURES
        assert "Cloudflare" in WAF_SIGNATURES
        assert len(WAF_SIGNATURES) >= 5


# ML Predictor
class TestMLPredictor:
    def test_extract_features_returns_dict(self):
        from ml.predictor import VulnPredictor
        predictor = VulnPredictor.__new__(VulnPredictor)
        predictor.model = None
        predictor.scaler = None
        predictor.feature_names = []

        import logging
        predictor.logger = logging.getLogger("test")

        recon = {
            "technologies": ["WordPress", "PHP"],
            "ssl_cert": {"valid": True, "days_remaining": 120, "issues": []},
            "http_headers": {"security_issues": [], "server_info": ""},
            "open_paths": [],
            "subdomains": [],
            "waf": {"detected": False},
            "dns": {"MX": ["mail.example.com"], "TXT": []},
        }
        ports = {80: {"state": "open"}, 6379: {"state": "open"}}

        features = predictor._extract_features(recon, ports)
        assert "has_wordpress" in features
        assert features["has_wordpress"] == 1
        assert "port_6379" in features
        assert features["port_6379"] == 1

    def test_rule_engine_redis_prediction(self):
        from ml.predictor import VulnPredictor, RULE_ENGINE
        predictor = VulnPredictor.__new__(VulnPredictor)
        predictor.model = None
        predictor.scaler = None
        predictor.feature_names = []

        import logging
        predictor.logger = logging.getLogger("test")

        recon = {
            "technologies": [],
            "ssl_cert": {"valid": True, "days_remaining": 365, "issues": []},
            "http_headers": {"security_issues": [], "server_info": ""},
            "open_paths": [],
            "subdomains": [],
            "waf": {"detected": False},
            "dns": {},
        }
        ports = {6379: {"state": "open"}}

        predictions = predictor.predict(recon, ports)
        redis_preds = [p for p in predictions if "Redis" in p["name"]]
        assert len(redis_preds) > 0
        assert redis_preds[0]["severity"] == "critical"

    def test_a_site_with_no_certificate_has_none_to_renew(self):
        from ml.predictor import VulnPredictor
        predictor = VulnPredictor(model_path="none.pkl")

        def named(cert):
            return [p["name"] for p in predictor.predict({"ssl_cert": cert}, {})]
        assert named({"valid": False, "days_remaining": 0}) == []
        assert named({"valid": True, "days_remaining": 12}) == ["Certificate close to its end"]

    def test_risk_scoring(self):
        from main import calculate_risk_score
        results = {
            "vulnerabilities": [
                {"severity": "critical"},
                {"severity": "high"},
                {"severity": "medium"},
                {"severity": "low"},
            ],
            "ml_predictions": [],
        }
        score = calculate_risk_score(results)
        assert 0 <= score <= 100
        assert score > 0

    def test_generate_sample_dataset(self, tmp_path):
        from ml.predictor import VulnPredictor
        predictor = VulnPredictor(model_path=str(tmp_path / "model.pkl"))
        output = predictor.generate_sample_dataset(str(tmp_path / "sample.csv"))
        assert os.path.exists(output)
        import csv
        with open(output) as f:
            reader = csv.DictReader(f)
            rows = list(reader)
        assert len(rows) == 500
        assert "vuln_type" in rows[0]


# Reporter
class TestReporter:
    def test_json_report_generation(self, tmp_path):
        from core.reporter import ReportGenerator
        results = {
            "target": "https://example.com",
            "mode": "full",
            "scan_start": "2024-01-01T00:00:00",
            "scan_end": "2024-01-01T00:05:00",
            "risk_score": 45.0,
            "vulnerabilities": [
                {"type": "XSS", "severity": "high", "url": "https://example.com",
                 "parameter": "q", "description": "XSS found", "remediation": "Encode output"},
            ],
            "ml_predictions": [],
            "ports": {},
            "recon": {},
        }
        reporter = ReportGenerator(results, output_dir=str(tmp_path))
        path = reporter.generate("json")
        assert os.path.exists(path)
        with open(path) as f:
            data = json.load(f)
        assert data["target"] == "https://example.com"

    def test_html_report_generation(self, tmp_path):
        from core.reporter import ReportGenerator
        results = {
            "target": "https://example.com",
            "mode": "full",
            "scan_start": "2024-01-01T00:00:00",
            "scan_end": "2024-01-01T00:05:00",
            "risk_score": 30.0,
            "vulnerabilities": [],
            "ml_predictions": [],
            "ports": {},
            "recon": {},
        }
        reporter = ReportGenerator(results, output_dir=str(tmp_path))
        path = reporter.generate("html")
        assert os.path.exists(path)
        with open(path) as f:
            content = f.read()
        assert "VulnScan" in content
        assert "example.com" in content

    def test_what_a_host_sends_is_printed_as_text(self, tmp_path):
        from core.reporter import ReportGenerator
        banner = "<script>alert(1)</script>"
        results = {
            "target": "http://192.168.1.10",
            "ports": {80: {"state": "open", "service": "HTTP", "banner": banner}},
            "vulnerabilities": [{"type": banner, "severity": "high", "url": "http://192.168.1.10/?q=1"}],
            "recon": {"technologies": [banner], "open_paths": [{"path": banner, "status": 200}]},
        }
        with open(ReportGenerator(results, output_dir=str(tmp_path)).generate("html"), encoding="utf-8") as f:
            content = f.read()
        assert "<script>" not in content
        assert content.count("&lt;script&gt;") == 4

    def test_pdf_report_generation(self, tmp_path):
        from core.reporter import ReportGenerator
        results = {"target": "http://192.168.1.10/?a=1&b=2", "vulnerabilities": [{"type": "XSS <reflected>", "severity": "high"}]}
        assert os.path.getsize(ReportGenerator(results, output_dir=str(tmp_path)).generate("pdf")) > 1000


# Crawler
class TestCrawler:
    def test_extract_links(self):
        from utils.crawler import Crawler
        crawler = Crawler(http_client=None)
        html = '<a href="/page1">Link</a> <a href="https://example.com/page2">Link2</a>'
        links = crawler._extract_links(html, "https://example.com")
        assert any("page1" in l for l in links)
        assert any("page2" in l for l in links)

    def test_extract_forms(self):
        from utils.crawler import Crawler
        crawler = Crawler(http_client=None)
        html = '''<form action="/login" method="POST">
                    <input type="text" name="username">
                    <input type="password" name="password">
                    <input type="submit" value="Login">
                  </form>'''
        forms = crawler._extract_forms(html, "https://example.com")
        assert len(forms) == 1
        assert forms[0]["method"] == "post"
        names = [i["name"] for i in forms[0]["inputs"]]
        assert "username" in names
        assert "password" in names

    def test_forms_of_another_site_are_left_alone(self):
        from utils.crawler import Crawler
        page = """<form action="/comment" method="post"><input name="text"></form>
                  <form action="https://news.example/join" method="post"><input name="mail"></form>"""
        _, forms = Crawler(Site(lambda values: Page(page))).crawl("http://192.168.1.10")
        assert [f["action"] for f in forms] == ["http://192.168.1.10/comment"]

    def test_javascript_links_excluded(self):
        from utils.crawler import Crawler
        crawler = Crawler(http_client=None)
        html = '<a href="javascript:void(0)">JS Link</a>'
        links = crawler._extract_links(html, "https://example.com")
        assert not any("javascript" in l for l in links)


# The installed command
class TestSetup:
    def test_the_command_finds_its_module(self, monkeypatch):
        monkeypatch.chdir(ROOT)
        with patch("setuptools.setup") as setup:
            runpy.run_path("setup.py")
        given = setup.call_args[1]
        module = given["entry_points"]["console_scripts"][0].split("=")[1].split(":")[0]
        assert module in given["py_modules"]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
