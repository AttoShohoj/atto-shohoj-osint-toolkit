"""Offline tests for the 2027 feature set. All network access is mocked."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from osint_toolkit import web
from osint_toolkit.email_check import check_email
from osint_toolkit.hash_id import identify_hash
from osint_toolkit.password import check_password, hibp_breach_count
from osint_toolkit.posture import check_website, grade_for
from osint_toolkit.report import html_report, save_report
from osint_toolkit.subdomains import discover_subdomains
from osint_toolkit.url_check import check_url, suspicious_flags


def fake_doh(answers):
    """answers: dict (name, type) -> list of data strings."""
    def fetcher(url):
        from urllib.parse import parse_qs, urlparse
        query = parse_qs(urlparse(url).query)
        name, rtype = query["name"][0], query["type"][0]
        return {"Answer": [{"data": d} for d in answers.get((name, rtype), [])]}
    return fetcher


class EmailTests(unittest.TestCase):
    def test_good_domain(self):
        doh = fake_doh({
            ("example.com", "MX"): ["10 mail.example.com."],
            ("example.com", "TXT"): ["v=spf1 mx -all"],
            ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"],
        })
        data = check_email("admin@example.com", doh_fetcher=doh)
        self.assertTrue(data["valid_format"])
        self.assertTrue(data["has_mx"])
        self.assertTrue(data["is_role_account"])
        self.assertIsNotNone(data["spf"])
        self.assertIsNotNone(data["dmarc"])

    def test_disposable_and_missing_records(self):
        data = check_email("someone@mailinator.com",
                           doh_fetcher=fake_doh({}))
        self.assertTrue(data["is_disposable_domain"])
        self.assertFalse(data["has_mx"])
        self.assertGreaterEqual(len(data["risk_flags"]), 3)

    def test_invalid_format(self):
        self.assertFalse(check_email("not-an-email")["valid_format"])


GOOD_HEADERS = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=()",
}


def fake_http(routes):
    def fetch(url):
        for prefix, response in routes.items():
            if url.startswith(prefix):
                return response
        return 404, {}, url
    return fetch


class PostureTests(unittest.TestCase):
    def test_strong_site_scores_high(self):
        http = fake_http({
            "https://example.com/.well-known/security.txt": (200, {}, ""),
            "https://example.com/robots.txt": (200, {}, ""),
            "https://example.com/": (200, GOOD_HEADERS, ""),
            "http://example.com/": (301, {"location": "https://example.com/"}, ""),
        })
        doh = fake_doh({
            ("example.com", "TXT"): ["v=spf1 mx -all"],
            ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"],
            ("google._domainkey.example.com", "TXT"): ["v=DKIM1; p=MIGfMA0"],
            ("example.com", "MX"): ["10 mail.example.com."],
        })
        data = check_website(
            "example.com", http_fetcher=http, doh_fetcher=doh,
            tls_fetcher=lambda host: {"days_left": 200,
                                      "expires": "2027-06-01",
                                      "issuer": "Test CA",
                                      "tls_version": "TLSv1.3"})
        self.assertEqual(data["grade"], "A")
        self.assertGreaterEqual(data["score"], 90)
        self.assertEqual(data["summary"]["fail"], 0)

    def test_weak_site_scores_low_with_fixes(self):
        http = fake_http({
            "https://weak.example/": (200, {"server": "Apache/2.4.1"}, ""),
            "http://weak.example/": (200, {}, ""),
        })

        def bad_tls(host):
            raise OSError("handshake failed")

        data = check_website("weak.example", http_fetcher=http,
                             doh_fetcher=fake_doh({}), tls_fetcher=bad_tls)
        self.assertIn(data["grade"], ("D", "F"))
        fails = [c for c in data["checks"] if c["status"] == "fail"]
        self.assertTrue(all(c["fix"] for c in fails))

    def test_tls_network_block_is_warn_not_fail(self):
        # Behind a proxy/firewall the handshake may never complete;
        # that must not fail a site whose certificate may be fine.
        import ssl as _ssl
        http = fake_http({"https://example.com/": (200, {}, ""),
                          "http://example.com/": (301, {
                              "location": "https://example.com/"}, "")})

        def blocked(host):
            raise _ssl.SSLEOFError("EOF occurred in violation of protocol")

        data = check_website("example.com", http_fetcher=http,
                             doh_fetcher=fake_doh({}), tls_fetcher=blocked)
        tls = [c for c in data["checks"]
               if c["name"] == "TLS certificate"][0]
        self.assertEqual(tls["status"], "warn")

        def untrusted(host):
            raise _ssl.SSLCertVerificationError("self signed certificate")

        data = check_website("example.com", http_fetcher=http,
                             doh_fetcher=fake_doh({}), tls_fetcher=untrusted)
        tls = [c for c in data["checks"]
               if c["name"] == "TLS certificate"][0]
        self.assertEqual(tls["status"], "fail")

    def test_proxy_env_honoured_with_no_proxy(self):
        import os
        from unittest import mock
        from osint_toolkit.network import _proxy_for
        env = {"HTTPS_PROXY": "http://127.0.0.1:8080",
               "NO_PROXY": "localhost,.internal.example"}
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(_proxy_for("example.com"),
                             "http://127.0.0.1:8080")
            self.assertIsNone(_proxy_for("localhost"))
            self.assertIsNone(_proxy_for("app.internal.example"))

    def test_grade_boundaries(self):
        self.assertEqual(grade_for(95), "A")
        self.assertEqual(grade_for(75), "B")
        self.assertEqual(grade_for(60), "C")
        self.assertEqual(grade_for(40), "D")
        self.assertEqual(grade_for(10), "F")


class UrlTests(unittest.TestCase):
    def test_flags(self):
        flags = suspicious_flags("http://paypal.com@185.10.10.10/login")
        joined = " ".join(flags)
        self.assertIn("@", joined)
        self.assertIn("raw IP", joined)
        self.assertIn("Punycode",
                      " ".join(suspicious_flags("https://xn--pypal-4ve.com/")))

    def test_redirect_chain(self):
        http = fake_http({
            "https://example.com/old": (301, {"location": "https://example.com/new"}, ""),
            "https://example.com/new": (200, {"content-type": "text/html"}, ""),
        })
        data = check_url("https://example.com/old", http_fetcher=http,
                         tls_fetcher=lambda host: {"days_left": 100})
        self.assertEqual(data["final_url"], "https://example.com/new")
        self.assertEqual(data["redirects"], 1)
        self.assertTrue(data["tls"]["valid"])


class SubdomainTests(unittest.TestCase):
    def test_crt_and_wordlist_merge(self):
        crt = lambda url: [{"name_value": "www.example.com\napi.example.com\n"
                                          "*.dev.example.com\nother.org"}]
        resolver = lambda host: "93.184.216.34" if host == "www.example.com" \
            else (_ for _ in ()).throw(OSError("nxdomain"))
        data = discover_subdomains("example.com", crt_fetcher=crt,
                                   resolver=resolver)
        hosts = [s["host"] for s in data["subdomains"]]
        self.assertEqual(hosts, ["api.example.com", "dev.example.com",
                                 "www.example.com"])
        www = [s for s in data["subdomains"] if s["host"] == "www.example.com"][0]
        self.assertEqual(www["ip"], "93.184.216.34")
        self.assertIn("wordlist", www["source"])


class HashTests(unittest.TestCase):
    def test_common_formats(self):
        md5 = identify_hash("5d41402abc4b2a76b9719d911017c592")
        self.assertEqual(md5["candidates"][0]["algorithm"], "MD5")
        sha256 = identify_hash("a" * 64)
        self.assertEqual(sha256["candidates"][0]["algorithm"], "SHA-256")
        bcrypt = identify_hash("$2b$12$" + "a" * 53)
        self.assertEqual(bcrypt["candidates"][0]["algorithm"], "bcrypt")
        argon = identify_hash("$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA")
        self.assertEqual(argon["candidates"][0]["algorithm"], "Argon2")


class PasswordTests(unittest.TestCase):
    def test_weak_and_strong(self):
        weak = check_password("password123")
        self.assertLessEqual(weak["score"], 1)
        strong = check_password("Tr7!qZ9#mW2$xL8pV4")
        self.assertGreaterEqual(strong["score"], 3)
        self.assertFalse(strong["hibp_checked"])  # off by default

    def test_hibp_k_anonymity(self):
        password = "hunter2-example"
        digest = hashlib.sha1(password.encode()).hexdigest().upper()
        seen_urls = []

        def fetcher(url):
            seen_urls.append(url)
            return f"{digest[5:]}:42\n{'A' * 35}:1"

        result = hibp_breach_count(password, fetcher=fetcher)
        self.assertTrue(result["breached"])
        self.assertEqual(result["times_seen"], 42)
        # Only the 5-char prefix may leave the device.
        self.assertTrue(seen_urls[0].endswith("/range/" + digest[:5]))
        self.assertNotIn(password, seen_urls[0])


class ReportTests(unittest.TestCase):
    def test_json_and_html_export(self):
        data = {"domain": "example.com", "grade": "B", "score": 80,
                "checks": [{"name": "HSTS", "status": "pass"}]}
        with tempfile.TemporaryDirectory() as tmp:
            json_path = save_report(data, "Posture", str(Path(tmp) / "r.json"))
            loaded = json.loads(Path(json_path).read_text())
            self.assertEqual(loaded["result"]["grade"], "B")
            html_path = save_report(data, "Posture", str(Path(tmp) / "r.html"))
            page = Path(html_path).read_text()
            self.assertIn("ATTO SHOHOJ", page)
            self.assertIn("example.com", page)
        with self.assertRaises(ValueError):
            save_report(data, "x", "report.txt")

    def test_html_escapes_input(self):
        page = html_report({"x": "<script>alert(1)</script>"}, "t")
        self.assertNotIn("<script>alert(1)</script>", page)


class WebFeatureTests(unittest.TestCase):
    def test_bangla_toggle_and_tabs_present(self):
        self.assertIn("বাংলা", web.PAGE)
        for key in ("posture", "subdomains", "password", "email", "hash", "url"):
            self.assertIn(key, web.PAGE)

    def test_handle_new_tools_offline(self):
        status, data = web.handle_check("hash", "a" * 40)
        self.assertEqual(status, 200)
        self.assertEqual(data["candidates"][0]["algorithm"], "SHA-1")
        status, data = web.handle_check("password", "Tr7!qZ9#mW2$xL8pV4")
        self.assertEqual(status, 200)
        self.assertFalse(data["hibp_checked"])


if __name__ == "__main__":
    unittest.main()
