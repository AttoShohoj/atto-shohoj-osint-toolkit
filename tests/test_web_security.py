"""Offline tests for web UI hardening (CSRF / DNS-rebinding / headers)."""
import http.client
import json
import threading
import unittest

from osint_toolkit import __version__, web
from osint_toolkit import (doh, network, password, pentester, posture,
                           subdomains, username)

TOKEN = "test-session-token"


def headers(**overrides):
    base = {"Host": "127.0.0.1:8765",
            "Content-Type": "application/json",
            "X-Toolkit-Token": TOKEN}
    base.update(overrides)
    return {k: v for k, v in base.items() if v is not None}


class ValidateRequestTests(unittest.TestCase):
    def test_valid_request_passes(self):
        self.assertIsNone(web.validate_request(headers(), token=TOKEN))
        self.assertIsNone(web.validate_request(
            headers(Origin="http://127.0.0.1:8765",
                    **{"Content-Type": "application/json; charset=utf-8"}),
            token=TOKEN))
        self.assertIsNone(web.validate_request(
            headers(Host="localhost:8765"), token=TOKEN))
        self.assertIsNone(web.validate_request(
            headers(Host="[::1]:8765"), token=TOKEN))

    def test_rebinding_and_foreign_hosts_rejected(self):
        for host in ("evil.example", "evil.example:8765",
                     "127.0.0.1.evil.example", "192.168.1.10:8765", None):
            problem = web.validate_request(headers(Host=host), token=TOKEN)
            self.assertIsNotNone(problem, host)
            self.assertEqual(problem[0], 403, host)

    def test_bound_host_allowed_only_when_explicit(self):
        self.assertTrue(web.host_allowed("192.168.1.10:8765",
                                         bound_host="192.168.1.10"))
        self.assertFalse(web.host_allowed("192.168.1.10:8765",
                                          bound_host="0.0.0.0"))

    def test_cross_origin_rejected(self):
        for origin in ("https://evil.example", "http://127.0.0.1:9999",
                       "null", "not a url"):
            problem = web.validate_request(headers(Origin=origin),
                                           token=TOKEN)
            self.assertIsNotNone(problem, origin)
            self.assertEqual(problem[0], 403, origin)

    def test_non_json_content_type_rejected(self):
        # A cross-site form/fetch "simple request" cannot set
        # application/json, so this blocks classic CSRF posts.
        for ctype in ("text/plain", "application/x-www-form-urlencoded",
                      None):
            problem = web.validate_request(
                headers(**{"Content-Type": ctype}), token=TOKEN)
            self.assertIsNotNone(problem, ctype)
            self.assertEqual(problem[0], 415, ctype)

    def test_missing_or_wrong_token_rejected(self):
        for supplied in (None, "", "wrong-token"):
            problem = web.validate_request(
                headers(**{"X-Toolkit-Token": supplied}), token=TOKEN)
            self.assertIsNotNone(problem, supplied)
            self.assertEqual(problem[0], 403, supplied)


class VersionConsistencyTests(unittest.TestCase):
    def test_all_user_agents_carry_current_version(self):
        for module in (doh, network, password, pentester, posture,
                       subdomains, username):
            self.assertIn(f"/{__version__} ", module.USER_AGENT,
                          module.__name__)
        self.assertEqual(web.Handler.server_version,
                         f"AttoShohojOSINT/{__version__}")


class LiveServerTests(unittest.TestCase):
    """Real localhost server on an ephemeral port; no external network."""

    @classmethod
    def setUpClass(cls):
        cls.server = web.make_server("127.0.0.1", 0, token=TOKEN)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def request(self, method, path, body=None, extra=None, host=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=5)
        hdrs = dict(extra or {})
        if host is not None:
            conn.putrequest(method, path, skip_host=True)
            conn.putheader("Host", host)
            for key, value in hdrs.items():
                conn.putheader(key, value)
            if body is not None:
                conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body)
        else:
            conn.request(method, path, body=body, headers=hdrs)
        response = conn.getresponse()
        data = response.read()
        result = (response.status, dict(response.getheaders()), data)
        conn.close()
        return result

    def test_page_has_token_and_security_headers(self):
        status, hdrs, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(TOKEN.encode(), body)
        self.assertNotIn(web.TOKEN_PLACEHOLDER.encode(), body)
        self.assertIn("frame-ancestors 'none'",
                      hdrs["Content-Security-Policy"])
        self.assertEqual(hdrs["X-Frame-Options"], "DENY")
        self.assertEqual(hdrs["Referrer-Policy"], "no-referrer")
        self.assertEqual(hdrs["X-Content-Type-Options"], "nosniff")
        self.assertIn(__version__, hdrs["Server"])

    def test_rebinding_host_rejected_on_page(self):
        status, _, _ = self.request("GET", "/", host="evil.example")
        self.assertEqual(status, 403)

    def test_api_requires_token_json_and_same_origin(self):
        payload = json.dumps({"value": "5d41402abc4b2a76b9719d911017c592"})
        json_headers = {"Content-Type": "application/json"}
        # No token (cross-site simple request shape).
        status, _, _ = self.request("POST", "/api/hash", payload,
                                    json_headers)
        self.assertEqual(status, 403)
        # Token but form-style content type.
        status, _, _ = self.request(
            "POST", "/api/hash", payload,
            {"Content-Type": "text/plain", "X-Toolkit-Token": TOKEN})
        self.assertEqual(status, 415)
        # Token + JSON but cross-origin.
        status, _, _ = self.request(
            "POST", "/api/hash", payload,
            {**json_headers, "X-Toolkit-Token": TOKEN,
             "Origin": "https://evil.example"})
        self.assertEqual(status, 403)
        # Legitimate same-origin call from the served page.
        status, hdrs, body = self.request(
            "POST", "/api/hash", payload,
            {**json_headers, "X-Toolkit-Token": TOKEN,
             "Origin": f"http://127.0.0.1:{self.port}"})
        self.assertEqual(status, 200)
        self.assertIn("md5", body.decode().lower())
        self.assertEqual(hdrs["X-Frame-Options"], "DENY")


if __name__ == "__main__":
    unittest.main()
