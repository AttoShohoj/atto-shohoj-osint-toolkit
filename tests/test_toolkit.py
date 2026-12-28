"""Offline unit tests. Network access is mocked everywhere."""
import socket
import struct
import unittest

from osint_toolkit import network, web
from osint_toolkit.phone import parse_phone
from osint_toolkit.username import SITES, check_site, check_username, validate_username


class PhoneTests(unittest.TestCase):
    def test_bangladesh_international(self):
        r = parse_phone("+8801712345678")
        self.assertTrue(r.valid)
        self.assertEqual(r.e164, "+8801712345678")
        self.assertEqual(r.country, "Bangladesh")
        self.assertEqual(r.line_type, "mobile")
        self.assertEqual(r.carrier_estimate, "Grameenphone")

    def test_bangladesh_national_default(self):
        r = parse_phone("01812-345678")
        self.assertTrue(r.valid)
        self.assertEqual(r.e164, "+8801812345678")
        self.assertEqual(r.carrier_estimate, "Robi Axiata")

    def test_banglalink_and_teletalk_prefixes(self):
        self.assertEqual(parse_phone("01912345678").carrier_estimate, "Banglalink")
        self.assertEqual(parse_phone("01512345678").carrier_estimate, "Teletalk")

    def test_india_and_uk(self):
        india = parse_phone("+91 98765 43210")
        self.assertTrue(india.valid)
        self.assertEqual(india.line_type, "mobile")
        uk = parse_phone("+44 7123 456789")
        self.assertTrue(uk.valid)
        self.assertEqual(uk.country_iso, "GB")

    def test_us_number(self):
        r = parse_phone("+1 202 555 0123")
        self.assertTrue(r.valid)
        self.assertEqual(r.calling_code, "1")

    def test_invalid_inputs(self):
        self.assertFalse(parse_phone("").valid)
        self.assertFalse(parse_phone("hello").valid)
        self.assertFalse(parse_phone("+8801712").valid)       # too short
        self.assertFalse(parse_phone("+999123456789").valid)  # unknown code

    def test_no_fake_live_claims(self):
        notes = " ".join(parse_phone("+8801712345678").notes)
        self.assertIn("prefix-based estimate", notes)
        self.assertIn("No live location", notes)


class UsernameTests(unittest.TestCase):
    def test_site_list_size(self):
        self.assertGreaterEqual(len(SITES), 40)

    def test_validate(self):
        self.assertEqual(validate_username("@sifatuzzahan"), "sifatuzzahan")
        with self.assertRaises(ValueError):
            validate_username("bad name!")
        with self.assertRaises(ValueError):
            validate_username("")

    def test_status_mapping(self):
        found = check_site("GitHub", "https://github.com/{u}", "x",
                           fetcher=lambda url, timeout: 200)
        self.assertEqual(found.status, "found")
        missing = check_site("GitHub", "https://github.com/{u}", "x",
                             fetcher=lambda url, timeout: 404)
        self.assertEqual(missing.status, "not_found")
        blocked = check_site("GitHub", "https://github.com/{u}", "x",
                             fetcher=lambda url, timeout: 403)
        self.assertEqual(blocked.status, "unknown")

        def boom(url, timeout):
            raise TimeoutError("slow")
        error = check_site("GitHub", "https://github.com/{u}", "x", fetcher=boom)
        self.assertEqual(error.status, "unknown")

    def test_full_check_with_mock(self):
        def fetcher(url, timeout):
            return 200 if "github.com" in url else 404
        data = check_username("sifatuzzahan", fetcher=fetcher)
        self.assertEqual(data["sites_checked"], len(SITES))
        self.assertEqual(data["found"], 1)
        self.assertIn("does not prove", data["confidence_note"])


def _dns_response(name="example.com", ip="93.184.216.34"):
    header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    question = network._encode_name(name) + struct.pack(">HH", 1, 1)
    answer = (b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4)
              + socket.inet_aton(ip))
    return header + question + answer


class NetworkTests(unittest.TestCase):
    def test_ip_private_skips_rdap(self):
        data = network.lookup_ip("192.168.1.1",
                                 reverse_dns=lambda addr: "router.local")
        self.assertTrue(data["valid"])
        self.assertTrue(data["is_private"])
        self.assertIsNone(data["rdap"])
        self.assertEqual(data["reverse_dns"], "router.local")

    def test_ip_invalid(self):
        self.assertFalse(network.lookup_ip("999.1.1.1")["valid"])

    def test_ip_rdap_mocked(self):
        fake = {"handle": "NET-8-8-8-0-1", "name": "GOOGLE", "country": "US",
                "startAddress": "8.8.8.0", "endAddress": "8.8.8.255"}
        data = network.lookup_ip(
            "8.8.8.8", rdap_fetcher=lambda url: fake,
            reverse_dns=lambda addr: (_ for _ in ()).throw(OSError("no ptr")))
        self.assertTrue(data["rdap"]["ok"])
        self.assertEqual(data["rdap"]["data"]["name"], "GOOGLE")
        self.assertIsNone(data["reverse_dns"])

    def test_dns_parser(self):
        records = network.parse_dns_response(_dns_response())
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["type"], "A")
        self.assertEqual(records[0]["value"], "93.184.216.34")
        self.assertEqual(records[0]["ttl"], 300)

    def test_domain_lookup_mocked(self):
        data = network.lookup_domain(
            "https://Example.COM/path",
            rdap_fetcher=lambda url: {"ldhName": "EXAMPLE.COM",
                                      "status": ["active"]},
            dns_transport=lambda query: _dns_response())
        self.assertTrue(data["valid"])
        self.assertEqual(data["domain"], "example.com")
        self.assertEqual(data["dns"]["A"], ["93.184.216.34"])
        self.assertTrue(data["rdap"]["ok"])

    def test_domain_invalid(self):
        self.assertFalse(network.lookup_domain("not a domain")["valid"])


class WebTests(unittest.TestCase):
    def test_page_branding_and_notice(self):
        self.assertIn("ATTO SHOHOJ", web.PAGE)
        self.assertIn("Authorized use only", web.PAGE)

    def test_handle_check_phone(self):
        status, data = web.handle_check("phone", "01712345678")
        self.assertEqual(status, 200)
        self.assertTrue(data["valid"])

    def test_handle_check_errors(self):
        self.assertEqual(web.handle_check("phone", "")[0], 400)
        self.assertEqual(web.handle_check("nope", "x")[0], 404)
        self.assertEqual(web.handle_check("username", "bad name!")[0], 400)


if __name__ == "__main__":
    unittest.main()
