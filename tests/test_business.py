"""Offline tests for the public business contact/owner check.

All pages are fixtures served through an injected fetcher; no network.
"""
import unittest

from osint_toolkit.business import check_business, lead_csv, lead_row

HOME = """<!DOCTYPE html><html><head><title>Acme Widgets | Home</title>
<meta property="og:site_name" content="Acme Widgets">
<script type="application/ld+json">
{"@context":"https://schema.org","@type":"Organization",
 "name":"Acme Widgets","logo":"https://acme.example/logo.png",
 "email":"hello@acme.example","telephone":"+8801712345678",
 "sameAs":["https://www.facebook.com/acmewidgets",
           "https://www.linkedin.com/company/acme-widgets"],
 "founder":{"@type":"Person","name":"Jane Doe","jobTitle":"Founder & CEO"},
 "address":{"@type":"PostalAddress","streetAddress":"12 Main Road",
            "addressLocality":"Dhaka","addressCountry":"BD"}}
</script></head><body>
<h1>Acme Widgets</h1>
<p>Questions? Email info@acme.example or call +880 1712-345678.</p>
<a href="https://www.instagram.com/acmewidgets/">Instagram</a>
<a href="https://www.facebook.com/sharer/sharer.php?u=x">Share</a>
<a href="/contact">Contact us</a> <a href="/about">About</a>
</body></html>"""

CONTACT = """<!DOCTYPE html><html><head><title>Contact</title></head><body>
<p>Support: <a href="mailto:support@acme.example">support@acme.example</a></p>
<p>Owner personal mail: janedoe99@gmail.com</p>
<address>12 Main Road, Dhaka, Bangladesh</address>
<form action="/contact" method="post">
 <input type="text" name="name"><input type="email" name="email">
 <textarea name="message"></textarea><button>Send</button></form>
</body></html>"""

ABOUT = """<!DOCTYPE html><html><head><title>About</title></head><body>
<h2>Our Team</h2>
<p>John Smith - Managing Director</p>
<p>Priya Rahman, Co-founder</p>
<p>Founded by Alan Turington in 2010.</p>
</body></html>"""

SECURITY_TXT = "Contact: mailto:security@acme.example\nExpires: 2027-01-01\n"

PLAIN = """<!DOCTYPE html><html><head><title>Plain Site</title></head>
<body><p>Nothing to see here.</p></body></html>"""


def make_fetcher(pages):
    from urllib.parse import urlparse

    def fetch(url, timeout=8.0):
        path = urlparse(url).path or "/"
        if path in pages:
            ctype = "text/plain" if path.endswith(".txt") else "text/html"
            return {"status": 200, "url": url, "content_type": ctype,
                    "text": pages[path]}
        return {"status": 404, "url": url, "content_type": "text/html",
                "text": "", "error": "HTTP 404"}
    return fetch


FULL = make_fetcher({"/": HOME, "/contact": CONTACT, "/about": ABOUT,
                     "/.well-known/security.txt": SECURITY_TXT})


class BusinessCheckTests(unittest.TestCase):
    def setUp(self):
        self.result = check_business("acme.example", fetcher=FULL)

    def test_valid_and_org_name(self):
        self.assertTrue(self.result["valid"])
        self.assertEqual(self.result["organization"]["name"], "Acme Widgets")
        self.assertEqual(self.result["organization"]["logo"],
                         "https://acme.example/logo.png")

    def test_business_emails_with_source(self):
        emails = {e["email"]: e for e in self.result["business_emails"]}
        self.assertIn("info@acme.example", emails)
        self.assertIn("hello@acme.example", emails)
        self.assertIn("support@acme.example", emails)
        self.assertIn("security@acme.example", emails)
        self.assertTrue(emails["support@acme.example"]["source"]
                        .endswith("/contact"))
        self.assertTrue(emails["security@acme.example"]["source"]
                        .endswith("security.txt"))

    def test_personal_looking_email_flagged_not_business(self):
        personal = [e["email"]
                    for e in self.result["personal_looking_emails"]]
        self.assertEqual(personal, ["janedoe99@gmail.com"])
        business = [e["email"] for e in self.result["business_emails"]]
        self.assertNotIn("janedoe99@gmail.com", business)
        entry = self.result["personal_looking_emails"][0]
        self.assertTrue(entry["personal_looking"])
        self.assertIn("personal-looking", entry["category"])

    def test_social_links_and_share_link_excluded(self):
        urls = [s["url"] for s in self.result["social_links"]]
        self.assertIn("https://www.facebook.com/acmewidgets", urls)
        self.assertIn("https://www.linkedin.com/company/acme-widgets", urls)
        self.assertIn("https://www.instagram.com/acmewidgets", urls)
        self.assertFalse(any("sharer" in u for u in urls))
        for social in self.result["social_links"]:
            self.assertTrue(social["source"].startswith("https://"))

    def test_phone_address_and_contact_form(self):
        phones = [p["phone"] for p in self.result["phones"]]
        self.assertTrue(any("1712" in p for p in phones))
        addresses = [a["address"] for a in self.result["addresses"]]
        self.assertTrue(any("Main Road" in a for a in addresses))
        self.assertTrue(self.result["contact_form"]["found"])

    def test_owner_designation_from_jsonld(self):
        people = {p["name"]: p for p in self.result["people"]}
        self.assertIn("Jane Doe", people)
        self.assertEqual(people["Jane Doe"]["designation"], "Founder & CEO")
        self.assertEqual(people["Jane Doe"]["confidence"], "high")

    def test_owner_designation_from_text(self):
        people = {p["name"]: p for p in self.result["people"]}
        self.assertEqual(people["John Smith"]["designation"],
                         "Managing Director")
        self.assertEqual(people["Priya Rahman"]["designation"], "Co-founder")
        self.assertTrue(people["John Smith"]["source"].endswith("/about"))

    def test_name_without_designation_not_guessed(self):
        people = {p["name"]: p for p in self.result["people"]}
        alan = people["Alan Turington"]
        self.assertIsNone(alan["designation"])
        self.assertEqual(alan["designation_status"], "not publicly found")
        self.assertEqual(alan["relationship"], "founder")

    def test_lead_row_and_csv(self):
        row = lead_row(self.result)
        self.assertEqual(row["business"], "Acme Widgets")
        self.assertTrue(row["business_email"].endswith("@acme.example"))
        self.assertNotIn("gmail", row["business_email"])
        csv_text = lead_csv(self.result)
        self.assertIn("owner_name", csv_text.splitlines()[0])
        self.assertIn("Acme Widgets", csv_text)

    def test_nothing_found_case(self):
        result = check_business("plain.example",
                                fetcher=make_fetcher({"/": PLAIN}))
        self.assertTrue(result["valid"])
        self.assertEqual(result["business_emails"], [])
        self.assertEqual(result["people"], [])
        self.assertEqual(result["social_links"], [])
        self.assertTrue(any("No owner/founder" in line
                            for line in result["exposure_summary"]))

    def test_unreachable_site(self):
        def fetch(url, timeout=8.0):
            raise ConnectionError("blocked")
        result = check_business("acme.example", fetcher=fetch)
        self.assertFalse(result["valid"])
        self.assertIn("error", result)

    def test_invalid_domain(self):
        result = check_business("not a domain", fetcher=FULL)
        self.assertFalse(result["valid"])

    def test_page_title_is_not_a_person(self):
        page = ("<!DOCTYPE html><html><head><title>Acme Widgets - Founder"
                "</title></head><body><p>Welcome.</p></body></html>")
        result = check_business("acme.example",
                                fetcher=make_fetcher({"/": page}))
        self.assertEqual(result["people"], [])

    def test_page_cap_respected(self):
        calls = []

        def fetch(url, timeout=8.0):
            calls.append(url)
            return FULL(url, timeout)
        check_business("acme.example", fetcher=fetch, max_pages=3)
        self.assertLessEqual(len(calls), 3)


if __name__ == "__main__":
    unittest.main()


class BusinessHtmlReportTests(unittest.TestCase):
    def test_dashboard_cards_and_escaping(self):
        from osint_toolkit.report import html_report
        result = check_business("acme.example", fetcher=FULL)
        result["organization"]["name"] = "<script>alert(1)</script> Acme"
        result["people"][0]["name"] = "<b>Jane</b> Doe"
        page = html_report(result, "Public business information")
        self.assertIn("Owner + Designation", page)
        self.assertIn("Business Emails", page)
        self.assertIn("Social Links", page)
        self.assertIn("Exposure Summary", page)
        self.assertIn("confidence", page)
        self.assertIn("support@acme.example", page)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("<b>Jane</b>", page)
        self.assertNotIn("http://cdn", page)
        self.assertNotIn("https://cdn", page)

    def test_posture_dashboard_and_escaping(self):
        from osint_toolkit.report import html_report
        data = {"domain": "acme.example", "grade": "B", "score": 82,
                "summary": {"pass": 8, "warn": 2, "fail": 1},
                "checks": [{"name": "TLS", "status": "pass",
                            "detail": "<img src=x onerror=alert(1)>",
                            "fix": ""}],
                "notes": ["verify manually"]}
        page = html_report(data, "Website posture report")
        self.assertIn("Security Checks", page)
        self.assertIn("82/100", page)
        self.assertNotIn("<img src=x", page)
        self.assertIn("&lt;img", page)


class LogoBrandingTests(unittest.TestCase):
    def test_logo_in_business_and_posture_reports(self):
        from osint_toolkit.logo import LOGO_DATA_URI
        from osint_toolkit.report import html_report
        result = check_business("acme.example", fetcher=FULL)
        page = html_report(result, "Public business information")
        self.assertIn("logo-img", page)
        self.assertIn('alt="Atto Shohoj logo"', page)
        self.assertIn(LOGO_DATA_URI, page)
        self.assertIn('rel="icon"', page)
        posture = {"domain": "acme.example", "grade": "A", "score": 95,
                   "summary": {"pass": 10, "warn": 0, "fail": 0},
                   "checks": [], "notes": []}
        page = html_report(posture, "Website posture report")
        self.assertIn(LOGO_DATA_URI, page)
        self.assertIn('rel="icon"', page)

    def test_logo_in_web_ui(self):
        from osint_toolkit import web
        from osint_toolkit.logo import LOGO_DATA_URI
        page = web.render_page("test-token").decode("utf-8")
        self.assertIn("logo-img", page)
        self.assertIn('alt="Atto Shohoj logo"', page)
        self.assertIn(LOGO_DATA_URI, page)
        self.assertIn('rel="icon"', page)
        self.assertNotIn("__ATTO_LOGO_IMG__", page)
        self.assertNotIn("__ATTO_FAVICON_LINK__", page)
        self.assertIn("img-src data:", web.SECURITY_HEADERS[
            "Content-Security-Policy"])


WP_HOME = """<!DOCTYPE html><html><head><title>WP Biz</title>
<meta name="generator" content="WordPress 6.8">
<meta name="author" content="Meta Author">
<meta name="twitter:creator" content="@wpbiz">
<link rel="alternate" type="application/rss+xml" href="/feed">
</head><body>
<link rel="stylesheet" href="/wp-content/themes/x/style.css">
<h1>WP Biz</h1><a href="/our-team">Our Team</a>
<footer>Proprietor Kamal Uddin</footer>
</body></html>"""

TEAM = """<!DOCTYPE html><html><head><title>Team</title></head><body>
<div class="card"><h3>Sara Khan</h3><p>Chief Executive Officer</p></div>
<div class="card"><h3>রহিম উদ্দিন</h3><p>প্রতিষ্ঠাতা: রহিম উদ্দিন</p></div>
<div itemscope itemtype="https://schema.org/Person">
 <span itemprop="name">Micro Person</span>
 <span itemprop="jobTitle">Managing Director</span></div>
</body></html>"""

HUMANS = "/* TEAM */\nName: Human Person\nRole: Founder\n\nName: Second Human\nRole: Designer\n"
FEED = """<?xml version="1.0"?><rss><channel><item>
<dc:creator><![CDATA[Feed Writer]]></dc:creator></item></channel></rss>"""
WP_USERS = ('[{"name":"Wp Author","slug":"wp-author",'
            '"link":"https://wp.example/author/wp-author/"}]')
ROBOTS = "User-agent: *\nSitemap: https://wp.example/sitemap.xml\n"
SITEMAP = ("<urlset><url><loc>https://wp.example/leadership/</loc></url>"
           "</urlset>")
LEADERSHIP = """<!DOCTYPE html><html><body>
<p>Leadership Person, Chairman</p></body></html>"""


def wp_fetcher(users_status=200):
    pages = {"/": WP_HOME, "/our-team": TEAM, "/humans.txt": HUMANS,
             "/feed": FEED, "/robots.txt": ROBOTS,
             "/sitemap.xml": SITEMAP, "/leadership/": LEADERSHIP,
             "/leadership": LEADERSHIP}
    base = make_fetcher(pages)

    def fetch(url, timeout=8.0):
        from urllib.parse import urlparse
        if urlparse(url).path.rstrip("/").endswith("/wp-json/wp/v2/users"):
            if users_status != 200:
                return {"status": users_status, "url": url,
                        "content_type": "application/json", "text": "",
                        "error": f"HTTP {users_status}"}
            return {"status": 200, "url": url,
                    "content_type": "application/json", "text": WP_USERS}
        return base(url, timeout)
    return fetch


class StrengthenedDiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.result = check_business("wp.example", fetcher=wp_fetcher())

    def test_wp_users_public_author_not_owner(self):
        authors = {a["name"]: a for a in self.result["published_authors"]}
        self.assertIn("Wp Author", authors)
        self.assertEqual(authors["Wp Author"]["slug"], "wp-author")
        self.assertFalse(authors["Wp Author"]["matches_published_owner"])
        self.assertNotIn("Wp Author",
                         [p["name"] for p in self.result["people"]])
        self.assertEqual(
            self.result["wordpress"]["users_endpoint_status"], 200)

    def test_wp_users_403_respected(self):
        result = check_business("wp.example", fetcher=wp_fetcher(403))
        self.assertEqual(
            result["wordpress"]["users_endpoint_status"], 403)
        self.assertTrue(any("not publicly accessible" in n
                            for n in result["notes"]))
        self.assertNotIn("Wp Author",
                         [a["name"] for a in result["published_authors"]])

    def test_meta_author_and_twitter_handle(self):
        authors = [a["name"] for a in self.result["published_authors"]]
        self.assertIn("Meta Author", authors)
        self.assertIn("Feed Writer", authors)
        urls = [s["url"] for s in self.result["social_links"]]
        self.assertIn("https://x.com/wpbiz", urls)

    def test_team_card_microdata_and_bangla(self):
        people = {p["name"]: p for p in self.result["people"]}
        self.assertEqual(people["Sara Khan"]["designation"],
                         "Chief Executive Officer")
        self.assertEqual(people["Micro Person"]["designation"],
                         "Managing Director")
        self.assertEqual(people["Micro Person"]["confidence"], "high")
        self.assertIn("রহিম উদ্দিন", people)

    def test_humans_txt_and_proprietor_pattern(self):
        people = {p["name"]: p for p in self.result["people"]}
        self.assertEqual(people["Human Person"]["designation"], "Founder")
        self.assertEqual(people["Kamal Uddin"]["designation"], "Proprietor")

    def test_sitemap_discovery(self):
        people = {p["name"]: p for p in self.result["people"]}
        self.assertIn("Leadership Person", people)

    def test_sources_merged(self):
        for person in self.result["people"]:
            self.assertTrue(person["sources"])
            self.assertIn(person["source"], person["sources"])

    def test_rdap_registrant_organization_only(self):
        def rdap_fetch(url):
            return {"entities": [{"roles": ["registrant"],
                                  "vcardArray": ["vcard", [
                                      ["fn", {}, "text", "Jane Doe"],
                                      ["org", {}, "text", "Acme Widgets Ltd"]]]}]}
        result = check_business("acme.example", fetcher=FULL,
                                rdap_fetcher=rdap_fetch)
        self.assertEqual(result["registrant_organization"]["name"],
                         "Acme Widgets Ltd")
        self.assertIn("Acme Widgets Ltd", lead_csv(result))

    def test_rdap_privacy_protected_hidden(self):
        def rdap_fetch(url):
            return {"entities": [{"roles": ["registrant"],
                                  "vcardArray": ["vcard", [
                                      ["fn", {}, "text", "REDACTED FOR PRIVACY"],
                                      ["org", {}, "text", "Contact Privacy Inc"]]]}]}
        result = check_business("acme.example", fetcher=FULL,
                                rdap_fetcher=rdap_fetch)
        self.assertIsNone(result["registrant_organization"])

    def test_authors_in_html_dashboard(self):
        from osint_toolkit.report import html_report
        page = html_report(self.result, "Public business information")
        self.assertIn("Published Authors", page)
        self.assertIn("Wp Author", page)
        self.assertIn("not assumed to be the owner", page)


class WpRedirectTests(unittest.TestCase):
    def test_wp_users_redirect_not_parsed_as_page(self):
        base = wp_fetcher()

        def fetch(url, timeout=8.0):
            from urllib.parse import urlparse
            if urlparse(url).path.rstrip("/").endswith("/wp-json/wp/v2/users"):
                return {"status": 200, "url": "https://wp.example/",
                        "content_type": "text/html", "text": WP_HOME}
            return base(url, timeout)
        result = check_business("wp.example", fetcher=fetch)
        self.assertTrue(any("redirected away" in n
                            for n in result["notes"]))
        self.assertNotIn("Wp Author",
                         [a["name"] for a in result["published_authors"]])
