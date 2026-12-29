import re
import unittest

from canaryforge.artifacts import (ArtifactError, canary_url,
                                   config_document, credentials_document,
                                   dns_hostname, render_file,
                                   validate_base_url, validate_domain)
from canaryforge.tokens import new_token_id


class UrlTests(unittest.TestCase):
    def test_canary_url_shape(self):
        token_id = new_token_id()
        self.assertEqual(
            canary_url("http://listener.example.com:8787/", token_id),
            "http://listener.example.com:8787/t/" + token_id)

    def test_base_url_path_prefix_kept(self):
        token_id = new_token_id()
        self.assertTrue(canary_url("https://example.com/canary", token_id)
                        .endswith("/canary/t/" + token_id))

    def test_bad_base_urls_rejected(self):
        for bad in ("", "example.com", "ftp://example.com",
                    "http://", "http://example.com/?x=1",
                    "http://example.com/#frag"):
            with self.assertRaises(ArtifactError, msg=bad):
                validate_base_url(bad)


class DnsTests(unittest.TestCase):
    def test_hostname_shape(self):
        token_id = new_token_id()
        self.assertEqual(dns_hostname("Example.COM.", token_id),
                         token_id + ".canary.example.com")

    def test_token_label_within_dns_limits(self):
        label = dns_hostname("example.com", new_token_id()).split(".")[0]
        self.assertLessEqual(len(label), 63)

    def test_bad_domains_rejected(self):
        for bad in ("", "localhost", "-bad.example.com",
                    "bad_domain.example.com", "exa mple.com",
                    "example..com", ".example.com"):
            with self.assertRaises(ArtifactError, msg=bad):
                validate_domain(bad)


class DecoyTests(unittest.TestCase):
    def test_credentials_embeds_token_and_url(self):
        token_id = new_token_id()
        url = canary_url("http://127.0.0.1:8787", token_id)
        doc = credentials_document(token_id, url)
        self.assertIn(token_id, doc)
        self.assertIn(url, doc)

    def test_config_embeds_token_and_url(self):
        token_id = new_token_id()
        url = canary_url("http://127.0.0.1:8787", token_id)
        doc = config_document(token_id, url)
        self.assertIn(token_id, doc)
        self.assertIn("ADMIN_PANEL_URL=" + url, doc)

    def test_decoys_without_url_have_no_url_line(self):
        token_id = new_token_id()
        self.assertNotIn("http", credentials_document(token_id))
        self.assertNotIn("ADMIN_PANEL_URL", config_document(token_id))

    def test_fake_secrets_differ_between_generations(self):
        token_id = new_token_id()
        self.assertNotEqual(credentials_document(token_id),
                            credentials_document(token_id))
        self.assertNotEqual(config_document(token_id),
                            config_document(token_id))

    def test_no_real_provider_key_formats(self):
        # Decoys must not resemble leaked real provider keys.
        patterns = [r"AKIA[0-9A-Z]{16}", r"ghp_[A-Za-z0-9]{20,}",
                    r"github_pat_", r"sk-[A-Za-z0-9]{20,}",
                    r"xox[baprs]-", r"-----BEGIN"]
        for _ in range(20):
            doc = credentials_document(new_token_id()) + \
                config_document(new_token_id())
            for pattern in patterns:
                self.assertIsNone(re.search(pattern, doc), pattern)

    def test_render_unknown_kind_rejected(self):
        with self.assertRaises(ArtifactError):
            render_file("spreadsheet", new_token_id())


if __name__ == "__main__":
    unittest.main()
