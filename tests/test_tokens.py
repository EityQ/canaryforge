import json
import os
import stat
import tempfile
import unittest

from canaryforge.tokens import (TOKEN_BYTES, RegistryError, add_token,
                                empty_registry, is_token_id,
                                load_registry, make_entry, new_token_id,
                                save_registry, unique_token_id)


class TokenIdTests(unittest.TestCase):
    def test_format_is_32_lowercase_hex(self):
        for _ in range(50):
            token_id = new_token_id()
            self.assertEqual(len(token_id), 32)
            self.assertTrue(is_token_id(token_id))

    def test_entropy_is_128_bits(self):
        self.assertEqual(TOKEN_BYTES * 8, 128)

    def test_ids_do_not_repeat_in_sample(self):
        ids = {new_token_id() for _ in range(1000)}
        self.assertEqual(len(ids), 1000)

    def test_is_token_id_rejects_junk(self):
        for bad in ("", "xyz", "A" * 32, "g" * 32, "a" * 31,
                    "a" * 33, None, 42):
            self.assertFalse(is_token_id(bad), bad)


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "registry.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_missing_file_is_empty_registry(self):
        registry = load_registry(self.path)
        self.assertEqual(registry["tokens"], [])

    def test_roundtrip(self):
        registry = empty_registry()
        entry = make_entry(new_token_id(), "url", "note", "http://x/t/1",
                           url="http://x/t/1")
        add_token(registry, entry)
        save_registry(self.path, registry)
        loaded = load_registry(self.path)
        self.assertEqual(loaded["tokens"], [entry])

    def test_entry_has_required_fields(self):
        entry = make_entry(new_token_id(), "dns", "n", "host")
        for field in ("id", "type", "created", "note", "location"):
            self.assertIn(field, entry)
        self.assertTrue(entry["created"].endswith("Z"))

    def test_duplicate_id_rejected(self):
        registry = empty_registry()
        entry = make_entry(new_token_id(), "url", "", "")
        add_token(registry, entry)
        with self.assertRaises(RegistryError):
            add_token(registry, dict(entry))

    def test_unique_token_id_avoids_existing(self):
        registry = empty_registry()
        for _ in range(20):
            add_token(registry,
                      make_entry(unique_token_id(registry), "url", "", ""))
        ids = [t["id"] for t in registry["tokens"]]
        self.assertEqual(len(set(ids)), 20)

    def test_corrupt_json_is_friendly_error(self):
        with open(self.path, "w") as handle:
            handle.write("{not json")
        with self.assertRaises(RegistryError):
            load_registry(self.path)

    def test_wrong_structure_is_friendly_error(self):
        with open(self.path, "w") as handle:
            json.dump({"tokens": "nope"}, handle)
        with self.assertRaises(RegistryError):
            load_registry(self.path)

    def test_malformed_entry_is_friendly_error(self):
        with open(self.path, "w") as handle:
            json.dump({"tokens": [{"id": "bad"}]}, handle)
        with self.assertRaises(RegistryError):
            load_registry(self.path)

    @unittest.skipUnless(os.name == "posix", "POSIX permissions only")
    def test_registry_saved_owner_only(self):
        save_registry(self.path, empty_registry())
        mode = stat.S_IMODE(os.stat(self.path).st_mode)
        self.assertEqual(mode, 0o600)


if __name__ == "__main__":
    unittest.main()
