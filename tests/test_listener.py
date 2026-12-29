import http.client
import json
import os
import tempfile
import threading
import unittest

from canaryforge.listener import (CanaryServer, append_hit,
                                  extract_token_id, make_hit_record,
                                  parse_log, summarize_hits)
from canaryforge.tokens import empty_registry, make_entry, new_token_id


class ExtractTests(unittest.TestCase):
    def test_token_path(self):
        token_id = new_token_id()
        self.assertEqual(extract_token_id("/t/" + token_id), token_id)
        self.assertEqual(extract_token_id("/t/" + token_id + "/extra"),
                         token_id)
        self.assertEqual(extract_token_id("/t/" + token_id + "?x=1"),
                         token_id)

    def test_non_token_paths(self):
        for path in ("/", "/t/", "/t/short", "/other/" + new_token_id(),
                     "", None):
            self.assertIsNone(extract_token_id(path), path)


class LogParsingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = os.path.join(self.tmp.name, "hits.log")

    def tearDown(self):
        self.tmp.cleanup()

    def test_append_and_parse_roundtrip(self):
        record = make_hit_record("GET", "/t/" + new_token_id(),
                                 "127.0.0.1", "test-agent")
        append_hit(self.log, record)
        records, malformed = parse_log(self.log)
        self.assertEqual(records, [record])
        self.assertEqual(malformed, 0)

    def test_malformed_lines_counted_and_skipped(self):
        append_hit(self.log, make_hit_record("GET", "/", "127.0.0.1", ""))
        with open(self.log, "a") as handle:
            handle.write("not json\n\n{\"no_timestamp\": true}\n")
        records, malformed = parse_log(self.log)
        self.assertEqual(len(records), 1)
        self.assertEqual(malformed, 2)


class SummarizeTests(unittest.TestCase):
    def _registry_with(self, *entries):
        registry = empty_registry()
        registry["tokens"] = list(entries)
        return registry

    def test_triggered_quiet_and_unknown(self):
        hit_id, quiet_id = new_token_id(), new_token_id()
        registry = self._registry_with(
            make_entry(hit_id, "url", "wiki", "http://x"),
            make_entry(quiet_id, "dns", "", "host"))
        records = [
            make_hit_record("GET", "/t/" + hit_id, "10.0.0.1", "agent-a"),
            make_hit_record("GET", "/t/" + hit_id, "10.0.0.2", "agent-b"),
            make_hit_record("GET", "/t/" + new_token_id(), "10.0.0.3", ""),
            make_hit_record("GET", "/", "10.0.0.4", "scanner"),
        ]
        summary = summarize_hits(registry, records)
        self.assertEqual(len(summary["triggered"]), 1)
        item = summary["triggered"][0]
        self.assertEqual(item["id"], hit_id)
        self.assertEqual(item["hits"], 2)
        self.assertEqual(item["source_ips"], ["10.0.0.1", "10.0.0.2"])
        self.assertEqual(item["user_agents"], ["agent-a", "agent-b"])
        self.assertEqual(summary["quiet"], [quiet_id])
        self.assertEqual(len(summary["unknown_token_hits"]), 1)
        self.assertEqual(summary["total_hits"], 4)
        self.assertEqual(summary["non_token_hits"], 1)

    def test_no_hits_means_all_quiet(self):
        entry = make_entry(new_token_id(), "url", "", "")
        summary = summarize_hits(self._registry_with(entry), [])
        self.assertEqual(summary["triggered"], [])
        self.assertEqual(summary["quiet"], [entry["id"]])


class LiveListenerTests(unittest.TestCase):
    """Real HTTP against the listener on a localhost ephemeral port."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = os.path.join(self.tmp.name, "hits.log")
        self.server = CanaryServer(("127.0.0.1", 0), self.log)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.05},
            daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.tmp.cleanup()

    def _request(self, method, path, headers=None, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port,
                                          timeout=5)
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        data = response.read()
        conn.close()
        return response.status, data

    def test_token_hit_is_logged_with_fields(self):
        token_id = new_token_id()
        status, body = self._request(
            "GET", "/t/" + token_id, {"User-Agent": "unit-test-agent"})
        self.assertEqual(status, 200)
        self.assertEqual(body, b"ok\n")
        records, malformed = parse_log(self.log)
        self.assertEqual(malformed, 0)
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["token_id"], token_id)
        self.assertEqual(record["source_ip"], "127.0.0.1")
        self.assertEqual(record["user_agent"], "unit-test-agent")
        self.assertEqual(record["method"], "GET")
        self.assertTrue(record["timestamp"].endswith("Z"))

    def test_unknown_path_logged_without_token_and_same_response(self):
        status, body = self._request("GET", "/wp-admin/")
        self.assertEqual((status, body), (200, b"ok\n"))
        records, _ = parse_log(self.log)
        self.assertIsNone(records[0]["token_id"])
        self.assertEqual(records[0]["path"], "/wp-admin/")

    def test_post_hit_logged(self):
        token_id = new_token_id()
        status, _ = self._request("POST", "/t/" + token_id,
                                  body="x=1")
        self.assertEqual(status, 200)
        records, _ = parse_log(self.log)
        self.assertEqual(records[0]["method"], "POST")
        self.assertEqual(records[0]["token_id"], token_id)

    def test_log_lines_are_json(self):
        self._request("GET", "/")
        with open(self.log) as handle:
            for line in handle:
                json.loads(line)  # must not raise


if __name__ == "__main__":
    unittest.main()
