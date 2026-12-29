import contextlib
import http.client
import io
import json
import os
import tempfile
import threading
import time
import unittest

from canaryforge.cli import main
from canaryforge.listener import append_hit, make_hit_record
from canaryforge.tokens import load_registry


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.registry = os.path.join(self.tmp.name, "registry.json")
        self.log = os.path.join(self.tmp.name, "hits.log")

    def tearDown(self):
        self.tmp.cleanup()

    def create_url(self, note="test"):
        code, out, _ = run_cli([
            "create", "url", "--base-url", "http://127.0.0.1:8787",
            "--note", note, "--registry", self.registry, "--json"])
        self.assertEqual(code, 0)
        return json.loads(out)

    def test_create_url_registers_token(self):
        entry = self.create_url()
        self.assertEqual(entry["type"], "url")
        self.assertTrue(entry["url"].endswith("/t/" + entry["id"]))
        stored = load_registry(self.registry)["tokens"]
        self.assertEqual([t["id"] for t in stored], [entry["id"]])

    def test_create_dns(self):
        code, out, _ = run_cli([
            "create", "dns", "--domain", "example.com",
            "--registry", self.registry])
        self.assertEqual(code, 0)
        self.assertIn(".canary.example.com", out)
        self.assertIn("authoritative DNS", out)

    def test_create_file_writes_decoy_and_registers(self):
        out_path = os.path.join(self.tmp.name, "credentials.txt")
        code, out, _ = run_cli([
            "create", "file", "--kind", "credentials",
            "--out", out_path, "--base-url", "http://127.0.0.1:8787",
            "--note", "share decoy", "--registry", self.registry])
        self.assertEqual(code, 0)
        with open(out_path) as handle:
            content = handle.read()
        entry = load_registry(self.registry)["tokens"][0]
        self.assertIn(entry["id"], content)
        self.assertIn(entry["url"], content)
        self.assertEqual(entry["location"], out_path)

    def test_create_file_refuses_overwrite_without_force(self):
        out_path = os.path.join(self.tmp.name, "existing.txt")
        with open(out_path, "w") as handle:
            handle.write("real data")
        code, _, err = run_cli([
            "create", "file", "--out", out_path,
            "--registry", self.registry])
        self.assertEqual(code, 1)
        self.assertIn("refusing to overwrite", err)
        with open(out_path) as handle:
            self.assertEqual(handle.read(), "real data")

    def test_create_file_without_base_url_warns(self):
        out_path = os.path.join(self.tmp.name, "config.env")
        code, out, _ = run_cli([
            "create", "file", "--kind", "config", "--out", out_path,
            "--registry", self.registry])
        self.assertEqual(code, 0)
        self.assertIn("no trigger URL", out)

    def test_list_empty_and_populated(self):
        code, out, _ = run_cli(["list", "--registry", self.registry])
        self.assertEqual(code, 0)
        self.assertIn("no tokens registered", out)
        entry = self.create_url()
        code, out, _ = run_cli(["list", "--registry", self.registry])
        self.assertEqual(code, 0)
        self.assertIn(entry["id"], out)
        self.assertIn("1 token(s) registered", out)

    def test_list_json(self):
        entry = self.create_url()
        code, out, _ = run_cli(
            ["list", "--registry", self.registry, "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)[0]["id"], entry["id"])

    def test_check_reports_trigger(self):
        entry = self.create_url(note="wiki link")
        append_hit(self.log, make_hit_record(
            "GET", "/t/" + entry["id"], "10.0.0.9", "some-agent"))
        code, out, _ = run_cli([
            "check", "--log", self.log, "--registry", self.registry])
        self.assertEqual(code, 0)
        self.assertIn("TRIGGERED", out)
        self.assertIn(entry["id"], out)
        self.assertIn("10.0.0.9", out)
        self.assertIn("tokens triggered  : 1", out)

    def test_check_json_quiet(self):
        self.create_url()
        append_hit(self.log, make_hit_record("GET", "/", "10.0.0.1", ""))
        code, out, _ = run_cli([
            "check", "--log", self.log, "--registry", self.registry,
            "--json"])
        self.assertEqual(code, 0)
        summary = json.loads(out)
        self.assertEqual(summary["triggered"], [])
        self.assertEqual(len(summary["quiet"]), 1)

    def test_check_missing_log_is_friendly_error(self):
        code, _, err = run_cli([
            "check", "--log", os.path.join(self.tmp.name, "nope.log"),
            "--registry", self.registry])
        self.assertEqual(code, 1)
        self.assertIn("error:", err)
        self.assertNotIn("Traceback", err)

    def test_bad_base_url_is_friendly_error(self):
        code, _, err = run_cli([
            "create", "url", "--base-url", "not-a-url",
            "--registry", self.registry])
        self.assertEqual(code, 1)
        self.assertIn("error:", err)
        self.assertNotIn("Traceback", err)

    def test_no_command_is_usage_error(self):
        code, out, _ = run_cli([])
        self.assertEqual(code, 2)
        self.assertIn("usage:", out)

    def test_create_without_type_is_usage_error(self):
        code, _, err = run_cli(["create"])
        self.assertEqual(code, 2)
        self.assertIn("create file|url|dns", err)

    def test_unknown_flag_is_usage_error_exit_2(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli(["list", "--bogus"])
        self.assertEqual(ctx.exception.code, 2)

    def test_port_out_of_range_is_usage_error_exit_2(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli(["serve", "--port", "70000"])
        self.assertEqual(ctx.exception.code, 2)

    def test_version(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli(["--version"])
        self.assertEqual(ctx.exception.code, 0)

    def test_help_has_examples(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as ctx:
                main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("examples:", out.getvalue())

    def test_serve_end_to_end_with_max_hits(self):
        entry = self.create_url()
        result = {}

        def run_serve():
            result["code"] = main([
                "serve", "--host", "127.0.0.1", "--port", "18787",
                "--log", self.log, "--max-hits", "1", "--json"])

        thread = threading.Thread(target=run_serve, daemon=True)
        thread.start()
        # Wait for the listener, then trigger the token once.
        deadline = time.time() + 10
        while True:
            try:
                conn = http.client.HTTPConnection("127.0.0.1", 18787,
                                                  timeout=2)
                conn.request("GET", "/t/" + entry["id"],
                             headers={"User-Agent": "e2e-test"})
                response = conn.getresponse()
                response.read()
                conn.close()
                break
            except OSError:
                if time.time() > deadline:
                    self.fail("listener did not start")
                time.sleep(0.05)
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(result.get("code"), 0)
        code, out, _ = run_cli([
            "check", "--log", self.log, "--registry", self.registry])
        self.assertEqual(code, 0)
        self.assertIn("TRIGGERED", out)


if __name__ == "__main__":
    unittest.main()
