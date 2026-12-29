"""The local canary listener and hit-log parsing.

``serve`` runs a minimal HTTP server (standard library only) that the
user runs on infrastructure they control. Every request is appended
to a local log file as one JSON object per line: timestamp (UTC),
source IP, user-agent, method, path, and the token id extracted from
a ``/t/<id>`` path (null for anything else). Requests to unknown
paths are logged too, so probing of the listener itself is visible.

The listener answers every request with the same innocuous
``200 ok`` so a trigger reveals nothing about which paths are tokens.
It speaks plain HTTP; put it behind your own TLS reverse proxy if it
must be reachable over untrusted networks.
"""

import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .tokens import is_token_id, utc_now_iso

DEFAULT_LOG = "canaryforge-hits.log"
_TOKEN_PATH_RE = re.compile(r"^/t/([0-9a-f]{32})(?:/.*)?$")


def extract_token_id(path):
    """Token id from a /t/<id> path, or None for any other path."""
    clean = urlsplit(path or "").path
    match = _TOKEN_PATH_RE.match(clean)
    if match and is_token_id(match.group(1)):
        return match.group(1)
    return None


def make_hit_record(method, path, source_ip, user_agent):
    return {
        "timestamp": utc_now_iso(),
        "source_ip": source_ip,
        "user_agent": user_agent or "",
        "method": method,
        "path": urlsplit(path or "").path,
        "token_id": extract_token_id(path),
    }


def append_hit(log_path, record):
    """Append one hit as a JSON line, creating the log if needed."""
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")


def parse_log(path):
    """Parse a hit log. Returns (records, malformed_line_count).

    Malformed lines are counted and skipped rather than aborting the
    whole check: a partially corrupted log should not hide the hits
    that are still readable. A missing log file is an error the
    caller reports (no listener has run yet, or the path is wrong).
    """
    records = []
    malformed = 0
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except ValueError:
                malformed += 1
                continue
            if not isinstance(record, dict) or "timestamp" not in record:
                malformed += 1
                continue
            records.append(record)
    return records, malformed


def summarize_hits(registry, records):
    """Join hit records against the registry.

    Returns a dict with per-token trigger summaries (only tokens that
    triggered), the ids of registered tokens that never triggered,
    and hits whose token id is not in the registry (stale tokens, or
    someone probing the listener with invented ids).
    """
    by_id = {}
    for record in records:
        token_id = record.get("token_id")
        if token_id:
            by_id.setdefault(token_id, []).append(record)

    triggered = []
    quiet = []
    for entry in registry["tokens"]:
        hits = by_id.get(entry["id"], [])
        if not hits:
            quiet.append(entry["id"])
            continue
        hits = sorted(hits, key=lambda r: r.get("timestamp", ""))
        triggered.append({
            "id": entry["id"],
            "type": entry.get("type", ""),
            "note": entry.get("note", ""),
            "location": entry.get("location", ""),
            "hits": len(hits),
            "first_seen": hits[0].get("timestamp", ""),
            "last_seen": hits[-1].get("timestamp", ""),
            "source_ips": sorted({h.get("source_ip", "") for h in hits}),
            "user_agents": sorted(
                {h.get("user_agent", "") for h in hits if h.get("user_agent")}),
        })

    known = {t["id"] for t in registry["tokens"]}
    unknown = [
        {"token_id": token_id, "hits": len(hits)}
        for token_id, hits in sorted(by_id.items())
        if token_id not in known
    ]
    return {
        "triggered": triggered,
        "quiet": quiet,
        "unknown_token_hits": unknown,
        "total_hits": len(records),
        "non_token_hits": sum(1 for r in records if not r.get("token_id")),
    }


class CanaryHandler(BaseHTTPRequestHandler):
    """Logs every request, answers everything with the same 200 ok."""

    server_version = "canaryforge"
    sys_version = ""

    def _handle(self):
        record = make_hit_record(
            self.command, self.path,
            self.client_address[0],
            self.headers.get("User-Agent", ""))
        # Drain any request body so the connection closes cleanly.
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > 0:
            self.rfile.read(min(length, 65536))
        self.server.record_hit(record)
        body = b"ok\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = _handle
    do_POST = _handle
    do_HEAD = _handle
    do_PUT = _handle
    do_DELETE = _handle

    def log_message(self, format, *args):
        pass  # hits go to the log file, not stderr


class CanaryServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, log_path, on_hit=None, max_hits=None):
        self.log_path = log_path
        self.on_hit = on_hit
        self.max_hits = max_hits
        self.hit_count = 0
        self._lock = threading.Lock()
        super().__init__(address, CanaryHandler)

    def record_hit(self, record):
        with self._lock:
            append_hit(self.log_path, record)
            self.hit_count += 1
            count = self.hit_count
        if self.on_hit:
            self.on_hit(record)
        if self.max_hits is not None and count >= self.max_hits:
            # shutdown() must not run in the serving thread itself.
            threading.Thread(target=self.shutdown, daemon=True).start()


def serve(host, port, log_path, on_hit=None, max_hits=None):
    """Run the listener until interrupted (or max_hits reached).

    Returns the number of hits recorded. Raises OSError if the
    address cannot be bound; the caller turns that into a friendly
    one-line error.
    """
    # Touch the log first so an unwritable path fails before binding.
    with open(log_path, "a", encoding="utf-8"):
        pass
    try:
        os.chmod(log_path, 0o600)
    except OSError:
        pass
    server = CanaryServer((host, port), log_path,
                          on_hit=on_hit, max_hits=max_hits)
    try:
        server.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return server.hit_count
