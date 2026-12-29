"""Token identifiers and the local registry of planted tokens.

Token IDs are 128 bits from the ``secrets`` module (the operating
system CSPRNG), hex-encoded to 32 characters. That makes an ID
unguessable in practice and safe to use as a URL path segment or a
single DNS label. The registry is a local JSON file; it is the only
record of which tokens exist and where they were planted, so treat
it as sensitive and keep it off the systems being monitored.
"""

import json
import os
import re
import secrets
import tempfile
from datetime import datetime, timezone

TOKEN_BYTES = 16                 # 128 bits of entropy
TOKEN_ID_RE = re.compile(r"^[0-9a-f]{32}$")
TOKEN_TYPES = ("file", "url", "dns")
DEFAULT_REGISTRY = "canaryforge-registry.json"
REGISTRY_VERSION = 1


class RegistryError(Exception):
    """A registry problem the user can fix (bad file, duplicate id)."""


def new_token_id():
    """Return a fresh 128-bit token id as 32 lowercase hex characters."""
    return secrets.token_hex(TOKEN_BYTES)


def is_token_id(value):
    return isinstance(value, str) and bool(TOKEN_ID_RE.match(value))


def utc_now_iso():
    """Current UTC time as an ISO 8601 string with a Z suffix."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def empty_registry():
    return {"version": REGISTRY_VERSION, "tokens": []}


def load_registry(path):
    """Load the registry at *path*; a missing file means no tokens yet.

    Raises RegistryError with a one-line message on unreadable or
    malformed content instead of leaking a traceback to the user.
    """
    if not os.path.exists(path):
        return empty_registry()
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except OSError as exc:
        raise RegistryError("cannot read registry %s: %s" % (path, exc))
    except ValueError:
        raise RegistryError(
            "registry %s is not valid JSON; fix or remove it" % path)
    if not isinstance(data, dict) or not isinstance(
            data.get("tokens"), list):
        raise RegistryError(
            "registry %s has an unexpected structure" % path)
    for entry in data["tokens"]:
        if not isinstance(entry, dict) or not is_token_id(entry.get("id")):
            raise RegistryError(
                "registry %s contains a malformed token entry" % path)
    data.setdefault("version", REGISTRY_VERSION)
    return data


def save_registry(path, registry):
    """Write the registry atomically (temp file + rename), mode 0600.

    The registry records where decoys are planted; if an intruder can
    read it, the canaries are worthless, so it is owner-only by
    default on POSIX systems.
    """
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".canaryforge-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(registry, handle, indent=2)
            handle.write("\n")
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, path)
    except OSError as exc:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise RegistryError("cannot write registry %s: %s" % (path, exc))


def add_token(registry, entry):
    """Append *entry* to the registry, rejecting duplicate ids."""
    if any(t["id"] == entry["id"] for t in registry["tokens"]):
        raise RegistryError("token id %s already exists" % entry["id"])
    registry["tokens"].append(entry)
    return entry


def unique_token_id(registry):
    """Generate an id that is not already in the registry.

    A collision at 128 bits is astronomically unlikely; the check
    exists so the invariant 'one id, one planted location' holds by
    construction rather than by probability alone.
    """
    existing = {t["id"] for t in registry["tokens"]}
    while True:
        candidate = new_token_id()
        if candidate not in existing:
            return candidate


def make_entry(token_id, token_type, note, location, **extra):
    entry = {
        "id": token_id,
        "type": token_type,
        "created": utc_now_iso(),
        "note": note or "",
        "location": location or "",
    }
    entry.update(extra)
    return entry
