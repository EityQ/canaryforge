"""Decoy artifact generation: fake credential documents, fake config
files, canary URLs, and DNS canary hostnames.

Every secret value in a decoy is freshly generated with ``secrets``
and is valid for nothing: no real credential is ever written, and the
values deliberately avoid real provider key formats (no ``AKIA...``
AWS-style keys, no ``ghp_...`` GitHub-style tokens) so the decoy does
not trip third-party secret scanners or resemble a leaked real key.

Trigger semantics, honestly stated: opening or copying a decoy file
does not by itself signal anything. The observable trigger is use of
the canary URL embedded in the file (or resolution of the DNS canary
hostname). See the README Methodology section.
"""

import re
import secrets
import string
from urllib.parse import urlsplit

FILE_KINDS = ("credentials", "config")
_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


class ArtifactError(Exception):
    """Invalid user input for artifact generation."""


def _fake_password(length=18):
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def _fake_hex_secret(nbytes=24):
    return secrets.token_hex(nbytes)


def validate_base_url(base_url):
    """Validate the listener base URL a canary URL will hang off.

    Must be an http(s) URL with a host; any path prefix is kept.
    Returns the URL without a trailing slash.
    """
    parts = urlsplit(base_url or "")
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ArtifactError(
            "base URL must look like http://host:port or "
            "https://host (got %r)" % (base_url,))
    if parts.query or parts.fragment:
        raise ArtifactError("base URL must not contain a query or fragment")
    return base_url.rstrip("/")


def canary_url(base_url, token_id):
    """The trigger URL for a token: <base>/t/<id>."""
    return "%s/t/%s" % (validate_base_url(base_url), token_id)


def validate_domain(domain):
    """Validate a domain the user controls, for DNS canaries.

    Lowercase DNS labels only. This performs no lookup and contacts
    no external service; it is purely syntactic validation.
    """
    domain = (domain or "").strip().lower().rstrip(".")
    labels = domain.split(".")
    if len(labels) < 2 or len(domain) > 253:
        raise ArtifactError(
            "domain must be a full domain you control, "
            "e.g. example.com (got %r)" % (domain,))
    if any(not _LABEL_RE.match(label) for label in labels):
        raise ArtifactError("invalid domain %r" % (domain,))
    return domain


def dns_hostname(domain, token_id):
    """Unique canary hostname: <id>.canary.<domain>.

    The token id is 32 hex characters, a valid single DNS label.
    The fixed ``canary`` label lets one wildcard record
    (``*.canary.<domain>``) cover every token under that domain.
    """
    return "%s.canary.%s" % (token_id, validate_domain(domain))


def credentials_document(token_id, url=None):
    """A plausible internal credentials document with fake secrets."""
    lines = [
        "Internal service credentials",
        "=============================",
        "",
        "Keep this file private. Rotate after any staff change.",
        "",
        "Database (primary)",
        "  host:     db-internal.local:5432",
        "  database: production",
        "  username: app_service",
        "  password: %s" % _fake_password(),
        "",
        "Admin panel",
        "  username: admin",
        "  password: %s" % _fake_password(),
    ]
    if url:
        lines.append("  url:      %s" % url)
    lines += [
        "",
        "Backup storage",
        "  bucket:   internal-backups",
        "  access key: %s" % _fake_hex_secret(12),
        "  secret key: %s" % _fake_hex_secret(24),
        "",
        "VPN gateway",
        "  host:     vpn-internal.local",
        "  username: ops",
        "  password: %s" % _fake_password(),
        "",
        "Reference: %s" % token_id,
        "",
    ]
    return "\n".join(lines)


def config_document(token_id, url=None):
    """A plausible .env-style config file with fake secrets."""
    lines = [
        "# Application configuration - production",
        "# Do not commit. Rotate secrets after any staff change.",
        "",
        "APP_ENV=production",
        "APP_DEBUG=false",
        "DATABASE_URL=postgres://app_service:%s@db-internal.local:5432/production"
        % _fake_password(),
        "SESSION_SECRET=%s" % _fake_hex_secret(32),
        "API_KEY=%s" % _fake_hex_secret(24),
        "BACKUP_ACCESS_KEY=%s" % _fake_hex_secret(12),
        "BACKUP_SECRET_KEY=%s" % _fake_hex_secret(24),
        "SMTP_HOST=mail-internal.local",
        "SMTP_USERNAME=notifications",
        "SMTP_PASSWORD=%s" % _fake_password(),
    ]
    if url:
        lines.append("ADMIN_PANEL_URL=%s" % url)
    lines += [
        "BUILD_REFERENCE=%s" % token_id,
        "",
    ]
    return "\n".join(lines)


def render_file(kind, token_id, url=None):
    if kind == "credentials":
        return credentials_document(token_id, url)
    if kind == "config":
        return config_document(token_id, url)
    raise ArtifactError(
        "unknown file kind %r (choose: %s)" % (kind, ", ".join(FILE_KINDS)))


DEFAULT_FILENAMES = {
    "credentials": "credentials.txt",
    "config": "config.env",
}
