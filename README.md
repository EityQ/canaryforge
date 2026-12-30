<div align="center">

# canaryforge

**Canary tokens for systems you own: decoy files, canary URLs, and DNS canary hostnames, with a local listener that logs when one triggers.**

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-none-2EA44F?style=flat-square)
![Tests](https://img.shields.io/badge/Tests-53%2F53%20passing-2EA44F?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-58A6FF?style=flat-square)

</div>

A canary token is a decoy artifact planted where an intruder is
likely to find it and a legitimate user is not: a fake credentials
file on a share, a link in an internal wiki page nobody should open,
a hostname in a config file. Nobody has a reason to touch it, so any
interaction is a high-signal indication of unauthorized access.
canaryforge generates these tokens, keeps a local registry of where
each one is planted, and runs a small HTTP listener **on
infrastructure you control** that logs triggers. Nothing is sent to
any third-party service; there is no hosted callback, no account, and
no telemetry. Pure Python standard library, nothing to install.

Defensive use only: plant tokens in your own systems to detect
intrusion. Do not use canaryforge to track people or systems you do
not own.

## Overview

| Token type | Artifact | What triggers it |
| --- | --- | --- |
| `file` | Decoy credentials document or `.env`-style config with freshly generated fake secrets and an embedded canary URL | Someone visits the embedded URL |
| `url` | A unique URL on your own listener | Any HTTP request to that URL |
| `dns` | A unique hostname under a domain you control | A DNS lookup of that hostname, seen in your authoritative DNS logs |

Workflow: `create` a token and plant the artifact, `serve` the
listener, and `check` the hit log to see which tokens triggered,
when, and from where. `list` shows everything registered.

## Methodology

### Threat model and detection principle

Canary tokens are a deception-based detection control. They do not
prevent intrusion and they do not detect every intrusion; they
detect *interaction with a specific planted artifact*. Their value
comes from the asymmetry of legitimate use: because no authorized
workflow touches the artifact, the expected number of legitimate
triggers is zero, so a single trigger is worth investigating
immediately. This is the opposite of signature- or threshold-based
detection, where an alert is a probability statement. A canary
trigger is still not proof of compromise on its own (see
false positives below), but it is a strong, low-noise lead with a
precise timestamp and source.

### Token entropy and unguessability

Each token ID is 128 bits drawn from the operating system CSPRNG via
Python's `secrets` module, hex-encoded to 32 characters. 128 bits
makes guessing a valid ID computationally infeasible (an attacker
probing the listener would need on the order of 2^127 requests to
expect one hit), and accidental collision between two generated IDs
is negligible by the birthday bound (roughly 2^64 tokens before a
collision becomes likely); canaryforge additionally checks each new
ID against the registry, so uniqueness within your deployment holds
by construction. Hex encoding is deliberate: the ID is a valid URL
path segment and a valid single DNS label (32 characters, within the
63-character label limit), so the same ID scheme works for all three
token types. Because the ID is the only secret, treat a canary URL
or hostname as sensitive until planted: anyone who learns it can
trigger it deliberately.

### Trigger semantics, stated precisely

- **URL tokens** trigger on any HTTP request to
  `<your-base-url>/t/<id>`. The listener logs UTC timestamp, source
  IP, user-agent, method, and token ID as one JSON line per hit, and
  answers every request — token or not — with the same innocuous
  `200 ok`, so probing reveals nothing about which paths are tokens.
  Requests to unknown paths and invented token IDs are logged too,
  so reconnaissance against the listener itself is visible in
  `check` output.
- **File tokens** are decoys. Opening, copying, or exfiltrating the
  file does **not** by itself produce a signal — canaryforge has no
  agent on the monitored system and the file contains no code. The
  observable trigger is use of the canary URL embedded in the decoy
  (presented as, for example, an admin-panel URL). The fake
  credentials themselves are valid for nothing, and attempting them
  against some other service is not observable by this tool. A file
  created without `--base-url` is a passive decoy only, and
  canaryforge warns about this at creation time. All secret values
  in a decoy are freshly generated per file and deliberately avoid
  real provider key formats (no AWS- or GitHub-style key shapes), so
  a decoy does not resemble a leaked real credential or trip
  third-party secret scanners. No real credential is ever written.
- **DNS tokens** are unique hostnames of the form
  `<id>.canary.<your-domain>`. canaryforge makes no DNS queries and
  contacts no external service. Detection depends on your own
  authoritative DNS logging: point a wildcard record
  (`*.canary.<domain>`) at a host you control, plant the hostname
  where an intruder would resolve it, and watch your authoritative
  query logs for that exact name. The fixed `canary` label means one
  wildcard covers every token under the domain. Note that recursive
  resolver caching, DNS-over-HTTPS, and prefetching all affect
  whether and when a lookup reaches your authoritative server, and
  the source you observe is usually a recursive resolver, not the
  end host.

### False-positive considerations

A trigger means "something interacted with the artifact", not
automatically "an intruder did". Known benign triggers include:
your own testing; antivirus, EDR, backup, indexing, and
data-loss-prevention tooling that scans or follows links in files;
link-preview and URL-reputation services that fetch URLs found in
documents or messages; search crawlers if a token ends up somewhere
indexable; and colleagues who found the decoy and got curious.
Mitigations are operational: keep a note of exactly where each token
is planted (the registry `--note` field exists for this), exclude
canary paths from your own scanners where appropriate, and
correlate a trigger's timestamp, source IP, and user-agent with
your other logs before concluding compromise. Conversely, the
absence of a trigger proves nothing: an intruder who never touches
the artifact, works offline, or recognizes the decoy will not
trigger it. Canaries complement logging and monitoring; they do not
replace them.

### Listener and data handling

The listener is a minimal standard-library HTTP server. It speaks
plain HTTP: bind it to localhost, a private network, or behind your
own TLS-terminating reverse proxy if it must be reachable from
untrusted networks, and understand that a plain-HTTP canary URL
reveals the token ID to anyone on the network path. Hit logs contain
source IP addresses and user-agent strings, which may be personal
data; the log and registry are created owner-only (`0600`) on POSIX
systems, and both should be stored off the monitored systems — the
registry records where every decoy is planted, so an intruder who
reads it can simply avoid the canaries. canaryforge refuses to
overwrite an existing file when writing a decoy unless `--force` is
given, so it cannot silently destroy a real credentials file.

## Quick start

```bash
git clone https://github.com/EityQ/canaryforge
cd canaryforge

# 1. Create a decoy credentials file whose embedded URL points at
#    a listener you run, then plant the file where only an
#    intruder would look
python3 -m canaryforge create file --kind credentials \
    --out credentials.txt \
    --base-url http://listener.example.com:8787 \
    --note "decoy on the file share"

# 2. Run the listener (on a host you control)
python3 -m canaryforge serve --host 0.0.0.0 --port 8787

# 3. Later, see what triggered
python3 -m canaryforge check
python3 -m canaryforge list
```

Other token types:

```bash
# A bare canary URL, e.g. planted in an internal wiki page
python3 -m canaryforge create url \
    --base-url https://listener.example.com --note "wiki page link"

# A DNS canary hostname under a domain you control
python3 -m canaryforge create dns --domain example.com \
    --note "planted in build config"
```

## Example output

A real local run (listener on loopback; in production the base URL
is your own listener host):

```text
$ python3 -m canaryforge create file --kind credentials --out credentials.txt --base-url http://127.0.0.1:8787 --note "decoy on the file share"
token id   677765fbd22b6884a6fd9abc313f987f
type       file
kind       credentials
location   credentials.txt
url        http://127.0.0.1:8787/t/677765fbd22b6884a6fd9abc313f987f
created    2026-12-29T11:41:58Z
note       decoy on the file share

$ python3 -m canaryforge create dns --domain example.com --note "planted in build config"
token id   05dd483af1c86dfcf3ea0ed0eec3f8d1
type       dns
location   05dd483af1c86dfcf3ea0ed0eec3f8d1.canary.example.com
hostname   05dd483af1c86dfcf3ea0ed0eec3f8d1.canary.example.com
created    2026-12-29T11:41:58Z
note       planted in build config
next step  point a wildcard record *.canary.example.com at a host you control and watch your authoritative DNS query logs for this exact hostname; canaryforge itself makes no DNS queries
```

Then the listener was started and the decoy's URL requested once,
simulating an intruder following it:

```text
$ python3 -m canaryforge serve --port 8787 --max-hits 1
listening on http://127.0.0.1:8787  logging hits to canaryforge-hits.log (Ctrl-C to stop)
hit 2026-12-29T11:42:00Z  127.0.0.1  GET  token=677765fbd22b6884a6fd9abc313f987f
stopped; 1 hit(s) logged to canaryforge-hits.log

$ python3 -m canaryforge check
TRIGGERED  677765fbd22b6884a6fd9abc313f987f  (file)
  location   credentials.txt
  note       decoy on the file share
  hits       1  first 2026-12-29T11:42:00Z  last 2026-12-29T11:42:00Z
  sources    127.0.0.1
  user-agent Mozilla/5.0

tokens registered : 2
tokens triggered  : 1
tokens quiet      : 1
total hits logged : 1 (0 without a token id, 0 unknown token id(s), 0 malformed line(s) skipped)
```

## Commands and flags

| Command / flag | What it does |
| --- | --- |
| `canaryforge create file` | Write a decoy file and register its token |
| `canaryforge create url` | Generate a canary URL on your listener |
| `canaryforge create dns` | Generate a canary hostname under your domain |
| `canaryforge list` | List registered tokens |
| `canaryforge serve` | Run the local HTTP listener, append hits to the log |
| `canaryforge check` | Report which tokens triggered, when, and from where |
| `--kind credentials\|config` | Decoy file kind (default credentials) |
| `--out FILE` | Where to write the decoy (default credentials.txt / config.env) |
| `--base-url URL` | Your listener base URL; required for `create url`, embeds the trigger URL for `create file` |
| `--domain DOMAIN` | Domain you control, for `create dns` |
| `--note TEXT` | Where/why the token is planted, stored in the registry |
| `--force` | Overwrite `--out` if it already exists |
| `--host ADDR` | Listener bind address (default 127.0.0.1) |
| `--port N` | Listener port (default 8787; 0 = ephemeral) |
| `--max-hits N` | Exit the listener after N hits (default: run until Ctrl-C) |
| `--log FILE` | Hit log file (default canaryforge-hits.log) |
| `--registry FILE` | Registry JSON file (default canaryforge-registry.json) |
| `--json` | Print the result as JSON |
| `--version` | Print version |

Exit codes: `0` success, `1` runtime error, `2` usage error.
`check` exits `0` whether or not a token triggered; parse `--json`
output if you want to alert on triggers from a script.

## Honest limits

- **A file token only signals when its embedded URL is visited.**
  Reading or copying the decoy is invisible to this tool.
- **DNS detection is yours to wire up.** canaryforge generates the
  hostname; observing lookups requires your authoritative DNS logs.
- **The listener is plain HTTP and unauthenticated by design** —
  anyone who can reach it can log a hit. That is the point of a
  canary, but do not expose it expecting access control; use your
  own reverse proxy/TLS and network rules around it.
- **No alerting built in.** `check` is a report you run (or script
  with `--json`); there is no email/webhook notification.
- **Source IPs may be NAT, VPN, or proxy exits**, and user-agents
  are self-reported. Treat them as leads, not attribution.

## Tests

Full list of every test case: [TESTS.md](TESTS.md)

```bash
python3 -m unittest discover -s tests -t .
```

53/53 tests passing. Tests run fully offline; listener tests use
localhost ephemeral ports only, and no test contacts an external
service.

## Project layout

```text
canaryforge/
  tokens.py     128-bit token ids, local JSON registry
  artifacts.py  decoy documents, canary URLs, DNS hostnames
  listener.py   local HTTP listener, hit log parsing, trigger summary
  cli.py        create / list / serve / check commands
tests/
  test_tokens.py
  test_artifacts.py
  test_listener.py
  test_cli.py
```

## Roadmap

- Alerting hooks: run a user-supplied command or webhook on trigger
- Additional decoy kinds (fake SSH keypair note, fake cloud config)
- Token retirement: mark a token burned and exclude it from `check`
- Log rotation and a `--since` filter for `check`

Found a bug? DM `80qo` on Discord.

---

Built by EityQ. Discord: `80qo`
