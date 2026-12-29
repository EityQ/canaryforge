"""canaryforge command line interface.

Commands:
  create file|url|dns   generate a canary token and register it
  list                   show registered tokens
  serve                  run the local HTTP listener, log hits
  check                  report which tokens have triggered

Defensive use only: plant tokens in systems you own, point them at a
listener you run, and treat a trigger as a signal to investigate.
"""

import argparse
import json
import os
import sys

from . import __version__
from .artifacts import (DEFAULT_FILENAMES, FILE_KINDS, ArtifactError,
                        canary_url, dns_hostname, render_file)
from .listener import DEFAULT_LOG, parse_log, serve, summarize_hits
from .tokens import (DEFAULT_REGISTRY, RegistryError, add_token,
                     load_registry, make_entry, save_registry,
                     unique_token_id)


def _bounded_int(low, high, name):
    def parse(value):
        try:
            number = int(value)
        except ValueError:
            raise argparse.ArgumentTypeError("%s must be an integer" % name)
        if not low <= number <= high:
            raise argparse.ArgumentTypeError(
                "%s must be between %d and %d" % (name, low, high))
        return number
    return parse


def _add_registry_arg(parser):
    parser.add_argument(
        "--registry", default=DEFAULT_REGISTRY,
        help="registry JSON file (default: %(default)s)")


def _add_json_arg(parser):
    parser.add_argument("--json", action="store_true",
                        help="print the result as JSON")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="canaryforge",
        description="Generate canary tokens (decoy files, canary URLs, "
        "DNS canary hostnames) for systems you own, run a local "
        "listener, and see which tokens triggered. Defensive use "
        "only; nothing contacts a third-party service.",
        epilog="examples:\n"
        "  canaryforge create file --kind credentials "
        "--base-url http://listener.example.com:8787 "
        "--note \"file share decoy\"\n"
        "  canaryforge create url --base-url https://listener.example.com "
        "--note \"wiki page link\"\n"
        "  canaryforge create dns --domain example.com "
        "--note \"planted in build config\"\n"
        "  canaryforge serve --port 8787\n"
        "  canaryforge list\n"
        "  canaryforge check",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version",
                        version="canaryforge %s" % __version__)
    sub = parser.add_subparsers(dest="command")

    create = sub.add_parser(
        "create", help="generate and register a canary token",
        description="Generate a canary token, write its artifact if "
        "any, and record it in the local registry.")
    create_sub = create.add_subparsers(dest="create_type")

    c_file = create_sub.add_parser(
        "file", help="decoy file with fake secrets and a canary URL",
        description="Write a decoy file (fake credentials document or "
        "fake config) embedding a unique token. With --base-url the "
        "file also embeds the canary URL that triggers the listener "
        "when visited; without it the file is a passive decoy whose "
        "use cannot be observed by this tool.")
    c_file.add_argument("--kind", choices=FILE_KINDS,
                        default="credentials",
                        help="decoy kind (default: credentials)")
    c_file.add_argument("--out", default=None,
                        help="where to write the decoy "
                        "(default: credentials.txt or config.env)")
    c_file.add_argument("--base-url", default=None,
                        help="your listener base URL, e.g. "
                        "http://listener.example.com:8787; embeds the "
                        "trigger URL in the decoy")
    c_file.add_argument("--note", default="",
                        help="where/why this token is planted")
    c_file.add_argument("--force", action="store_true",
                        help="overwrite --out if it already exists")
    _add_registry_arg(c_file)
    _add_json_arg(c_file)

    c_url = create_sub.add_parser(
        "url", help="canary URL pointing at your listener",
        description="Generate a unique URL on your own listener. "
        "Any request to it is logged as a trigger.")
    c_url.add_argument("--base-url", required=True,
                       help="your listener base URL, e.g. "
                       "http://listener.example.com:8787")
    c_url.add_argument("--note", default="",
                       help="where/why this token is planted")
    _add_registry_arg(c_url)
    _add_json_arg(c_url)

    c_dns = create_sub.add_parser(
        "dns", help="unique hostname under a domain you control",
        description="Generate a unique hostname label under your own "
        "domain. This tool makes no DNS queries and contacts no "
        "external service; detection comes from your authoritative "
        "DNS logs (see README).")
    c_dns.add_argument("--domain", required=True,
                       help="a domain you control, e.g. example.com")
    c_dns.add_argument("--note", default="",
                       help="where/why this token is planted")
    _add_registry_arg(c_dns)
    _add_json_arg(c_dns)

    list_cmd = sub.add_parser(
        "list", help="list registered tokens",
        description="List every token in the local registry.")
    _add_registry_arg(list_cmd)
    _add_json_arg(list_cmd)

    serve_cmd = sub.add_parser(
        "serve", help="run the local HTTP listener and log hits",
        description="Run the canary listener. Every request is "
        "appended to the hit log as one JSON line (timestamp, source "
        "IP, user-agent, token id). Plain HTTP; put it behind your "
        "own TLS reverse proxy if it faces untrusted networks.")
    serve_cmd.add_argument("--host", default="127.0.0.1",
                           help="address to bind (default: 127.0.0.1; "
                           "use 0.0.0.0 to listen on all interfaces)")
    serve_cmd.add_argument("--port", type=_bounded_int(0, 65535, "port"),
                           default=8787,
                           help="port to bind (default: 8787; 0 picks "
                           "an ephemeral port)")
    serve_cmd.add_argument("--log", default=DEFAULT_LOG,
                           help="hit log file to append to "
                           "(default: %(default)s)")
    serve_cmd.add_argument("--max-hits",
                           type=_bounded_int(1, 1000000, "max-hits"),
                           default=None,
                           help="exit after this many hits "
                           "(default: run until Ctrl-C)")
    _add_json_arg(serve_cmd)

    check = sub.add_parser(
        "check", help="report which tokens triggered",
        description="Parse the listener hit log and report which "
        "registered tokens triggered, when, and from where.")
    check.add_argument("--log", default=DEFAULT_LOG,
                       help="hit log file to parse "
                       "(default: %(default)s)")
    _add_registry_arg(check)
    _add_json_arg(check)

    return parser


def _print_entry(entry, extra_lines=()):
    print("token id   %s" % entry["id"])
    print("type       %s" % entry["type"])
    if entry.get("kind"):
        print("kind       %s" % entry["kind"])
    print("location   %s" % (entry["location"] or "-"))
    if entry.get("url"):
        print("url        %s" % entry["url"])
    if entry.get("hostname"):
        print("hostname   %s" % entry["hostname"])
    print("created    %s" % entry["created"])
    print("note       %s" % (entry["note"] or "-"))
    for line in extra_lines:
        print(line)


def _emit(args, entry, extra_lines=()):
    if args.json:
        print(json.dumps(entry, indent=2))
    else:
        _print_entry(entry, extra_lines)


def cmd_create_file(args):
    registry = load_registry(args.registry)
    token_id = unique_token_id(registry)
    url = canary_url(args.base_url, token_id) if args.base_url else None
    out = args.out or DEFAULT_FILENAMES[args.kind]
    if os.path.exists(out) and not args.force:
        print("error: %s already exists; refusing to overwrite "
              "(use --force or --out)" % out, file=sys.stderr)
        return 1
    content = render_file(args.kind, token_id, url)
    try:
        with open(out, "w", encoding="utf-8") as handle:
            handle.write(content)
    except OSError as exc:
        print("error: cannot write %s: %s" % (out, exc), file=sys.stderr)
        return 1
    entry = make_entry(token_id, "file", args.note, out,
                       kind=args.kind, url=url)
    add_token(registry, entry)
    save_registry(args.registry, registry)
    extra = []
    if not url:
        extra.append("warning    no --base-url given: this decoy has no "
                     "trigger URL, so its use cannot be observed")
    _emit(args, entry, extra)
    return 0


def cmd_create_url(args):
    registry = load_registry(args.registry)
    token_id = unique_token_id(registry)
    url = canary_url(args.base_url, token_id)
    entry = make_entry(token_id, "url", args.note, url, url=url)
    add_token(registry, entry)
    save_registry(args.registry, registry)
    _emit(args, entry)
    return 0


def cmd_create_dns(args):
    registry = load_registry(args.registry)
    token_id = unique_token_id(registry)
    hostname = dns_hostname(args.domain, token_id)
    entry = make_entry(token_id, "dns", args.note, hostname,
                       hostname=hostname)
    add_token(registry, entry)
    save_registry(args.registry, registry)
    extra = [
        "next step  point a wildcard record *.canary.%s at a host you "
        "control and watch your authoritative DNS query logs for this "
        "exact hostname; canaryforge itself makes no DNS queries"
        % args.domain.strip().lower().rstrip("."),
    ]
    _emit(args, entry, extra)
    return 0


def cmd_list(args):
    registry = load_registry(args.registry)
    tokens = registry["tokens"]
    if args.json:
        print(json.dumps(tokens, indent=2))
        return 0
    if not tokens:
        print("no tokens registered in %s" % args.registry)
        return 0
    for entry in tokens:
        print("%s  %-4s  %s  %s" % (
            entry["id"], entry["type"], entry["created"],
            entry["location"] or "-"))
        if entry.get("note"):
            print("%s  note: %s" % (" " * 32, entry["note"]))
    print("%d token(s) registered" % len(tokens))
    return 0


def cmd_serve(args):
    def on_hit(record):
        print("hit %s  %s  %s  token=%s" % (
            record["timestamp"], record["source_ip"], record["method"],
            record["token_id"] or "-"), flush=True)

    if not args.json:
        print("listening on http://%s:%d  logging hits to %s "
              "(Ctrl-C to stop)" % (args.host, args.port, args.log),
              flush=True)
    try:
        hits = serve(args.host, args.port, args.log,
                     on_hit=None if args.json else on_hit,
                     max_hits=args.max_hits)
    except OSError as exc:
        print("error: cannot listen on %s:%d: %s"
              % (args.host, args.port, exc), file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps({"host": args.host, "port": args.port,
                          "log": args.log, "hits": hits}, indent=2))
    else:
        print("stopped; %d hit(s) logged to %s" % (hits, args.log))
    return 0


def cmd_check(args):
    registry = load_registry(args.registry)
    try:
        records, malformed = parse_log(args.log)
    except OSError as exc:
        print("error: cannot read hit log %s: %s (has the listener "
              "run yet?)" % (args.log, exc), file=sys.stderr)
        return 1
    summary = summarize_hits(registry, records)
    summary["malformed_lines"] = malformed
    if args.json:
        print(json.dumps(summary, indent=2))
        return 0
    if summary["triggered"]:
        for item in summary["triggered"]:
            print("TRIGGERED  %s  (%s)" % (item["id"], item["type"]))
            print("  location   %s" % (item["location"] or "-"))
            if item["note"]:
                print("  note       %s" % item["note"])
            print("  hits       %d  first %s  last %s"
                  % (item["hits"], item["first_seen"], item["last_seen"]))
            print("  sources    %s" % ", ".join(item["source_ips"]))
            for agent in item["user_agents"]:
                print("  user-agent %s" % agent)
    else:
        print("no registered token has triggered")
    print("")
    print("tokens registered : %d" % len(registry["tokens"]))
    print("tokens triggered  : %d" % len(summary["triggered"]))
    print("tokens quiet      : %d" % len(summary["quiet"]))
    print("total hits logged : %d (%d without a token id, "
          "%d unknown token id(s), %d malformed line(s) skipped)"
          % (summary["total_hits"], summary["non_token_hits"],
             len(summary["unknown_token_hits"]), malformed))
    return 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "create":
            if args.create_type == "file":
                return cmd_create_file(args)
            if args.create_type == "url":
                return cmd_create_url(args)
            if args.create_type == "dns":
                return cmd_create_dns(args)
            print("error: choose a token type: create file|url|dns "
                  "(see: canaryforge create --help)", file=sys.stderr)
            return 2
        if args.command == "list":
            return cmd_list(args)
        if args.command == "serve":
            return cmd_serve(args)
        if args.command == "check":
            return cmd_check(args)
    except (RegistryError, ArtifactError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
