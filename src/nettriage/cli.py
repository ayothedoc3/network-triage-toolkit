"""Command line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .demo import demo_resolver, demo_targets
from .model import Target
from .report import overall_severity, to_json, to_markdown
from .runner import load_targets, run_all

EXIT = {"ok": 0, "warn": 1, "fail": 2}


def _parse_hostport(text: str) -> Target:
    if text.startswith(("http://", "https://")):
        from urllib.parse import urlsplit

        p = urlsplit(text)
        return Target(
            text,
            p.hostname or text,
            p.port or (443 if p.scheme == "https" else 80),
            text,
            p.scheme == "https",
        )
    host, _, port = text.partition(":")
    return Target(text, host, int(port) if port else None)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="nettriage", description="Layered connectivity triage with ticket-ready output."
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--format", choices=["md", "json"], default="md")
        sp.add_argument("-o", "--output", help="write the report to this file")
        sp.add_argument("--timeout", type=float, default=3.0, help="per-check timeout (s)")
        sp.add_argument("--ping", action="store_true", help="also run the system ping")
        sp.add_argument("--traceroute", choices=["off", "auto", "always"], default="auto")

    run = sub.add_parser("run", help="run all targets from a TOML file")
    run.add_argument("targets_file")
    common(run)
    check = sub.add_parser("check", help="quick check of host[:port] or a URL")
    check.add_argument("target", nargs="+")
    common(check)
    demo = sub.add_parser("demo", help="offline demo against local servers that fail on purpose")
    common(demo)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    def go(targets: list[Target], **kw) -> int:
        reports = run_all(targets, args.timeout, args.ping, args.traceroute, **kw)
        text = to_json(reports) if args.format == "json" else to_markdown(reports)
        if args.output:
            Path(args.output).write_text(text, encoding="utf-8")
            print(f"Report written to {args.output}", file=sys.stderr)
        else:
            print(text)
        return EXIT[overall_severity(reports)]

    if args.command == "run":
        return go(load_targets(args.targets_file))
    if args.command == "check":
        return go([_parse_hostport(t) for t in args.target])
    with demo_targets() as targets:
        return go(targets, resolver=demo_resolver)


if __name__ == "__main__":
    sys.exit(main())
