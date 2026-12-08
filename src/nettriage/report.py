"""Ticket-ready Markdown and JSON output."""

from __future__ import annotations

import json
import platform
import socket
from datetime import UTC, datetime

from .diagnose import overall_hints
from .model import SEVERITY_ORDER, TargetReport

ICON = {"ok": "OK", "warn": "WARN", "fail": "FAIL", "skip": "skip"}


def overall_severity(reports: list[TargetReport]) -> str:
    worst = max((SEVERITY_ORDER[r.diagnosis.severity] for r in reports), default=0)
    return {0: "ok", 1: "warn", 2: "fail"}[worst]


def _meta(now: datetime | None) -> dict[str, str]:
    now = now or datetime.now(UTC)
    return {
        "generated_utc": now.strftime("%Y-%m-%d %H:%M:%S"),
        "from_host": socket.gethostname(),
        "platform": platform.platform(),
    }


def to_json(reports: list[TargetReport], now: datetime | None = None) -> str:
    doc = {
        **_meta(now),
        "overall": overall_severity(reports),
        "cross_target_hints": overall_hints(reports),
        "targets": [r.to_dict() for r in reports],
    }
    return json.dumps(doc, indent=2)


def to_markdown(reports: list[TargetReport], now: datetime | None = None) -> str:
    meta = _meta(now)
    sev = overall_severity(reports)
    lines = [
        f"# Connectivity triage: {ICON[sev]}",
        "",
        f"- **Generated (UTC):** {meta['generated_utc']}",
        f"- **Run from:** `{meta['from_host']}` ({meta['platform']})",
        f"- **Targets:** {len(reports)} "
        f"({sum(r.diagnosis.severity == 'fail' for r in reports)} failing, "
        f"{sum(r.diagnosis.severity == 'warn' for r in reports)} warning)",
        "",
        "## Summary",
        "",
        "| Target | Result | Finding |",
        "|---|---|---|",
    ]
    for r in reports:
        lines.append(f"| {r.target.name} | {ICON[r.diagnosis.severity]} | {r.diagnosis.summary} |")
    hints = overall_hints(reports)
    if hints:
        lines += ["", "## Cross-target observations", ""] + [f"- {h}" for h in hints]
    lines += ["", "## Details"]
    for r in reports:
        t = r.target
        where = f"`{t.host}{':' + str(t.port) if t.port else ''}`"
        lines += ["", f"### {t.name} ({where}): {ICON[r.diagnosis.severity]}", ""]
        lines += ["| Check | Status | Detail |", "|---|---|---|"]
        for res in r.results:
            lines.append(f"| {res.check} | {ICON[res.status]} | {res.detail} |")
        d = r.diagnosis
        if d.severity != "ok":
            lines += ["", "**Likely cause(s)**"] + [f"- {c}" for c in d.likely_causes]
            lines += ["", "**Suggested next steps**"] + [f"- {s}" for s in d.next_steps]
    lines += [
        "",
        "## Ticket text",
        "",
        "```text",
        f"Connectivity check run {meta['generated_utc']} UTC from {meta['from_host']}.",
    ]
    for r in reports:
        lines.append(f"- {r.target.name}: {ICON[r.diagnosis.severity]} - {r.diagnosis.summary}")
    lines += [
        "Hints are likely causes only; confirm with the next steps above before changing anything.",
        "```",
        "",
    ]
    return "\n".join(lines)
