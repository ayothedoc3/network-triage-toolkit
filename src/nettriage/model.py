"""Data model shared by the checks, the diagnosis rules and the report writers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

OK, WARN, FAIL, SKIP = "ok", "warn", "fail", "skip"
SEVERITY_ORDER = {OK: 0, SKIP: 0, WARN: 1, FAIL: 2}


@dataclass
class Target:
    """One thing to test. Only ``host`` is required; the other fields switch checks on."""

    name: str
    host: str
    port: int | None = None
    url: str | None = None
    tls: bool = False


@dataclass
class CheckResult:
    check: str  # dns | tcp | latency | ping | http | tls | traceroute
    status: str  # ok | warn | fail | skip
    detail: str
    duration_ms: float | None = None
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "check": self.check,
            "status": self.status,
            "detail": self.detail,
            "duration_ms": None if self.duration_ms is None else round(self.duration_ms, 2),
            "data": self.data,
        }


@dataclass
class Diagnosis:
    severity: str  # ok | warn | fail
    summary: str
    likely_causes: list[str] = field(default_factory=list)
    next_steps: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity,
            "summary": self.summary,
            "likely_causes": self.likely_causes,
            "next_steps": self.next_steps,
        }


@dataclass
class TargetReport:
    target: Target
    results: list[CheckResult]
    diagnosis: Diagnosis

    def result(self, check: str) -> CheckResult | None:
        return next((r for r in self.results if r.check == check), None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.target.name,
            "host": self.target.host,
            "port": self.target.port,
            "url": self.target.url,
            "diagnosis": self.diagnosis.to_dict(),
            "checks": [r.to_dict() for r in self.results],
        }
