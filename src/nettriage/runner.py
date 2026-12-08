"""Run the right checks for each target and assemble reports."""

from __future__ import annotations

import socket
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import checks
from .diagnose import diagnose_target
from .model import FAIL, Target, TargetReport


def load_targets(path: str | Path) -> list[Target]:
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    targets = []
    for i, raw in enumerate(data.get("target", []), 1):
        if "host" not in raw and "url" not in raw:
            raise ValueError(f"target #{i} needs a 'host' or a 'url'")
        host = raw.get("host") or checks.urlsplit(raw["url"]).hostname
        port = raw.get("port")
        url = raw.get("url")
        if port is None and url:
            parts = checks.urlsplit(url)
            port = parts.port or (443 if parts.scheme == "https" else 80)
        targets.append(
            Target(
                name=raw.get("name", host),
                host=host,
                port=port,
                url=url,
                tls=bool(raw.get("tls", bool(url and url.startswith("https")))),
            )
        )
    if not targets:
        raise ValueError("no [[target]] entries found")
    return targets


def triage_target(
    target: Target,
    timeout: float = 3.0,
    use_ping: bool = False,
    traceroute: str = "auto",
    resolver=socket.getaddrinfo,
) -> TargetReport:
    results = [checks.check_dns(target.host, resolver)]
    dns_failed = results[0].status == FAIL
    tcp_failed = False
    if target.port and not dns_failed:
        tcp = checks.check_tcp(target.host, target.port, timeout)
        results.append(tcp)
        tcp_failed = tcp.status == FAIL
        if not tcp_failed:
            results.append(checks.check_latency(target.host, target.port, timeout=timeout))
            if target.tls:
                results.append(checks.check_tls(target.host, target.port, timeout=timeout))
    if target.url and not dns_failed and not tcp_failed:
        results.append(checks.check_http(target.url, timeout=timeout))
    if use_ping and not dns_failed:
        results.append(checks.check_ping(target.host))
    failed_network = any(r.status == FAIL and r.check in {"tcp", "ping"} for r in results)
    if not dns_failed and (traceroute == "always" or (traceroute == "auto" and failed_network)):
        results.append(checks.check_traceroute(target.host))
    return TargetReport(target, results, diagnose_target(results))


def run_all(
    targets: list[Target],
    timeout: float = 3.0,
    use_ping: bool = False,
    traceroute: str = "auto",
    resolver=socket.getaddrinfo,
) -> list[TargetReport]:
    with ThreadPoolExecutor(max_workers=min(8, len(targets))) as pool:
        return list(pool.map(lambda t: triage_target(t, timeout, use_ping, traceroute, resolver), targets))
