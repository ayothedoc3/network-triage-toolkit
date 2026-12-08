"""Individual network checks. Standard library only.

Every check returns a :class:`CheckResult` and never raises for network errors: a failure
is data, not an exception, because the whole point is to describe what is broken.
"""

from __future__ import annotations

import errno
import http.client
import ipaddress
import re
import shutil
import socket
import ssl
import statistics
import subprocess
import time
from datetime import UTC, datetime
from urllib.parse import urlsplit

from .model import FAIL, OK, SKIP, WARN, CheckResult


def _ms(start: float) -> float:
    return (time.perf_counter() - start) * 1000


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


# --------------------------------------------------------------------------- DNS
def check_dns(host: str, resolver=socket.getaddrinfo) -> CheckResult:
    if is_ip(host):
        return CheckResult("dns", SKIP, "Target is an IP literal; no name resolution needed.")
    start = time.perf_counter()
    try:
        infos = resolver(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return CheckResult(
            "dns",
            FAIL,
            f"Could not resolve {host}: {exc.strerror or exc}",
            _ms(start),
            {"error_code": exc.errno},
        )
    except OSError as exc:  # resolver unreachable, etc.
        return CheckResult("dns", FAIL, f"Resolver error for {host}: {exc}", _ms(start))
    addrs = sorted({info[4][0] for info in infos})
    return CheckResult("dns", OK, f"{host} -> {', '.join(addrs)}", _ms(start), {"addresses": addrs})


# --------------------------------------------------------------------------- TCP
def classify_connect_error(exc: BaseException) -> str:
    """Map a socket exception to refused | timeout | unreachable | other."""
    if isinstance(exc, ConnectionRefusedError):
        return "refused"
    if isinstance(exc, TimeoutError | socket.timeout):
        return "timeout"
    code = getattr(exc, "errno", None)
    if code in {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN, errno.EHOSTDOWN}:
        return "unreachable"
    if code == errno.ECONNREFUSED:
        return "refused"
    if code == errno.ETIMEDOUT:
        return "timeout"
    return "other"


def check_tcp(host: str, port: int, timeout: float = 3.0) -> CheckResult:
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except OSError as exc:
        kind = classify_connect_error(exc)
        words = {
            "refused": "connection refused (host answered, nothing is listening)",
            "timeout": f"no answer within {timeout:g}s (packets likely dropped)",
            "unreachable": "no route to host/network",
            "other": str(exc),
        }[kind]
        return CheckResult("tcp", FAIL, f"{host}:{port} {words}", _ms(start), {"kind": kind})
    elapsed = _ms(start)
    return CheckResult("tcp", OK, f"{host}:{port} accepted a connection in {elapsed:.1f} ms", elapsed)


# --------------------------------------------------------------------------- latency
def summarize_rtts(samples: list[float], attempts: int) -> dict[str, float]:
    """Pure helper: min/avg/max/jitter and loss from a list of RTTs in ms."""
    loss = (attempts - len(samples)) / attempts * 100 if attempts else 100.0
    if not samples:
        return {"loss_pct": round(loss, 1)}
    return {
        "min_ms": round(min(samples), 2),
        "avg_ms": round(statistics.fmean(samples), 2),
        "max_ms": round(max(samples), 2),
        "jitter_ms": round(statistics.pstdev(samples), 2) if len(samples) > 1 else 0.0,
        "loss_pct": round(loss, 1),
    }


def check_latency(
    host: str, port: int, samples: int = 5, timeout: float = 2.0, warn_ms: float = 200.0
) -> CheckResult:
    """Latency/jitter/loss measured with repeated TCP handshakes (works without raw sockets)."""
    rtts: list[float] = []
    for _ in range(samples):
        start = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                rtts.append(_ms(start))
        except OSError:
            pass
        time.sleep(0.02)
    stats = summarize_rtts(rtts, samples)
    if not rtts:
        return CheckResult("latency", FAIL, f"0/{samples} handshakes succeeded", None, stats)
    detail = (
        f"avg {stats['avg_ms']} ms, min {stats['min_ms']}, max {stats['max_ms']}, "
        f"jitter {stats['jitter_ms']} ms, loss {stats['loss_pct']}% ({samples} handshakes)"
    )
    status = WARN if stats["avg_ms"] > warn_ms or stats["loss_pct"] > 0 else OK
    return CheckResult("latency", status, detail, None, stats)


_PING_SUMMARY = re.compile(r"=\s*([\d.]+)/([\d.]+)/([\d.]+)(?:/([\d.]+))?\s*ms")
_PING_LOSS = re.compile(r"([\d.]+)%\s*packet loss")


def parse_ping_output(text: str) -> dict[str, float]:
    """Parse Linux/macOS ``ping`` summary lines into numbers."""
    out: dict[str, float] = {}
    if m := _PING_LOSS.search(text):
        out["loss_pct"] = float(m.group(1))
    if m := _PING_SUMMARY.search(text):
        out.update(min_ms=float(m.group(1)), avg_ms=float(m.group(2)), max_ms=float(m.group(3)))
    return out


def check_ping(host: str, count: int = 3, timeout: int = 2, runner=subprocess.run) -> CheckResult:
    """Wrapper around the system ``ping`` (ICMP needs the OS tool; skipped if absent)."""
    exe = shutil.which("ping")
    if not exe:
        return CheckResult("ping", SKIP, "ping is not installed on this machine.")
    try:
        proc = runner(
            [exe, "-c", str(count), "-W", str(timeout), host],
            capture_output=True,
            text=True,
            timeout=count * (timeout + 1) + 5,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return CheckResult("ping", FAIL, "ping did not finish in time")
    stats = parse_ping_output(proc.stdout)
    if not stats or stats.get("loss_pct", 100) >= 100:
        return CheckResult("ping", FAIL, "No ICMP replies (may be blocked by a firewall).", None, stats)
    status = WARN if stats["loss_pct"] > 0 else OK
    return CheckResult(
        "ping", status, f"avg {stats.get('avg_ms')} ms, loss {stats['loss_pct']}%", None, stats
    )


# --------------------------------------------------------------------------- HTTP
def check_http(url: str, timeout: float = 5.0) -> CheckResult:
    """One request, redirects not followed so a 301/302 is reported as what it is."""
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return CheckResult("http", FAIL, f"Unsupported URL: {url}")
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    cls = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    start = time.perf_counter()
    try:
        conn = cls(parts.hostname, parts.port, timeout=timeout)
        conn.request("GET", path, headers={"User-Agent": "network-triage-toolkit/0.1"})
        resp = conn.getresponse()
        resp.read(1024)
        status, reason, location = resp.status, resp.reason, resp.getheader("Location")
        conn.close()
    except ssl.SSLError as exc:
        return CheckResult("http", FAIL, f"TLS error talking to {url}: {exc}", _ms(start))
    except TimeoutError:
        return CheckResult(
            "http", FAIL, f"{url} timed out after {timeout:g}s", _ms(start), {"kind": "timeout"}
        )
    except (OSError, http.client.HTTPException) as exc:
        return CheckResult("http", FAIL, f"{url} request failed: {exc}", _ms(start), {"kind": "error"})
    elapsed = _ms(start)
    data = {"status_code": status, "location": location}
    detail = f"HTTP {status} {reason} in {elapsed:.0f} ms"
    if location:
        detail += f" -> {location}"
    if status >= 500:
        return CheckResult("http", FAIL, detail, elapsed, data)
    if status >= 400:
        return CheckResult("http", WARN, detail, elapsed, data)
    return CheckResult("http", OK, detail, elapsed, data)


# --------------------------------------------------------------------------- TLS
def days_until_expiry(not_after: str, now: datetime | None = None) -> float:
    """``not_after`` is the OpenSSL format from ``getpeercert()``, e.g. 'Jun  1 12:00:00 2027 GMT'."""
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=UTC)
    return (expires - (now or datetime.now(UTC))).total_seconds() / 86400


def check_tls(
    host: str, port: int = 443, warn_days: int = 14, timeout: float = 5.0, cafile: str | None = None
) -> CheckResult:
    ctx = ssl.create_default_context(cafile=cafile)
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                version = tls.version()
    except ssl.SSLCertVerificationError as exc:
        reason = exc.verify_message or str(exc)
        kind = (
            "expired"
            if "expired" in reason.lower()
            else ("hostname" if "hostname" in reason.lower() or "match" in reason.lower() else "untrusted")
        )
        return CheckResult("tls", FAIL, f"Certificate rejected: {reason}", _ms(start), {"kind": kind})
    except (ssl.SSLError, OSError) as exc:
        return CheckResult("tls", FAIL, f"TLS handshake failed: {exc}", _ms(start), {"kind": "handshake"})
    days = days_until_expiry(cert["notAfter"])
    data = {"not_after": cert["notAfter"], "days_left": round(days, 1), "protocol": version}
    if days < 0:
        return CheckResult(
            "tls",
            FAIL,
            f"Certificate expired {abs(days):.0f} days ago",
            _ms(start),
            {**data, "kind": "expired"},
        )
    status = WARN if days < warn_days else OK
    return CheckResult("tls", status, f"Valid, expires in {days:.0f} days ({version})", _ms(start), data)


# --------------------------------------------------------------------------- traceroute
_HOP = re.compile(r"^\s*(\d+)\??:?\s+(.*)$")


def parse_traceroute(text: str) -> dict[str, int | None]:
    """Count hops and find the last hop that answered (non-``*`` line)."""
    hops = last_reply = 0
    for line in text.splitlines():
        m = _HOP.match(line)
        if not m:
            continue
        hops = int(m.group(1))
        if re.search(r"\d+\.\d+\.\d+\.\d+|[0-9a-f]*:[0-9a-f:]+", m.group(2)):
            last_reply = hops
    return {"hops": hops or None, "last_reply_hop": last_reply or None}


def check_traceroute(host: str, max_hops: int = 12, runner=subprocess.run) -> CheckResult:
    exe = shutil.which("traceroute")
    cmd = [exe, "-n", "-m", str(max_hops), "-w", "1", "-q", "1", host] if exe else None
    if not cmd and (tp := shutil.which("tracepath")):
        cmd = [tp, "-n", "-m", str(max_hops), host]
    if not cmd:
        return CheckResult("traceroute", SKIP, "traceroute/tracepath not installed.")
    try:
        proc = runner(cmd, capture_output=True, text=True, timeout=max_hops * 3 + 10, check=False)
    except subprocess.TimeoutExpired:
        return CheckResult("traceroute", WARN, "traceroute did not finish in time")
    info = parse_traceroute(proc.stdout)
    if not info["hops"]:
        return CheckResult("traceroute", WARN, "traceroute produced no hop data", None, info)
    detail = f"{info['hops']} hops tried, last reply from hop {info['last_reply_hop'] or 'none'}"
    stalled = info["last_reply_hop"] is not None and info["last_reply_hop"] < info["hops"]
    return CheckResult("traceroute", WARN if stalled else OK, detail, None, info)
