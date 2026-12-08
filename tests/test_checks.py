import errno
import socket
import ssl
import subprocess
import threading
from datetime import UTC, datetime

import pytest

from nettriage import checks

PING_LINUX = """PING example.com (93.184.216.34) 56(84) bytes of data.
--- example.com ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 2003ms
rtt min/avg/max/mdev = 10.100/12.300/15.500/2.000 ms
"""

TRACE_STALLED = """traceroute to 10.9.9.9 (10.9.9.9), 6 hops max
 1  192.168.1.1  1.1 ms
 2  10.0.0.1  5.2 ms
 3  * * *
 4  * * *
"""


def test_dns_ip_literal_is_skipped():
    assert checks.check_dns("192.0.2.1").status == "skip"


def test_dns_success_and_failure_with_injected_resolver():
    ok = checks.check_dns("a.test", lambda *a, **k: [(0, 0, 0, "", ("203.0.113.5", 0))])
    assert ok.status == "ok" and ok.data["addresses"] == ["203.0.113.5"]

    def broken(*a, **k):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    bad = checks.check_dns("b.test", broken)
    assert bad.status == "fail" and "Could not resolve" in bad.detail


def test_tcp_open_and_refused(http_server, closed_port):
    assert checks.check_tcp("127.0.0.1", http_server).status == "ok"
    res = checks.check_tcp("127.0.0.1", closed_port)
    assert res.status == "fail" and res.data["kind"] == "refused"


@pytest.mark.parametrize(
    ("exc", "kind"),
    [
        (ConnectionRefusedError(), "refused"),
        (TimeoutError(), "timeout"),
        (OSError(errno.ENETUNREACH, "x"), "unreachable"),
        (OSError(errno.EHOSTUNREACH, "x"), "unreachable"),
        (OSError(errno.EIO, "x"), "other"),
    ],
)
def test_classify_connect_error(exc, kind):
    assert checks.classify_connect_error(exc) == kind


def test_tcp_timeout_is_classified(monkeypatch):
    def slow(*a, **k):
        raise TimeoutError("timed out")

    monkeypatch.setattr(checks.socket, "create_connection", slow)
    res = checks.check_tcp("203.0.113.1", 80, timeout=0.1)
    assert res.data["kind"] == "timeout"


def test_summarize_rtts_with_loss():
    stats = checks.summarize_rtts([10.0, 20.0, 30.0], attempts=4)
    assert stats["avg_ms"] == 20.0 and stats["loss_pct"] == 25.0 and stats["max_ms"] == 30.0
    assert checks.summarize_rtts([], 3) == {"loss_pct": 100.0}


def test_latency_against_local_server(http_server):
    res = checks.check_latency("127.0.0.1", http_server, samples=3)
    assert res.status == "ok" and res.data["loss_pct"] == 0.0


def test_latency_all_lost(closed_port):
    assert checks.check_latency("127.0.0.1", closed_port, samples=2).status == "fail"


def test_parse_ping_output():
    assert checks.parse_ping_output(PING_LINUX) == {
        "loss_pct": 0.0,
        "min_ms": 10.1,
        "avg_ms": 12.3,
        "max_ms": 15.5,
    }


def test_ping_reports_loss_with_fake_runner(monkeypatch):
    monkeypatch.setattr(checks.shutil, "which", lambda name: "/bin/ping")
    out = PING_LINUX.replace("0% packet loss", "33% packet loss")
    fake = lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout=out, stderr="")  # noqa: E731
    res = checks.check_ping("example.com", runner=fake)
    assert res.status == "warn" and res.data["loss_pct"] == 33.0


def test_ping_skipped_when_missing(monkeypatch):
    monkeypatch.setattr(checks.shutil, "which", lambda name: None)
    assert checks.check_ping("x").status == "skip"


@pytest.mark.parametrize(
    ("path", "status", "code"),
    [("/ok", "ok", 200), ("/redirect", "ok", 301), ("/missing", "warn", 404), ("/boom", "fail", 500)],
)
def test_http_status_mapping(http_server, path, status, code):
    res = checks.check_http(f"http://127.0.0.1:{http_server}{path}")
    assert res.status == status and res.data["status_code"] == code


def test_http_connection_refused(closed_port):
    res = checks.check_http(f"http://127.0.0.1:{closed_port}/")
    assert res.status == "fail" and res.data["kind"] == "error"


def test_http_rejects_bad_url():
    assert checks.check_http("ftp://example.com").status == "fail"


def test_days_until_expiry_is_exact():
    now = datetime(2027, 1, 1, tzinfo=UTC)
    assert checks.days_until_expiry("Jan 11 00:00:00 2027 GMT", now) == pytest.approx(10.0)
    assert checks.days_until_expiry("Dec 30 00:00:00 2026 GMT", now) == pytest.approx(-2.0)


def _make_cert(tmp_path, days):
    import shutil

    if not shutil.which("openssl"):
        pytest.skip("openssl not available")
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(crt),
            "-subj",
            "/CN=localhost",
            "-days",
            str(days),
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    return key, crt


def _serve_tls(key, crt):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(crt), str(key))
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    stop = threading.Event()

    def loop():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except (TimeoutError, OSError):
                continue
            try:
                ctx.wrap_socket(conn, server_side=True).close()
            except (ssl.SSLError, OSError):
                conn.close()

    threading.Thread(target=loop, daemon=True).start()
    return srv, stop


def test_tls_expiring_soon_warns_and_long_lived_is_ok(tmp_path):
    key, crt = _make_cert(tmp_path, 5)
    srv, stop = _serve_tls(key, crt)
    try:
        res = checks.check_tls("127.0.0.1", srv.getsockname()[1], warn_days=14, cafile=str(crt))
        assert res.status == "warn" and 3.5 < res.data["days_left"] < 5.1
        ok = checks.check_tls("127.0.0.1", srv.getsockname()[1], warn_days=2, cafile=str(crt))
        assert ok.status == "ok"
    finally:
        stop.set()
        srv.close()


def test_tls_untrusted_self_signed_is_flagged(tmp_path):
    key, crt = _make_cert(tmp_path, 30)
    srv, stop = _serve_tls(key, crt)
    try:
        res = checks.check_tls("127.0.0.1", srv.getsockname()[1])  # system CAs do not trust it
        assert res.status == "fail" and res.data["kind"] == "untrusted"
    finally:
        stop.set()
        srv.close()


def test_parse_traceroute_finds_where_replies_stop():
    assert checks.parse_traceroute(TRACE_STALLED) == {"hops": 4, "last_reply_hop": 2}


def test_traceroute_warns_on_stall(monkeypatch):
    monkeypatch.setattr(checks.shutil, "which", lambda n: "/usr/bin/traceroute")
    fake = lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout=TRACE_STALLED, stderr="")  # noqa: E731
    res = checks.check_traceroute("10.9.9.9", runner=fake)
    assert res.status == "warn" and "last reply from hop 2" in res.detail
