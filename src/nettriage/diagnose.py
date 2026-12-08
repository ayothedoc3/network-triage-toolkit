"""Rule-based diagnosis: walk the network stack bottom-up and stop at the first broken layer.

The order matters. A failed DNS lookup makes every later failure meaningless, so the first
broken layer is reported as the likely fault and the rest is context. The hints are
deliberately phrased as *likely* causes; they narrow the search, they do not prove anything.
"""

from __future__ import annotations

from .model import FAIL, OK, WARN, CheckResult, Diagnosis, TargetReport

_TCP_FAIL = {
    "refused": (
        "Host is reachable but nothing is listening on the port.",
        [
            "Service stopped, crashed or bound to a different port/interface.",
            "Host firewall sending an explicit REJECT.",
            "Wrong port in the ticket or in the client configuration.",
        ],
        [
            "On the server: `ss -ltnp | grep <port>` and check the service status/logs.",
            "Confirm the intended port with the application owner.",
        ],
    ),
    "timeout": (
        "Packets to the port are silently dropped (no answer, no reset).",
        [
            "Firewall, security group or ACL dropping the traffic.",
            "Routing problem or the host is powered off / unreachable.",
            "Upstream network or ISP path issue.",
        ],
        [
            "Run traceroute and note the last hop that answers.",
            "Test the same target from a second network to separate local from remote.",
            "Check firewall / security-group rules for this source and port.",
        ],
    ),
    "unreachable": (
        "The local machine has no route to the destination.",
        [
            "Local network down, VPN disconnected or wrong default gateway.",
            "Missing route to the destination subnet.",
        ],
        ["Check the local link, gateway and VPN state (`ip route`, `ip addr`)."],
    ),
    "other": (
        "TCP connection failed for an unclassified reason.",
        ["Unexpected socket error; see the check detail."],
        ["Retry with a higher --timeout and compare with another client."],
    ),
}

_TLS_FAIL = {
    "expired": (
        "The TLS certificate has expired.",
        ["Certificate was not renewed (renewal job failed or manual renewal missed)."],
        ["Renew and deploy the certificate; verify the full chain is served."],
    ),
    "hostname": (
        "The certificate does not match the hostname being used.",
        ["Wrong virtual host / default certificate served.", "Client uses an alias not on the SAN list."],
        ["Compare the certificate SAN list with the hostname; check SNI configuration."],
    ),
    "untrusted": (
        "The certificate chain is not trusted by this client.",
        [
            "Self-signed or private-CA certificate.",
            "Missing intermediate certificate on the server.",
            "TLS-inspecting proxy on the path.",
        ],
        ["Inspect the chain with `openssl s_client -connect host:443 -showcerts`."],
    ),
    "handshake": (
        "TLS handshake failed before a certificate could be checked.",
        ["Protocol/cipher mismatch or a non-TLS service on the port.", "Middlebox interfering."],
        ["Confirm the port speaks TLS and which protocol versions the server allows."],
    ),
}


def _bad(res: CheckResult | None) -> bool:
    return res is not None and res.status == FAIL


def diagnose_target(results: list[CheckResult]) -> Diagnosis:
    by = {r.check: r for r in results}
    dns, tcp, tls, http = by.get("dns"), by.get("tcp"), by.get("tls"), by.get("http")
    lat, ping = by.get("latency"), by.get("ping")

    if _bad(dns):
        return Diagnosis(
            FAIL,
            "Name resolution fails, so nothing further can be tested.",
            [
                "Hostname is mistyped or the DNS record was removed/expired.",
                "The configured resolver is down or filtering the name.",
                "Split-horizon DNS: the name only resolves on another network.",
            ],
            [
                "Query a different resolver: `dig <host> @1.1.1.1` vs the default one.",
                "Check the record exists at the authoritative servers (`dig NS`, `dig +trace`).",
            ],
        )
    if _bad(tcp):
        summary, causes, steps = _TCP_FAIL[tcp.data.get("kind", "other")]
        return Diagnosis(FAIL, summary, list(causes), list(steps))
    if _bad(tls):
        summary, causes, steps = _TLS_FAIL[tls.data.get("kind", "handshake")]
        return Diagnosis(FAIL, summary, list(causes), list(steps))
    if _bad(http):
        code = http.data.get("status_code")
        if code is None:
            return Diagnosis(
                FAIL,
                "TCP connects but the HTTP exchange fails (reset or timeout).",
                ["Application hung or overloaded.", "Reverse proxy/WAF cutting the connection."],
                ["Check application and proxy logs for the failing timestamp."],
            )
        hint = {
            502: "Reverse proxy cannot reach its upstream application.",
            503: "Service reports itself unavailable (overload, maintenance or no healthy backend).",
            504: "Upstream application is too slow; the proxy gave up waiting.",
        }.get(code, "The application returned a server-side error.")
        return Diagnosis(
            FAIL,
            f"Network path is fine; the service answers HTTP {code}.",
            [hint, "Recent deployment or dependency failure (database, queue, third party)."],
            [
                "Check application logs and the deployment history around the first failure.",
                "Escalate to the application owner with this report attached.",
            ],
        )

    warnings: list[str] = []
    causes: list[str] = []
    steps: list[str] = []
    if tls is not None and tls.status == WARN:
        warnings.append(f"TLS certificate expires soon ({tls.data.get('days_left')} days).")
        causes.append("Certificate renewal has not run yet.")
        steps.append("Schedule certificate renewal before expiry; check automated renewal.")
    if http is not None and http.status == WARN:
        code = http.data.get("status_code")
        warnings.append(f"HTTP {code} returned (client-side status).")
        causes.append(
            {
                401: "Authentication required: expected for protected URLs.",
                403: "Request refused: IP allow-list, WAF rule or missing permission.",
                404: "Path does not exist: wrong URL or the route was removed.",
                429: "Rate limiting is active for this client.",
            }.get(code, "Request rejected by the application.")
        )
        steps.append("Confirm the URL and credentials the user is actually using.")
    if lat is not None and lat.status == WARN:
        warnings.append("Latency is high or handshakes were lost.")
        causes.append("Congested or long network path, or an overloaded server.")
        steps.append("Repeat at a different time; compare with another network; run traceroute.")
    if ping is not None and ping.status == WARN:
        warnings.append("ICMP packet loss detected.")
        causes.append("Lossy link (Wi-Fi, congestion) or rate-limited ICMP.")

    if warnings:
        return Diagnosis(WARN, " ".join(warnings), causes, steps)
    return Diagnosis(OK, "No fault detected on any checked layer.")


def overall_hints(reports: list[TargetReport]) -> list[str]:
    """Cross-target patterns: several targets failing the same way points to a shared cause."""
    hints: list[str] = []
    if len(reports) < 2:
        return hints
    failing = [r for r in reports if r.diagnosis.severity == FAIL]
    dns_fail = [r for r in failing if _bad(r.result("dns"))]
    tcp_fail = [r for r in failing if _bad(r.result("tcp"))]
    if len(dns_fail) >= 2:
        hints.append(
            f"{len(dns_fail)} targets fail DNS resolution: suspect the local resolver or "
            "upstream DNS rather than the individual services."
        )
    if len(tcp_fail) >= 2 and len(tcp_fail) == len(reports) - len(
        [r for r in reports if _bad(r.result("dns"))]
    ):
        hints.append(
            "Every resolvable target is unreachable over TCP: suspect the local network, "
            "VPN or ISP before blaming the services."
        )
    if failing and len(failing) < len(reports):
        hints.append(
            f"{len(reports) - len(failing)} of {len(reports)} targets have no hard failure, so the "
            "local connection works; failures are likely specific to the failing services."
        )
    return hints
