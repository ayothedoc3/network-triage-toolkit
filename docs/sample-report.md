# Connectivity triage: FAIL

- **Generated (UTC):** 2026-12-08 19:07:51
- **Run from:** `support-laptop` (Linux-6.12.113+-x86_64-with-glibc2.41)
- **Targets:** 4 (3 failing, 0 warning)

## Summary

| Target | Result | Finding |
|---|---|---|
| Web front end (healthy) | OK | No fault detected on any checked layer. |
| Orders API (503) | FAIL | Network path is fine; the service answers HTTP 503. |
| Legacy service (port closed) | FAIL | Host is reachable but nothing is listening on the port. |
| Partner portal (DNS broken) | FAIL | Name resolution fails, so nothing further can be tested. |

## Cross-target observations

- 1 of 4 targets have no hard failure, so the local connection works; failures are likely specific to the failing services.

## Details

### Web front end (healthy) (`127.0.0.1:41879`): OK

| Check | Status | Detail |
|---|---|---|
| dns | skip | Target is an IP literal; no name resolution needed. |
| tcp | OK | 127.0.0.1:41879 accepted a connection in 0.8 ms |
| latency | OK | avg 0.19 ms, min 0.11, max 0.43, jitter 0.12 ms, loss 0.0% (5 handshakes) |
| http | OK | HTTP 200 OK in 1 ms |

### Orders API (503) (`127.0.0.1:41879`): FAIL

| Check | Status | Detail |
|---|---|---|
| dns | skip | Target is an IP literal; no name resolution needed. |
| tcp | OK | 127.0.0.1:41879 accepted a connection in 0.4 ms |
| latency | OK | avg 0.12 ms, min 0.1, max 0.17, jitter 0.03 ms, loss 0.0% (5 handshakes) |
| http | FAIL | HTTP 503 Service Unavailable in 2 ms |

**Likely cause(s)**
- Service reports itself unavailable (overload, maintenance or no healthy backend).
- Recent deployment or dependency failure (database, queue, third party).

**Suggested next steps**
- Check application logs and the deployment history around the first failure.
- Escalate to the application owner with this report attached.

### Legacy service (port closed) (`127.0.0.1:39327`): FAIL

| Check | Status | Detail |
|---|---|---|
| dns | skip | Target is an IP literal; no name resolution needed. |
| tcp | FAIL | 127.0.0.1:39327 connection refused (host answered, nothing is listening) |

**Likely cause(s)**
- Service stopped, crashed or bound to a different port/interface.
- Host firewall sending an explicit REJECT.
- Wrong port in the ticket or in the client configuration.

**Suggested next steps**
- On the server: `ss -ltnp | grep <port>` and check the service status/logs.
- Confirm the intended port with the application owner.

### Partner portal (DNS broken) (`partner-portal.example.test:443`): FAIL

| Check | Status | Detail |
|---|---|---|
| dns | FAIL | Could not resolve partner-portal.example.test: Name or service not known |

**Likely cause(s)**
- Hostname is mistyped or the DNS record was removed/expired.
- The configured resolver is down or filtering the name.
- Split-horizon DNS: the name only resolves on another network.

**Suggested next steps**
- Query a different resolver: `dig <host> @1.1.1.1` vs the default one.
- Check the record exists at the authoritative servers (`dig NS`, `dig +trace`).

## Ticket text

```text
Connectivity check run 2026-12-08 19:07:51 UTC from support-laptop.
- Web front end (healthy): OK - No fault detected on any checked layer.
- Orders API (503): FAIL - Network path is fine; the service answers HTTP 503.
- Legacy service (port closed): FAIL - Host is reachable but nothing is listening on the port.
- Partner portal (DNS broken): FAIL - Name resolution fails, so nothing further can be tested.
Hints are likely causes only; confirm with the next steps above before changing anything.
```
