# network-triage-toolkit

[![CI](https://github.com/ayothedoc3/network-triage-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/ayothedoc3/network-triage-toolkit/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A small command-line tool that runs a **layered connectivity diagnosis** against a list of targets and
writes a **ticket-ready incident summary** (Markdown or JSON) with likely-cause hints and next steps.

> Personal portfolio project. It uses only the Python standard library, and every example here runs
> against local servers or synthetic scenarios. It is not a replacement for a monitoring system.

## The problem

"The app is down" tickets usually arrive with no evidence. A support engineer then repeats the same
manual routine: can the name be resolved, does the port answer, is it slow, does HTTP respond, is the
certificate valid, where does the path stop? This tool does that routine in one command, in the right
order, and produces a write-up that can be pasted straight into Jira, ServiceNow or an escalation
email, so the next team starts with evidence instead of guesses.

## Features

| Layer | Check | What it reports |
|---|---|---|
| Name resolution | `dns` | Resolved addresses or the resolver error |
| Transport | `tcp` | Open, **refused**, **timed out** or **no route**, each classified separately |
| Quality | `latency` | Avg/min/max/jitter and loss from repeated TCP handshakes (no root needed) |
| Quality | `ping` (`--ping`) | Wrapper around the system `ping`, summary parsed |
| Application | `http` | Status code and timing; redirects are reported, not followed |
| Security | `tls` | Handshake result, **days until certificate expiry**, expired / hostname / untrusted classification |
| Path | `traceroute` | Wrapper around `traceroute`; shows the last hop that answered (runs automatically on TCP failure) |

On top of the raw checks, a **rule-based diagnosis** walks the stack bottom-up and stops at the first
broken layer, because a DNS failure makes every later result meaningless. It also compares targets:
several targets failing DNS points to the resolver, not to the individual services.

Exit codes make it scriptable: `0` all OK, `1` warnings, `2` failures.

## Quick start

```bash
git clone https://github.com/ayothedoc3/network-triage-toolkit.git
cd network-triage-toolkit
python -m pip install -e ".[dev]"

nettriage demo                              # offline demo: local servers that fail on purpose
nettriage check example.com:443 https://example.com/
nettriage run examples/targets.toml -o report.md
nettriage run examples/targets.toml --format json --ping --traceroute always
```

Targets file (TOML):

```toml
[[target]]
name = "Orders API"
url = "https://api.example.com/health"   # implies port 443 + TLS expiry check

[[target]]
name = "Mail relay"
host = "smtp.example.com"
port = 587
```

## Sample output

`nettriage demo` starts a healthy web server, a service that returns HTTP 503, a closed port and a
simulated DNS outage. Excerpt (full files: [`docs/sample-report.md`](docs/sample-report.md),
[`docs/sample-report.json`](docs/sample-report.json)):

```text
| Target                       | Result | Finding                                                   |
|------------------------------|--------|-----------------------------------------------------------|
| Web front end (healthy)      | OK     | No fault detected on any checked layer.                   |
| Orders API (503)             | FAIL   | Network path is fine; the service answers HTTP 503.       |
| Legacy service (port closed) | FAIL   | Host is reachable but nothing is listening on the port.   |
| Partner portal (DNS broken)  | FAIL   | Name resolution fails, so nothing further can be tested.  |

### Legacy service (port closed)
Likely cause(s)
- Service stopped, crashed or bound to a different port/interface.
- Host firewall sending an explicit REJECT.
- Wrong port in the ticket or in the client configuration.
Suggested next steps
- On the server: `ss -ltnp | grep <port>` and check the service status/logs.
- Confirm the intended port with the application owner.
```

## How it works

```
Target ──> dns ──fail──> STOP: "name resolution"
              └ok──> tcp ──fail──> classify: refused | timeout | unreachable  (+ traceroute)
                        └ok──> latency ──> tls (if https) ──> http (if url)
                                              └─> diagnose_target() ──> report
```

## Design notes

- **Failures are data.** Checks never raise on network errors; they return a `CheckResult` with a
  status and classified `kind`. This keeps the diagnosis layer a pure function of results, so it is
  easy to unit test.
- **Refused and timeout are different faults.** A refused connection means the host answered and
  nothing listens; a timeout means packets are being dropped (firewall/ACL/route). They get different
  advice because they send the engineer to different teams.
- **TCP-handshake latency instead of ICMP.** It works without raw sockets and measures the path the
  application actually uses. ICMP `ping` is available as an opt-in wrapper.
- **Injectable dependencies** (resolver, subprocess runner) let the tests cover DNS failure,
  ping loss and traceroute stalls without touching the real network.
- **Hints are hints.** Output says "likely cause" and lists steps to confirm; it never claims proof.
- **Limits:** no IPv6-specific checks, no UDP services, traceroute parsing is tested on the common
  Linux/macOS format only, and checks run from one vantage point (the machine running the tool).

## Tests

```bash
pytest -q      # 42 tests: local TCP/HTTP/TLS servers, a generated self-signed certificate, parsers
ruff check .
```

The TLS tests generate a short-lived certificate with `openssl` and serve it locally, so expiry
warnings are exercised against a real handshake rather than a mock.

## Project layout

```
src/nettriage/  checks.py  diagnose.py  runner.py  report.py  demo.py  cli.py  model.py
tests/          checks, diagnosis rules, CLI/report
examples/       targets.toml
docs/           sample-report.md / .json
```

## About

Personal portfolio project by Ayokunle Ademola-John, built to practise the structured troubleshooting
used in technical support work (DNS, TCP, HTTP/TLS triage and clean escalation hand-offs). All data in
the examples is synthetic or local. MIT licensed.
