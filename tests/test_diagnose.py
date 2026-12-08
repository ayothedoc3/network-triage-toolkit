from nettriage.diagnose import diagnose_target, overall_hints
from nettriage.model import CheckResult, Diagnosis, Target, TargetReport


def R(check, status, **data):
    return CheckResult(check, status, f"{check} {status}", data=data)


def test_dns_failure_wins_over_everything():
    d = diagnose_target([R("dns", "fail"), R("tcp", "fail", kind="timeout")])
    assert d.severity == "fail" and "Name resolution" in d.summary


def test_tcp_refused_vs_timeout_give_different_advice():
    refused = diagnose_target([R("dns", "ok"), R("tcp", "fail", kind="refused")])
    timeout = diagnose_target([R("dns", "ok"), R("tcp", "fail", kind="timeout")])
    assert "nothing is listening" in refused.summary
    assert "dropped" in timeout.summary
    assert refused.next_steps != timeout.next_steps


def test_http_503_blames_application_not_network():
    d = diagnose_target([R("tcp", "ok"), R("http", "fail", status_code=503)])
    assert "HTTP 503" in d.summary and "Network path is fine" in d.summary


def test_http_without_status_code_is_exchange_failure():
    d = diagnose_target([R("tcp", "ok"), R("http", "fail", kind="timeout")])
    assert "HTTP exchange fails" in d.summary


def test_tls_expired_and_expiring():
    expired = diagnose_target([R("tcp", "ok"), R("tls", "fail", kind="expired")])
    soon = diagnose_target([R("tcp", "ok"), R("tls", "warn", days_left=6.0)])
    assert "expired" in expired.summary
    assert soon.severity == "warn" and "6.0 days" in soon.summary


def test_http_404_is_warning_with_path_hint():
    d = diagnose_target([R("tcp", "ok"), R("http", "warn", status_code=404)])
    assert d.severity == "warn" and any("Path does not exist" in c for c in d.likely_causes)


def test_all_ok():
    assert diagnose_target([R("dns", "ok"), R("tcp", "ok")]).severity == "ok"


def _report(name, results):
    return TargetReport(Target(name, name), results, diagnose_target(results))


def test_cross_target_dns_pattern():
    reports = [
        _report("a", [R("dns", "fail")]),
        _report("b", [R("dns", "fail")]),
        _report("c", [R("dns", "ok"), R("tcp", "ok")]),
    ]
    hints = overall_hints(reports)
    assert any("local resolver" in h for h in hints)


def test_cross_target_everything_down_points_local():
    reports = [_report(n, [R("dns", "ok"), R("tcp", "fail", kind="timeout")]) for n in "abc"]
    assert any("local network" in h for h in overall_hints(reports))


def test_diagnosis_to_dict_roundtrip():
    assert Diagnosis("ok", "fine").to_dict()["severity"] == "ok"
