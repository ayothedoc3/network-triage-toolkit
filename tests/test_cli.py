import json

import pytest

from nettriage import cli
from nettriage.runner import load_targets


def test_load_targets_derives_port_and_tls(tmp_path):
    f = tmp_path / "t.toml"
    f.write_text('[[target]]\nurl = "https://example.com/x"\n[[target]]\nhost="h"\nport=25\n')
    web, mail = load_targets(f)
    assert (web.host, web.port, web.tls) == ("example.com", 443, True)
    assert (mail.port, mail.tls) == (25, False)


def test_load_targets_rejects_empty(tmp_path):
    f = tmp_path / "t.toml"
    f.write_text("title = 'nothing'")
    with pytest.raises(ValueError):
        load_targets(f)


def test_demo_json_output_and_exit_code(capsys):
    code = cli.main(["demo", "--format", "json", "--traceroute", "off"])
    doc = json.loads(capsys.readouterr().out)
    assert code == 2 and doc["overall"] == "fail"
    summaries = {t["name"]: t["diagnosis"]["severity"] for t in doc["targets"]}
    assert summaries["Web front end (healthy)"] == "ok"
    assert summaries["Orders API (503)"] == "fail"
    assert summaries["Legacy service (port closed)"] == "fail"
    assert summaries["Partner portal (DNS broken)"] == "fail"


def test_markdown_report_is_ticket_ready(tmp_path):
    out = tmp_path / "r.md"
    cli.main(["demo", "--traceroute", "off", "-o", str(out)])
    text = out.read_text()
    assert text.startswith("# Connectivity triage: FAIL")
    assert "## Ticket text" in text and "Likely cause(s)" in text


def test_check_healthy_target_exits_zero(http_server, capsys):
    assert cli.main(["check", f"127.0.0.1:{http_server}", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["overall"] == "ok"


def test_check_closed_port_exits_two(closed_port, capsys):
    assert cli.main(["check", f"127.0.0.1:{closed_port}", "--traceroute", "off"]) == 2
