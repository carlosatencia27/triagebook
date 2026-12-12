import json
import socket
import subprocess
import sys
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from conftest import jsonl, nuclei_event, raw
from triagebook.cli import run
from triagebook.store import Store


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """La herramienta es offline: cualquier socket es un fallo."""
    def boom(*a, **k):
        raise AssertionError("intento de red")
    monkeypatch.setattr(socket.socket, "connect", boom)


def ev(host="app.acme.test", rule="r1", sev="high", ts="2026-01-10T10:00:00Z", **over):
    return nuclei_event(**({"template-id": rule, "info": {"name": rule, "severity": sev},
                            "host": f"https://{host}", "matched-at": f"https://{host}/", "timestamp": ts} | over))


@pytest.fixture
def scan(ws):
    def _write(*events, name="scan.jsonl"):
        p = ws / name
        p.write_text(jsonl(*events), encoding="utf-8")
        return p
    return _write


def test_ingest_then_list_orders_by_priority(cli, scan):
    code, (summary,), _ = cli("ingest", scan(ev(rule="low", sev="low"), ev(rule="crit", sev="critical")))
    assert code == 0 and summary["new"] == 2
    _, rows, _ = cli("list")
    assert [r["rule_id"] for r in rows] == ["crit", "low"]


def test_out_of_scope_findings_are_dropped_and_reported(cli, scan):
    _, (s,), _ = cli("ingest", scan(ev(), ev(host="cdn.saas.test", ip="203.0.113.9"), ev(host="vpn.acme.test")))
    assert s["new"] == 1
    assert {r["host"] for r in s["rejected"]} == {"cdn.saas.test", "vpn.acme.test"}


def test_without_scope_it_refuses_to_run(cli, scan, ws):
    path = scan(ev())
    (ws / "scope.yaml").unlink()
    code, out, err = cli("ingest", path)
    assert code == 1 and out == [] and "init" in json.loads(err)["error"]


def test_hosts_removed_from_scope_later_disappear_from_list(cli, scan, ws):
    cli("ingest", scan(ev()))
    (ws / "scope.yaml").write_text("engagement: x\ninclude: [other.test]\n", encoding="utf-8")
    _, rows, err = cli("list")
    assert rows == [] and "hidden_out_of_scope" in err


def test_fail_on_exits_2_only_when_threshold_reached(cli, scan):
    cli("ingest", scan(ev(sev="low")))
    assert cli("list", "--fail-on", "90")[0] == 0
    assert cli("list", "--fail-on", "10")[0] == 2


@pytest.mark.parametrize("argv", [["list", "--nope"], ["nope"], [], ["list", "--format", "xml"], ["mark"]])
def test_usage_errors_exit_1_never_2(cli, argv):
    code, _, err = cli(*argv)
    assert code == 1 and json.loads(err.splitlines()[-1])["error"]


def test_usage_error_exit_code_in_a_real_process():
    p = subprocess.run([sys.executable, "-m", "triagebook", "list", "--nope"], capture_output=True, text=True)
    assert p.returncode == 1 and p.stdout == ""


def test_mark_hides_from_default_queue(cli, scan):
    cli("ingest", scan(ev()))
    _, (row,), _ = cli("list")
    assert cli("mark", row["id"], "--status", "false_positive", "--reason", "waf")[0] == 0
    assert cli("list")[1] == []
    assert cli("list", "--all")[1][0]["status"] == "false_positive"


def test_mark_requires_a_reason(cli, scan):
    cli("ingest", scan(ev()))
    _, (row,), _ = cli("list")
    assert cli("mark", row["id"], "--status", "fixed")[0] == 1


def test_bulk_mark_is_preview_until_confirmed(cli, scan):
    cli("ingest", scan(ev(host="a.acme.test"), ev(host="b.acme.test"), ev(rule="other")))
    args = ("mark", "--rule", "r1", "--host", "*.acme.test", "--status", "false_positive", "--reason", "x")
    _, (preview,), _ = cli(*args)
    assert preview["dry_run"] is True and len(preview["ids"]) == 2
    assert len(cli("list")[1]) == 3
    cli(*args, "--yes")
    assert [r["rule_id"] for r in cli("list")[1]] == ["other"]


def test_show_includes_history(cli, scan):
    cli("ingest", scan(ev()))
    _, (row,), _ = cli("list")
    cli("note", row["id"], "falta probar con usuario B")
    _, (shown,), _ = cli("show", row["id"])
    assert shown["history"][-1]["detail"]["text"] == "falta probar con usuario B"


def test_kev_file_raises_priority(cli, scan, ws):
    cli("ingest", scan(nuclei_event()))
    before = cli("list")[1][0]["priority"]
    (ws / "kev.json").write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-2021-41773"}]}), encoding="utf-8")
    (ws / "triagebook.toml").write_text('kev_file = "kev.json"\n', encoding="utf-8")
    after = cli("list")[1][0]
    assert "kev=+20" in after["reasons"] and after["priority"] >= before


@pytest.mark.parametrize("toml", ['kev_file = "nope.json"', "typo = 1", "= broken"])
def test_bad_config_is_an_actionable_error(cli, scan, ws, toml):
    cli("ingest", scan(ev()))
    (ws / "triagebook.toml").write_text(toml, encoding="utf-8")
    code, _, err = cli("list")
    assert code == 1 and "Traceback" not in err and json.loads(err.splitlines()[-1])["error"]


def test_covered_file_flags_missing(cli, scan, ws):
    cli("ingest", scan(ev(rule="gone"), ev(rule="stays")))
    (ws / "targets.txt").write_text("# hosts\nhttps://app.acme.test\n", encoding="utf-8")
    _, (s,), _ = cli("ingest", scan(ev(rule="stays", ts="2026-01-12T10:00:00Z"), name="s2.jsonl"),
                     "--covered", ws / "targets.txt")
    assert s["missing"] == 1
    assert [r["rule_id"] for r in cli("list", "--missing")[1]] == ["gone"]


def test_totally_unreadable_file_is_an_error(cli, ws):
    (ws / "x.jsonl").write_text("not json\n", encoding="utf-8")
    assert cli("ingest", ws / "x.jsonl")[0] == 1


def test_partially_unreadable_file_reports_issues(cli, ws):
    (ws / "x.jsonl").write_text("{bad\n" + jsonl(ev()), encoding="utf-8")
    code, (s,), _ = cli("ingest", ws / "x.jsonl")
    assert code == 0 and s["new"] == 1 and s["issues"][0]["ref"].endswith("x.jsonl:1")


def test_reads_from_stdin(cli, monkeypatch):
    import io
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(jsonl(ev()).encode())))
    assert cli("ingest", "-")[1][0]["new"] == 1


def test_list_formats(cli, scan):
    cli("ingest", scan(ev(host="a.acme.test"), ev(host="b.acme.test")))
    assert json.loads(cli("list", "--format", "sarif", text=True)[1])["version"] == "2.1.0"
    assert len(json.loads(cli("list", "--format", "json", text=True)[1])) == 2
    assert "| " in cli("list", "--format", "md", text=True)[1]
    assert "r1" in cli("list", "--pretty", text=True)[1]
    assert cli("list", "--group")[1][0]["count"] == 2


def test_pretty_does_not_interpret_markup_from_targets(cli, scan):
    cli("ingest", scan(ev(info={"name": "[red]x[/nope]\x1b[2J", "severity": "high"})))
    code, out, _ = cli("list", "--pretty", text=True)
    assert code == 0 and "[red]" in out and "\x1b[2J" not in out


def test_filters(cli, scan):
    cli("ingest", scan(ev(host="a.acme.test", sev="low"), ev(host="b.acme.test", sev="critical")))
    assert [r["host"] for r in cli("list", "--host", "a.*")[1]] == ["a.acme.test"]
    assert [r["host"] for r in cli("list", "--min-priority", "50")[1]] == ["b.acme.test"]
    assert len(cli("list", "--limit", "1")[1]) == 1


def test_init_writes_scope_and_never_overwrites(tmp_path, capsys):
    args = ["--dir", str(tmp_path), "init", "--engagement", "acme", "--include", "*.acme.test", "--include", "10.0.0.0/24"]
    assert run(args) == 0
    before = (tmp_path / "scope.yaml").read_text(encoding="utf-8")
    assert run(args) == 1
    assert (tmp_path / "scope.yaml").read_text(encoding="utf-8") == before


def test_audit_logs_ingest_with_file_hash(cli, scan):
    cli("ingest", scan(ev()))
    ingest = [e for e in cli("audit")[1] if e["action"] == "ingest"][0]
    assert ingest["actor"] == "tester" and len(ingest["detail"]["sha256"]) == 64


def test_read_commands_do_not_create_files(cli, ws):
    cli("list")
    assert sorted(p.name for p in ws.iterdir()) == ["scope.yaml"]


def test_demo_works_without_setup_and_leaves_nothing_behind(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("TRIAGEBOOK_DIR", raising=False)
    assert run(["demo"]) == 0
    rows = [json.loads(x) for x in capsys.readouterr().out.splitlines()]
    assert {"regressed", "open"} <= {r["status"] for r in rows}
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("extra,expected", [([], 0), (["--pretty"], 0), (["--fail-on", "1"], 2)])
def test_closed_pipe_keeps_the_real_exit_code(cli, scan, extra, expected):
    """`triagebook list | head` no debe fallar ni ocultar el resultado de --fail-on."""
    cli("ingest", scan(*(ev(host=f"h{i}.acme.test", rule=f"rule-{i}") for i in range(1500))))
    p = subprocess.Popen([sys.executable, "-m", "triagebook", "list", *extra], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    p.stdout.readline()
    p.stdout.close()
    err = p.stderr.read()
    p.stderr.close()
    assert (p.wait(30), err) == (expected, b"")


FIX = Path(__file__).parent / "fixtures"


def test_trivy_end_to_end(cli, ws):
    (ws / "scope.yaml").write_text('engagement: x\ninclude: ["artifact:registry.lab.test:5000/acme/*"]\n', encoding="utf-8")
    assert cli("ingest", FIX / "trivy-image.json", "--parser", "trivy")[1][0]["new"] == 4
    (ws / "c.txt").write_text("artifact:registry.lab.test:5000/acme/app\n", encoding="utf-8")
    assert cli("ingest", FIX / "trivy-image.json", "--parser", "trivy", "--covered", ws / "c.txt")[0] == 0


def test_wrong_parser_suggests_the_others(cli):
    code, _, err = cli("ingest", FIX / "trivy-image.json")
    assert code == 1 and "--parser" in err and "trivy" in err


def test_output_file_is_utf8_even_on_windows(cli, scan, ws):
    cli("ingest", scan(ev(info={"name": "Inyección", "severity": "high"})))
    code, out, _ = cli("list", "--format", "md", "--output", ws / "r.md", text=True)
    assert code == 0 and out == ""
    assert "Inyección" in (ws / "r.md").read_bytes().decode("utf-8")


def test_jira_format(cli, scan):
    cli("ingest", scan(ev()))
    assert cli("list", "--format", "jira", text=True)[1].startswith("Summary,")


@pytest.mark.parametrize("fmt", ["sarif", "jira"])
def test_group_is_refused_for_per_finding_formats(cli, scan, fmt):
    cli("ingest", scan(ev()))
    assert cli("list", "--group", "--format", fmt)[0] == 1


def test_since_shows_new_and_regressed_only(cli, scan):
    cli("ingest", scan(ev(rule="old"), ev(rule="back")))
    (back,) = [r["id"] for r in cli("list", "--rule", "back")[1]]
    with Store(scan().parent / "triagebook.db", actor="t") as s:
        s.mark(back, "fixed", "x", now=datetime(2026, 1, 11, tzinfo=UTC))
    later = "2026-01-12T10:00:00Z"
    cli("ingest", scan(ev(rule="old", ts=later), ev(rule="back", ts=later), ev(rule="new", ts=later)))
    assert {r["rule_id"] for r in cli("list", "--since", "2026-01-12")[1]} == {"back", "new"}


@pytest.fixture
def two_weeks(cli, scan, ws):
    """Semana 1: a, b, c. Semana 2: `a` corregido, `b` aceptado hasta el dia 14, aparece `d`."""
    def day(n):
        return datetime(2026, 1, n, 12, tzinfo=UTC)
    with Store(ws / "triagebook.db", actor="t") as s:
        ids = s.ingest([raw(rule_id=r, seen_at=day(5)) for r in "abc"], now=day(5)).new
        s.mark(ids[0], "confirmed", "x", now=day(8))
        s.mark(ids[0], "fixed", "x", now=day(9))
        s.mark(ids[1], "accepted", "x", until=date(2026, 1, 14), now=day(9))
        s.ingest([raw(rule_id="d", seen_at=day(12))], now=day(12))


@pytest.mark.parametrize("start,end,expected", [
    ("2026-01-05", "2026-01-12", {("a", "open", "fixed"), ("b", "open", "accepted"), ("d", None, "open")}),
    ("2026-01-12", "2026-01-12", set()),
    ("2026-01-04", "2026-01-05", {("a", None, "open"), ("b", None, "open"), ("c", None, "open")}),
    ("2026-01-12", "2026-01-15", {("b", "accepted", "open")}),
])
def test_diff_shows_net_change_between_dates(cli, two_weeks, start, end, expected):
    _, rows, _ = cli("diff", "--from", start, "--to", end)
    assert {(r["rule_id"], r["before"], r["after"]) for r in rows} == expected


def test_diff_formats(cli, two_weeks):
    args = ("diff", "--from", "2026-01-05", "--to", "2026-01-12")
    assert "| open | fixed |" in cli(*args, "--format", "md", text=True)[1]
    assert "fixed" in cli(*args, "--pretty", text=True)[1]
    assert cli(*args, "--format", "sarif")[0] == 1


def test_diff_rejects_inverted_dates(cli, two_weeks):
    assert cli("diff", "--from", "2026-01-12", "--to", "2026-01-05")[0] == 1


def test_demo_can_produce_sarif_for_ci(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert run(["demo", "--format", "sarif", "--output", "demo.sarif"]) == 0
    sarif = json.loads((tmp_path / "demo.sarif").read_text(encoding="utf-8"))
    assert sarif["runs"][0]["tool"]["driver"]["informationUri"].startswith("https://github.com/")
    assert {r["ruleId"] for r in sarif["runs"][0]["results"]} >= {"CVE-2021-41773", "git-config"}
