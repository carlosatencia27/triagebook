import csv
import io
from datetime import UTC, datetime

import pytest

from triagebook.models import Finding
from triagebook.output import clean, group, to_jira_csv, to_markdown, to_sarif
from conftest import raw


def finding(**over):
    T = datetime(2026, 1, 10, tzinfo=UTC)
    extra = {k: over.pop(k) for k in ("id", "status", "priority") if k in over}
    return Finding(**raw(**over).model_dump(), **({"id": "abc123", "status": "open", "first_seen": T,
                   "last_seen": T, "status_at": T, "priority": 60} | extra))


def test_sarif_shape():
    s = to_sarif([finding(severity="critical"), finding(id="b", severity="info", rule_id="r2")])
    run = s["runs"][0]
    assert s["version"] == "2.1.0"
    assert [r["level"] for r in run["results"]] == ["error", "note"]
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == ["r1", "r2"]


def test_sarif_marks_accepted_as_suppressed():
    (r,) = to_sarif([finding(status="false_positive")])["runs"][0]["results"]
    assert r["suppressions"][0]["status"] == "accepted"


def test_terminal_escapes_from_targets_are_stripped():
    assert clean("ok\x1b[2J\x07\x9b31m\u202e!") == "ok[2J31m!"


def test_markdown_from_targets_cannot_break_the_report():
    md = to_markdown([finding(name="a|b\n# x <script>")])
    assert "a\\|b # x &lt;script&gt;" in md


def test_group_collapses_same_rule_across_hosts():
    g = group([finding(id="a", host="a.t", priority=50), finding(id="b", host="b.t", priority=90), finding(id="c", rule_id="r2")])
    assert [(x["rule_id"], x["count"], x["priority"]) for x in g] == [("r1", 2, 90), ("r2", 1, 60)]
    assert g[0]["hosts"] == ["a.t", "b.t"]


@pytest.mark.parametrize("url,uri", [
    ("https://app.acme.test/a/", "app.acme.test/a"),
    ("https://app.acme.test:8443/a b?id", "app.acme.test%3A8443/a%20b%3Fid"),
    ("10.0.0.5:22", "10.0.0.5%3A22"),
    ("artifact:acme/app/os-pkgs", "acme/app/os-pkgs"),
    ("https://[2001:db8::1]/../../x", "%5B2001%3Adb8%3A%3A1%5D/%2E%2E/%2E%2E/x"),
])
def test_sarif_location_is_what_github_accepts(url, uri):
    """GitHub exige ruta relativa, region completa y primaryLocationLineHash."""
    (r,) = to_sarif([finding(url=url)])["runs"][0]["results"]
    loc = r["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == uri
    assert set(loc["region"]) == {"startLine", "startColumn", "endLine", "endColumn"}
    assert r["partialFingerprints"]["primaryLocationLineHash"] == "abc123"
    assert url in r["message"]["text"]


def test_sarif_rules_have_every_field_github_requires():
    (rule,) = to_sarif([finding(severity="low"), finding(severity="critical")])["runs"][0]["tool"]["driver"]["rules"]
    assert all(rule[k]["text"] for k in ("shortDescription", "fullDescription", "help"))
    assert rule["properties"]["security-severity"] == "9.5"


def test_sarif_informational_rules_have_no_security_severity():
    (rule,) = to_sarif([finding(severity="info")])["runs"][0]["tool"]["driver"]["rules"]
    assert "security-severity" not in rule["properties"]


def jira(*findings):
    return list(csv.reader(io.StringIO(to_jira_csv(findings))))


def test_jira_csv():
    head, row = jira(finding(priority=90, remediation="Parchar"))
    assert head == ["Summary", "Issue Type", "Priority", "Labels", "Labels", "Description"]
    assert row[:5] == ["[HIGH] Rule one - app.acme.test", "Bug", "Highest", "triagebook", "triagebook-abc123"]
    assert all(x in row[5] for x in ("https://app.acme.test/", "Parchar", "scan.jsonl:1"))


@pytest.mark.parametrize("priority,expected", [(80, "Highest"), (79, "High"), (60, "High"), (35, "Medium"), (15, "Low"), (0, "Lowest")])
def test_jira_priority(priority, expected):
    assert jira(finding(priority=priority))[1][2] == expected


def test_jira_csv_neutralizes_hostile_text():
    """Sin formulas de Excel, sin menciones ni macros de Jira, sin filas falsas."""
    rows = jira(finding(name="=cmd|' /c calc'!A1\n[~admin]{code}", remediation="[~admin] {html}"))
    assert len(rows) == 2
    assert all(not cell.startswith(("=", "+", "-", "@", "\t")) for cell in rows[1])
    assert "[~admin]" not in rows[1][5].replace("\\[", "") and "{html}" not in rows[1][5].replace("\\{", "")


def test_table_distinguishes_matchers_of_the_same_rule():
    md = to_markdown([finding(matcher="hsts"), finding(matcher="csp")])
    assert "r1:hsts" in md and "r1:csp" in md
