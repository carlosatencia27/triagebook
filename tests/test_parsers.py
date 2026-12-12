import json

import pytest

from conftest import jsonl, nuclei_event, raw
from triagebook.models import ParseIssue, fingerprint
from triagebook.parsers import decode, load_parsers, normalize_location, parse_nuclei


def one(**over):
    (item,) = parse_nuclei(jsonl(nuclei_event(**over)), "scan.jsonl")
    return item


def test_parses_core_fields():
    f = one()
    assert (f.rule_id, f.severity, f.host, f.cves, f.epss) == (
        "CVE-2021-41773", "high", "app.acme.test", ("CVE-2021-41773",), 0.94)


def test_ref_points_to_source_line_so_evidence_can_be_found():
    items = list(parse_nuclei("\n" + jsonl(nuclei_event()), "scan.jsonl"))
    assert items[0].ref == "scan.jsonl:2"


def test_failed_matchers_are_not_findings():
    assert list(parse_nuclei(jsonl(nuclei_event(**{"matcher-status": False})), "s")) == []


def test_bad_line_is_reported_and_does_not_stop_parsing():
    items = list(parse_nuclei("{truncated\n" + jsonl(nuclei_event()), "s.jsonl"))
    assert isinstance(items[0], ParseIssue) and items[0].ref == "s.jsonl:1"
    assert items[1].rule_id == "CVE-2021-41773"


@pytest.mark.parametrize("event", [
    {"info": {}}, 7, "x", nuclei_event(timestamp=None), nuclei_event(info=None),
    nuclei_event(**{"matched-at": "/etc/passwd", "host": ""}),
    nuclei_event(**{"matched-at": "https://h:99999/"}),
])
def test_unusable_event_is_an_issue_not_a_crash(event):
    (item,) = parse_nuclei(json.dumps(event) + "\n", "s")
    assert isinstance(item, ParseIssue)


def test_json_export_array_is_supported():
    text = json.dumps([nuclei_event(), nuclei_event()], indent=2)
    assert [f.ref for f in parse_nuclei(text, "s.json")] == ["s.json#1", "s.json#2"]


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_decode_handles_powershell_redirects(encoding):
    assert decode("año {}".encode(encoding)) == "año {}"


@pytest.mark.parametrize("value,expected", [
    ("CVE-2020-1", ("CVE-2020-1",)), (["cve-2020-1", "CVE-2020-2"], ("CVE-2020-1", "CVE-2020-2")),
    (None, ()),
])
def test_cve_id_shapes(value, expected):
    assert one(info={"name": "n", "severity": "low", "classification": {"cve-id": value}}).cves == expected


def test_null_classification():
    assert one(info={"name": "n", "severity": "low", "classification": None}).epss is None


def test_unexpected_severity_becomes_unknown():
    assert one(info={"name": "n", "severity": "spicy"}).severity == "unknown"


@pytest.mark.parametrize("given,host,url", [
    ("https://U:P@App.Acme.test:443/a?token=SECRET&b=2#f", "app.acme.test", "https://app.acme.test/a?b&token"),
    ("http://app.acme.test:8080", "app.acme.test", "http://app.acme.test:8080/"),
    ("10.0.0.5:22", "10.0.0.5", "10.0.0.5:22"),
    ("app.acme.test", "app.acme.test", "app.acme.test"),
    ("2001:db8::1", "2001:db8::1", "[2001:db8::1]"),
    ("https://[2001:db8::1]:8443/x", "2001:db8::1", "https://[2001:db8::1]:8443/x"),
])
def test_normalize_location(given, host, url):
    assert normalize_location(given) == (host, url)


def test_secrets_in_traffic_are_never_kept():
    f = one(**{"request": "Cookie: SECRET", "response": "SECRET", "curl-command": "curl -H SECRET",
               "extracted-results": ["SECRET"], "matched-at": "https://u:SECRET@app.acme.test/?k=SECRET"})
    assert "SECRET" not in f.model_dump_json()


def test_redirect_to_third_party_uses_the_real_host_and_drops_ip():
    f = one(**{"matched-at": "https://login.saas.test/"})
    assert (f.host, f.ip) == ("login.saas.test", None)


def test_fingerprint_ignores_query_values():
    a, b = one(**{"matched-at": "https://h.test/a?id=1"}), one(**{"matched-at": "https://h.test/a?id=2"})
    assert fingerprint(a) == fingerprint(b)


@pytest.mark.parametrize("change", [{"rule_id": "x"}, {"matcher": "x"}, {"url": "https://app.acme.test/x"}])
def test_fingerprint_separates_different_findings(change):
    assert fingerprint(raw()) != fingerprint(raw(**change))


def test_host_only_rules_merge_random_paths():
    a, b = raw(url="https://app.acme.test/zx81"), raw(url="https://app.acme.test/qq07")
    assert fingerprint(a, ["r*"]) == fingerprint(b, ["r*"])
    assert fingerprint(a, ["other"]) != fingerprint(b, ["other"])


def test_host_only_keeps_ports_apart():
    a, b = raw(url="https://app.acme.test/x"), raw(url="https://app.acme.test:8443/x")
    assert fingerprint(a, ["r1"]) != fingerprint(b, ["r1"])


def test_builtin_parser_is_discovered_as_plugin():
    assert load_parsers()["nuclei"] is parse_nuclei


def test_broken_plugin_does_not_take_down_the_tool(monkeypatch):
    class Broken:
        name = "broken"

        def load(self):
            raise ImportError("x")

    monkeypatch.setattr("triagebook.parsers.entry_points", lambda group: [Broken()])
    assert load_parsers() == {}
