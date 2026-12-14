"""Parsers contra salidas REALES (tests/fixtures) y contra el formato XML de Burp."""
import json
from datetime import UTC
from pathlib import Path

import pytest

from conftest import jsonl, nuclei_event
from triagebook.burp import parse_burp
from triagebook.models import ParseIssue, RawFinding, fingerprint
from triagebook.parsers import load_parsers, parse_nuclei
from triagebook.scope import Scope
from triagebook.trivy import parse_trivy

FIX = Path(__file__).parent / "fixtures"


def text(name):
    return (FIX / name).read_text(encoding="utf-8")


def ok(items):
    items = list(items)
    assert all(isinstance(i, RawFinding) for i in items), items
    return items


# --- Nuclei ---
def test_real_nuclei_output():
    found = ok(parse_nuclei(text("nuclei-real.jsonl"), "n"))
    assert sorted(f.rule_id for f in found) == ["admin-panel", "git-config", "leaked-key", "missing-headers",
                                                "missing-headers", "random-path", "tcp-banner"]
    assert {f.host for f in found if f.rule_id == "admin-panel"} == {"saas.other.test"}
    assert not any(s in f.model_dump_json() for f in found for s in ("SECRETO", "AKIA", "curl"))


def nuclei_url(path):
    (f,) = ok(parse_nuclei(jsonl(nuclei_event(**{"matched-at": f"https://h.test{path}"})), "n"))
    return f.url


def test_nuclei_random_paths_do_not_duplicate_findings():
    assert nuclei_url("/3NIWtC5GXZuLaAw0GoI5zxP4p1Q") == nuclei_url("/3NIWtPVr1rvhhbRIuFOD84eFd9f") == "https://h.test/{randstr}"
    assert nuclei_url("/a/3NIWtC5GXZuLaAw0GoI5zxP4p1Q.php") == "https://h.test/a/{randstr}.php"


@pytest.mark.parametrize("path", ["/24d25cab68fe4f0d3d8a2cd1f4a3a1b0c9d8e7f6", "/static/app.js", "/23456789012345678901234567"])
def test_stable_paths_are_left_alone(path):
    assert nuclei_url(path) == "https://h.test" + path


# --- Trivy ---
def test_real_trivy_image():
    found = ok(parse_trivy(text("trivy-image.json"), "t.json"))
    assert len(found) == 4
    assert {f.host for f in found} == {"artifact:registry.lab.test:5000/acme/app"}
    f = next(f for f in found if f.rule_id == "CVE-2011-3374")
    assert (f.matcher, f.severity, f.cves, f.url) == ("apt", "low", ("CVE-2011-3374",), f.host + "/os-pkgs")
    assert f.seen_at.tzinfo is UTC and f.ref.startswith("t.json#")
    assert any(f.remediation for f in found)


def test_real_trivy_filesystem_finds_secrets_without_storing_them():
    found = ok(parse_trivy(text("trivy-fs.json"), "t"))
    assert any(f.rule_id == "secret:aws-access-key-id" and f.severity == "critical" for f in found)
    assert any(f.rule_id.startswith("DS-") for f in found)
    assert "***" not in "".join(f.model_dump_json() for f in found)


@pytest.mark.parametrize("ref", ["registry.lab.test:5000/acme/app:2.0", "registry.lab.test:5000/acme/app@sha256:" + "a" * 64,
                                 "registry.lab.test:5000/acme/app"])
def test_new_image_tag_keeps_the_same_identity(ref):
    doc = json.loads(text("trivy-image.json"))
    before = [fingerprint(f) for f in ok(parse_trivy(json.dumps(doc), "t"))]
    doc["ArtifactName"] = ref
    assert [fingerprint(f) for f in ok(parse_trivy(json.dumps(doc), "t"))] == before


def test_trivy_passed_checks_are_not_findings():
    doc = json.loads(text("trivy-fs.json"))
    for r in doc["Results"]:
        for m in r.get("Misconfigurations", []):
            m["Status"] = "PASS"
    assert not any(f.rule_id.startswith("DS-") for f in ok(parse_trivy(json.dumps(doc), "t")))


@pytest.mark.parametrize("bad", ["", "nope", "[]", "{}", '{"ArtifactName": "x", "CreatedAt": 5, "Results": []}'])
def test_unusable_trivy_is_an_issue(bad):
    (item,) = parse_trivy(bad, "t")
    assert isinstance(item, ParseIssue)


def test_one_bad_trivy_record_does_not_hide_the_rest():
    doc = json.loads(text("trivy-image.json"))
    doc["Results"][0]["Vulnerabilities"][0] = {"PkgName": "x"}
    items = list(parse_trivy(json.dumps(doc), "t"))
    assert [isinstance(i, ParseIssue) for i in items].count(True) == 1 and len(items) == 4


def test_clean_trivy_report_is_valid_and_empty():
    doc = json.loads(text("trivy-image.json")) | {"Results": None}
    assert list(parse_trivy(json.dumps(doc), "t")) == []


def test_artifacts_need_explicit_scope():
    host = "artifact:registry.lab.test:5000/acme/app"
    assert not Scope(engagement="e", include=["*.lab.test"]).check(host).allowed
    assert Scope(engagement="e", include=["artifact:registry.lab.test:5000/acme/*"]).check(host).allowed
    assert not Scope(engagement="e", include=["artifact:*/acme/*"], exclude=[host]).check(host).allowed


@pytest.mark.parametrize("bad", ["artifact:", "artifact:*"])
def test_artifact_scope_cannot_be_everything(bad):
    with pytest.raises(ValueError):
        Scope(engagement="e", include=[bad])


# --- Burp ---
def burp(issues="", when="Tue Jan 06 12:00:00 UTC 2026", doctype=""):
    return f'<?xml version="1.0"?>\n{doctype}\n<issues burpVersion="2026.1" exportTime="{when}">{issues}</issues>'


ISSUE = """<issue><serialNumber>99</serialNumber><type>2097920</type><name>Cross-site scripting (reflected)</name>
<host ip="10.0.0.5">https://app.acme.test</host><path><![CDATA[/search]]></path>
<location><![CDATA[/search [q parameter]]]></location><severity>{sev}</severity><confidence>Firm</confidence>
<remediationBackground><![CDATA[<p>Escapar la <b>salida</b>.</p>]]></remediationBackground>
<requestresponse><request base64="true">U0VDUkVU</request></requestresponse></issue>"""


def test_burp_issue():
    (f,) = ok(parse_burp(burp(ISSUE.format(sev="High")), "b.xml"))
    assert (f.source, f.rule_id, f.matcher, f.severity, f.host, f.ip, f.url) == (
        "burp", "burp:2097920", "q parameter", "high", "app.acme.test", "10.0.0.5", "https://app.acme.test/search")
    assert f.remediation == "Escapar la salida." and f.ref == "b.xml#1"
    assert "U0VDUkVU" not in f.model_dump_json()
    assert f.seen_at.isoformat() == "2026-01-06T12:00:00+00:00"


def test_burp_information_and_false_positive():
    xml = burp(ISSUE.format(sev="Information") + ISSUE.format(sev="False positive"))
    assert [f.severity for f in ok(parse_burp(xml, "b"))] == ["info"]


def test_burp_local_timezone_abbreviation_is_accepted():
    (f,) = ok(parse_burp(burp(ISSUE.format(sev="Low"), when="Tue Jan 06 12:00:00 COT 2026"), "b"))
    assert f.seen_at.tzinfo is UTC


BOMB = '<!DOCTYPE x [<!ENTITY a "aaaaaaaaaa">' + "".join(
    f'<!ENTITY {chr(98 + i)} "{("&" + chr(97 + i) + ";") * 10}">' for i in range(9)) + "]>"


@pytest.mark.parametrize("xml", ["", "<issues", "<html/>", burp(when="ayer"), burp("&j;", doctype=BOMB),
                                 burp("&x;", doctype='<!DOCTYPE x [<!ENTITY x SYSTEM "file:///etc/passwd">]>')])
def test_hostile_or_broken_xml_is_an_issue(xml):
    (item,) = parse_burp(xml, "b")
    assert isinstance(item, ParseIssue)


def test_one_bad_burp_issue_does_not_hide_the_rest():
    items = list(parse_burp(burp("<issue><name>x</name></issue>" + ISSUE.format(sev="Low")), "b"))
    assert [type(i) for i in items] == [ParseIssue, RawFinding]


def test_all_parsers_are_registered():
    assert load_parsers() == {"nuclei": parse_nuclei, "trivy": parse_trivy, "burp": parse_burp}


@pytest.mark.parametrize("fixture,count,when", [
    ("burp-one.xml", 3, "2014-09-13T20:39:44+00:00"),   # CEST = UTC+2
    ("burp-cwe.xml", 1, "2021-01-27T15:43:35+00:00"),   # WIB = UTC+7
])
def test_real_burp_exports(fixture, count, when):
    found = ok(parse_burp(text(fixture), "b"))
    assert len(found) == count and found[0].seen_at.isoformat() == when


@pytest.mark.parametrize("zone,iso", [("CEST", "10:00:00+00:00"), ("COT", "17:00:00+00:00"), ("IST", "06:30:00+00:00"),
                                      ("GMT+05:30", "06:30:00+00:00"), ("EDT", "16:00:00+00:00")])
def test_burp_zone_abbreviations(zone, iso):
    (f,) = ok(parse_burp(burp(ISSUE.format(sev="Low"), when=f"Tue Jan 06 12:00:00 {zone} 2026"), "b"))
    assert f.seen_at.isoformat() == "2026-01-06T" + iso
