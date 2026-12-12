from datetime import date

import pytest
from pydantic import ValidationError

from triagebook.scope import Scope


def scope(**over):
    return Scope(**({"engagement": "e", "include": ["acme.test", "*.acme.test", "10.0.0.0/24"],
                     "exclude": ["vpn.acme.test", "10.0.0.9"]} | over))


@pytest.mark.parametrize("host", ["acme.test", "ACME.test", "a.acme.test", "a.b.acme.test", "10.0.0.5"])
def test_included(host):
    assert scope().check(host).allowed


@pytest.mark.parametrize("host", ["evilacme.test", "acme.test.evil.test", "other.test", "10.0.1.5", "vpn.acme.test", "10.0.0.9"])
def test_rejected(host):
    assert not scope().check(host).allowed


def test_wildcard_does_not_cover_apex():
    assert not scope(include=["*.acme.test"]).check("acme.test").allowed


def test_hostname_resolving_into_included_cidr_is_allowed():
    assert scope().check("srv.other.test", ip="10.0.0.7").allowed


def test_exclusion_by_ip_beats_inclusion_by_name():
    assert not scope().check("a.acme.test", ip="10.0.0.9").allowed


@pytest.mark.parametrize("day,ok", [(date(2026, 1, 1), True), (date(2026, 1, 31), True), (date(2026, 2, 1), False)])
def test_authorization_window(day, ok):
    s = scope(valid_from=date(2026, 1, 1), valid_until=date(2026, 1, 31))
    assert s.check("acme.test", on=day).allowed is ok


def test_first_matching_rule_sets_criticality():
    s = scope(include=[{"pattern": "dev.acme.test", "criticality": "low"}, {"pattern": "*.acme.test", "criticality": "critical"}])
    assert s.check("dev.acme.test").criticality == "low"
    assert s.check("pay.acme.test").criticality == "critical"


@pytest.mark.parametrize("bad", [{"exclud": ["x"]}, {"include": []}, {"include": ["10.0.0.5/24"]}, {"include": ["*"]},
                                 {"include": ["https://acme.test/"]},
                                 {"valid_from": "2026-02-01", "valid_until": "2026-01-01"}])
def test_dangerous_or_mistyped_scope_is_refused(bad):
    with pytest.raises(ValidationError):
        scope(**bad)


@pytest.mark.parametrize("everything", ["0.0.0.0/0", "::/0"])
def test_whole_internet_is_refused(everything):
    with pytest.raises(ValidationError):
        scope(include=[everything])
