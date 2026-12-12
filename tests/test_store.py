from datetime import UTC, date, datetime, timedelta

import pytest

from conftest import raw
from triagebook.errors import TriagebookError
from triagebook.store import Store

T0 = datetime(2026, 1, 10, tzinfo=UTC)


def at(days):
    return T0 + timedelta(days=days)


@pytest.fixture
def store(tmp_path):
    with Store(tmp_path / "t.db", actor="ana") as s:
        yield s


def ingest(store, *items, **kw):
    return store.ingest(items, now=kw.pop("now", at(0)), **kw)


def test_first_time_is_new_then_seen(store):
    assert len(ingest(store, raw()).new) == 1
    r = ingest(store, raw(seen_at=at(1)))
    assert (len(r.new), len(r.seen)) == (0, 1)
    assert store.all()[0].last_seen == at(1)


def test_reingesting_same_file_changes_nothing(store):
    ingest(store, raw())
    before = store.all()
    assert ingest(store, raw()).new == []
    assert store.all() == before


def test_older_scan_does_not_overwrite_newer_data(store):
    ingest(store, raw(seen_at=at(5), name="new name"))
    ingest(store, raw(seen_at=at(1), name="old name"))
    f = store.all()[0]
    assert (f.name, f.first_seen, f.last_seen) == ("new name", at(1), at(5))


def test_false_positive_stays_silenced(store):
    (fid,) = ingest(store, raw()).new
    store.mark(fid, "false_positive", "WAF page", now=at(1))
    ingest(store, raw(seen_at=at(9)))
    assert store.get(fid).status == "false_positive"


def test_fixed_finding_seen_again_is_a_regression(store):
    (fid,) = ingest(store, raw()).new
    store.mark(fid, "fixed", "patched", now=at(1))
    assert ingest(store, raw(seen_at=at(2))).regressed == [fid]
    assert store.get(fid).status == "regressed"


def test_scan_taken_before_the_fix_is_not_a_regression(store):
    (fid,) = ingest(store, raw()).new
    store.mark(fid, "fixed", "patched", now=at(5))
    assert ingest(store, raw(seen_at=at(4))).regressed == []


def test_accepted_risk_expires_back_to_open(store):
    (fid,) = ingest(store, raw()).new
    store.mark(fid, "accepted", "legacy", until=date(2026, 2, 1), now=at(0))
    assert store.get(fid).status_on(date(2026, 2, 1)) == "accepted"
    assert store.get(fid).status_on(date(2026, 2, 2)) == "open"


@pytest.mark.parametrize("status,until", [("accepted", None), ("fixed", date(2026, 2, 1))])
def test_until_is_required_only_for_accepted(store, status, until):
    (fid,) = ingest(store, raw()).new
    with pytest.raises(TriagebookError):
        store.mark(fid, status, "x", until=until, now=at(0))


def test_absence_without_declared_coverage_means_nothing(store):
    ingest(store, raw())
    assert ingest(store, raw(rule_id="other", seen_at=at(3))).missing == []


def test_absence_with_declared_coverage_is_flagged_but_never_closed(store):
    (fid,) = ingest(store, raw()).new
    r = ingest(store, raw(rule_id="other", seen_at=at(3)), covered={"app.acme.test"})
    assert r.missing == [fid]
    assert (store.get(fid).status, store.get(fid).missing_since) == ("open", at(3))


def test_absence_only_counts_on_covered_hosts(store):
    ingest(store, raw(host="b.acme.test", url="https://b.acme.test/"))
    assert ingest(store, raw(rule_id="x", seen_at=at(3)), covered={"app.acme.test"}).missing == []


def test_empty_scan_never_flags_everything_as_missing(store):
    ingest(store, raw())
    with pytest.raises(TriagebookError, match="vac"):
        ingest(store, covered={"app.acme.test"})


def test_reappearing_clears_missing(store):
    (fid,) = ingest(store, raw()).new
    ingest(store, raw(rule_id="other", seen_at=at(3)), covered={"app.acme.test"})
    ingest(store, raw(seen_at=at(4)))
    assert store.get(fid).missing_since is None


def test_prefix_lookup(store):
    a, b = ingest(store, raw(), raw(rule_id="r2")).new
    assert store.get(a[:8]).id == a
    with pytest.raises(TriagebookError, match="ambig"):
        store.get("")
    with pytest.raises(TriagebookError, match="No existe"):
        store.get("zzzz")


def test_lookup_does_not_interpret_wildcards(store):
    ingest(store, raw())
    with pytest.raises(TriagebookError, match="No existe"):
        store.get("%")


def test_marking_twice_is_a_noop(store):
    (fid,) = ingest(store, raw()).new
    assert store.mark(fid, "confirmed", "poc", now=at(1)) is True
    assert store.mark(fid, "confirmed", "poc", now=at(2)) is False


def test_audit_records_who_what_when(store):
    (fid,) = ingest(store, raw()).new
    store.mark(fid, "confirmed", "poc", now=at(1))
    store.note(fid, "pedir acceso a logs", now=at(2))
    ev = store.events(fid)
    assert [(e["actor"], e["action"]) for e in ev] == [("ana", "new"), ("ana", "mark"), ("ana", "note")]
    assert ev[1]["detail"] == {"from": "open", "to": "confirmed", "reason": "poc", "until": None}


def test_state_survives_reopening(tmp_path):
    with Store(tmp_path / "t.db", actor="a") as s:
        ingest(s, raw())
    with Store(tmp_path / "t.db", actor="b") as s:
        assert len(s.all()) == 1


def test_old_scan_does_not_flag_findings_discovered_later(store):
    ingest(store, raw(seen_at=at(9)))
    r = ingest(store, raw(rule_id="other", seen_at=at(3)), covered={"app.acme.test"})
    assert r.missing == []
