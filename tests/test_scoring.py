from conftest import raw
from triagebook.scoring import Weights, score


def test_kev_outranks_equal_finding():
    f = raw(cves=("CVE-2021-1",))
    assert score(f, kev={"CVE-2021-1"})[0] > score(f)[0]


def test_low_on_critical_asset_stays_below_high_on_normal_asset():
    assert score(raw(severity="low"), criticality="critical")[0] < score(raw())[0]


def test_capped_at_100():
    f = raw(severity="critical", epss=1.0, cves=("C",))
    assert score(f, status="regressed", criticality="critical", kev={"C"})[0] == 100


def test_every_point_is_explained():
    _, why = score(raw(epss=0.9, cves=("C",)), status="regressed", criticality="critical", kev={"C"})
    assert why == ["severity:high=55", "epss:0.90=+14", "kev=+20", "status:regressed=+5", "asset:critical=x1.3"]


def test_weights_are_configurable():
    assert score(raw(), weights=Weights(severity={"high": 10}))[0] == 10
    assert score(raw(severity="low"), weights=Weights(severity={"high": 10}))[0] == 15
