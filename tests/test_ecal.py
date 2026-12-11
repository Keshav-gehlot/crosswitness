from datetime import datetime, timedelta, timezone

import pytest

from crosswitness.ecal import ECALError, Recovery, profile

T0 = datetime(2026, 12, 11, 6, 0, tzinfo=timezone.utc)


def R(m, origin="original", group="trail", **kw):
    return Recovery(marker=m, source=f"{origin}:{group}", origin=origin, independence_group=group, **kw)


def test_worked_example():
    # SYNTHETIC example, not a measured result.
    M = ["m1", "m2", "m3", "m4"]
    recs = [
        R("m1", integrity_verified=True),
        R("m1", "witness", "s3-access-logs", integrity_verified=None),
        R("m2", "vault", "trail", integrity_verified=True, preserved_at=T0 + timedelta(seconds=90)),
        R("m2", "vault", "trail", integrity_verified=True, preserved_at=T0 + timedelta(seconds=30)),
        R("m3", "witness", "vpc-flow", complete=False),
    ]
    p = profile(M, recs, T0)
    assert p.markers == 4 and p.recovered == 3 and p.coverage == 0.75
    assert p.integrity == pytest.approx(2 / 3)          # m1, m2 verified; m3 not
    assert p.completeness == pytest.approx(2 / 3)       # m3 incomplete
    assert p.corroboration == pytest.approx(1 / 3)      # only m1 in two independent groups
    assert p.time_to_preservation_s == {"m2": 30.0}     # first vault copy counts
    assert p.median_time_to_preservation_s == 30.0
    assert p.lost == ("m4",)


def test_vault_copy_alone_does_not_corroborate():
    p = profile(["m"], [R("m"), R("m", "vault", "trail", preserved_at=T0)], T0)
    assert p.corroboration == 0.0


def test_nothing_recovered():
    p = profile(["a", "b"], [], T0)
    assert p.coverage == 0.0 and p.integrity is None and p.corroboration is None
    assert p.lost == ("a", "b") and p.median_time_to_preservation_s is None


def test_alerts_do_not_matter():
    """Same recoveries -> same profile, whatever raised alerts: ECAL has no alert input at all."""
    import inspect
    assert set(inspect.signature(profile).parameters) == {"markers", "recoveries", "t0"}


@pytest.mark.parametrize("bad", [
    lambda: profile([], [], T0),
    lambda: profile(["a"], [R("zz")], T0),
    lambda: profile(["a"], [], datetime(2026, 1, 1)),
    lambda: profile(["a"], [R("a", "vault", preserved_at=T0 - timedelta(seconds=1))], T0),
    lambda: R("a", "cache"),
    lambda: R("a", "vault"),
    lambda: R("a", "vault", preserved_at=datetime(2026, 1, 1)),
    lambda: Recovery(marker="a", source="s", origin="original", independence_group=""),
])
def test_invalid_inputs(bad):
    with pytest.raises(ECALError):
        bad()
