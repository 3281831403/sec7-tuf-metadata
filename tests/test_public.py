"""Public smoke tests for TUF metadata handling."""

from __future__ import annotations

from tufmeta import (
    check_versions,
    delegation_path,
    parse_metadata,
    verify_snapshot,
    verify_threshold,
)


def _meta(role="targets", version=2, expires=1000, threshold=2, keys=("k1", "k2"), sigs=("k1", "k2"), targets=(), meta=None, delegations=None):
    return {
        "role": role,
        "version": version,
        "expires": expires,
        "keys": {key: {"keytype": "ed25519"} for key in keys},
        "threshold": threshold,
        "signatures": [{"keyid": key, "sig": "sig-" + key} for key in sigs],
        "targets": [{"path": path, "version": 1, "length": 10} for path in targets],
        "meta": meta or {},
        "delegations": delegations or [],
    }


def test_public_version_zero_is_rejected() -> None:
    assert parse_metadata(_meta(version=0)) is None


def test_public_root_version_must_increment() -> None:
    assert check_versions(1, 2, "root") is True
    assert check_versions(1, 1, "root") is False


def test_public_threshold_is_inclusive() -> None:
    meta = parse_metadata(_meta(threshold=2))
    assert verify_threshold(meta, {"k1": {}, "k2": {}}) is True


def test_public_delegation_checks_all_path_patterns() -> None:
    meta = parse_metadata(_meta(delegations=[{"name": "apps", "paths": ["other/*", "dist/*"]}]))
    assert delegation_path(meta, "dist/app.tar") == "apps"


def test_public_snapshot_length_must_match() -> None:
    snapshot = parse_metadata(
        _meta(role="snapshot", threshold=1, keys=("k1",), sigs=("k1",), meta={"targets.json": {"version": 3, "length": 2}})
    )
    targets = parse_metadata(_meta(version=3, targets=("dist/a",)))
    assert verify_snapshot(snapshot, targets) is False