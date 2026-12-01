"""TUF metadata parsing, version/expiry checks and delegation resolution."""

from __future__ import annotations

import copy
import re

STAGES = ("idle", "checked", "verified", "applied", "sealed")
ROLES = ("root", "timestamp", "snapshot", "targets")
_UPDATE_FIELDS = ("trusted", "incoming", "report")


def _match(pattern, target):
    if not isinstance(pattern, str) or not isinstance(target, str):
        return False
    expression = []
    for char in pattern:
        if char == "*":
            expression.append("[^/]*")
        elif char == "?":
            expression.append("[^/]")
        else:
            expression.append(re.escape(char))
    try:
        return re.fullmatch("".join(expression), target) is not None
    except re.error:
        return False


def parse_metadata(raw):
    """Validate one signed metadata document."""
    if not isinstance(raw, dict):
        return None
    role = raw.get("role")
    if role not in ROLES:
        return None
    version = raw.get("version")
    if not isinstance(version, int) or isinstance(version, bool):
        return None
    if version < 1:
        return None
    expires = raw.get("expires")
    if not isinstance(expires, int) or isinstance(expires, bool):
        return None
    keys = raw.get("keys")
    if not isinstance(keys, dict) or not keys:
        return None
    for key_id, key in keys.items():
        if not isinstance(key_id, str) or not key_id or not isinstance(key, dict):
            return None
    threshold = raw.get("threshold")
    if not isinstance(threshold, int) or isinstance(threshold, bool) or threshold < 1:
        return None
    if threshold > len(keys):
        return None
    signatures = raw.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        return None
    clean_signatures = []
    for item in signatures:
        if not isinstance(item, dict):
            return None
        key_id = item.get("keyid")
        signature = item.get("sig")
        if not isinstance(key_id, str) or not key_id or not isinstance(signature, str) or not signature:
            return None
        clean_signatures.append({"keyid": key_id, "sig": signature})
    targets = raw.get("targets")
    if targets is None:
        targets = []
    if not isinstance(targets, list):
        return None
    clean_targets = []
    for item in targets:
        if not isinstance(item, dict):
            return None
        path = item.get("path")
        target_version = item.get("version")
        length = item.get("length")
        if not isinstance(path, str) or not path:
            return None
        if not isinstance(target_version, int) or isinstance(target_version, bool) or target_version < 1:
            return None
        if not isinstance(length, int) or isinstance(length, bool) or length < 0:
            return None
        clean_targets.append({"path": path, "version": target_version, "length": length})
    meta = raw.get("meta")
    if meta is None:
        meta = {}
    if not isinstance(meta, dict):
        return None
    delegations = raw.get("delegations")
    if delegations is None:
        delegations = []
    if not isinstance(delegations, list):
        return None
    clean_delegations = []
    for item in delegations:
        if not isinstance(item, dict):
            return None
        name = item.get("name")
        paths = item.get("paths")
        if not isinstance(name, str) or not name:
            return None
        if not isinstance(paths, list) or not paths or any(not isinstance(entry, str) or not entry for entry in paths):
            return None
        clean_delegations.append({"name": name, "paths": list(paths), "terminating": bool(item.get("terminating"))})
    return {
        "role": role,
        "version": version,
        "expires": expires,
        "keys": dict(keys),
        "threshold": threshold,
        "signatures": clean_signatures,
        "targets": clean_targets,
        "meta": dict(meta),
        "delegations": clean_delegations,
    }


def verify_threshold(meta, trusted_keys):
    """Return True when enough distinct trusted keys signed the metadata."""
    if not isinstance(meta, dict) or not isinstance(trusted_keys, dict):
        return False
    keys = meta.get("keys")
    if not isinstance(keys, dict):
        return False
    signatures = meta.get("signatures")
    if not isinstance(signatures, list):
        return False
    authorized = [item.get("keyid") for item in signatures if isinstance(item, dict)]
    distinct = []
    for key in authorized:
        if key in keys and key in trusted_keys and key not in distinct:
            distinct.append(key)
    authorized = distinct
    if len(authorized) >= meta.get("threshold", 1):
        return True
    return False


def check_versions(trusted_version, new_version, role):
    """Enforce root version increments and reject rollback for other roles."""
    if not isinstance(trusted_version, int) or not isinstance(new_version, int):
        return False
    if not isinstance(role, str) or role not in ROLES:
        return False
    if role == "root":
        return new_version == trusted_version + 1
    return new_version >= trusted_version


def delegation_path(meta, target):
    """Resolve the first delegated role whose path patterns cover a target."""
    if not isinstance(meta, dict) or not isinstance(target, str):
        return None
    delegations = meta.get("delegations")
    if not isinstance(delegations, list) or not delegations:
        return None
    for delegation in delegations:
        patterns = delegation.get("paths")
        if not isinstance(patterns, list) or not patterns:
            continue
        for pattern in patterns:
            if _match(pattern, target):
                return delegation.get("name")
    return None


def verify_snapshot(snapshot_meta, targets_meta):
    """Compare snapshot metadata entries with the delivered targets metadata."""
    if not isinstance(snapshot_meta, dict) or not isinstance(targets_meta, dict):
        return False
    entries = snapshot_meta.get("meta")
    if not isinstance(entries, dict) or not entries:
        return False
    entry = entries.get("targets.json")
    if not isinstance(entry, dict):
        return False
    if entry.get("version") != targets_meta.get("version"):
        return False
    if entry.get("length") != len(targets_meta.get("targets") or []):
        return False
    return True


def new_update():
    """Create a fresh metadata update context at the idle stage."""
    return {
        "stage": "idle",
        "trusted": None,
        "incoming": None,
        "report": None,
        "audit": [],
        "checkpoint": {},
    }


def _snapshot(ctx):
    return {
        "stage": ctx["stage"],
        "trusted": copy.deepcopy(ctx["trusted"]),
        "incoming": copy.deepcopy(ctx["incoming"]),
        "report": copy.deepcopy(ctx["report"]),
    }


def advance(ctx, stage, payload=None):
    """Move exactly one stage forward along the update pipeline."""
    if not isinstance(ctx, dict) or stage not in STAGES:
        return False
    current = STAGES.index(ctx.get("stage", "idle"))
    if STAGES.index(stage) != current + 1:
        ctx["audit"].append("out-of-order:" + stage)
        return False
    if stage == "checked":
        if not isinstance(payload, dict) or "version" not in payload:
            return False
    elif stage == "verified":
        if not isinstance(payload, dict) or "expires" not in payload:
            return False
    elif stage == "applied":
        if not isinstance(payload, dict) or "role" not in payload:
            return False
    elif stage == "sealed":
        if not isinstance(payload, dict):
            return False
    ctx["checkpoint"] = _snapshot(ctx)
    if stage == "checked":
        ctx["trusted"] = copy.deepcopy(payload)
    elif stage == "verified":
        ctx["incoming"] = copy.deepcopy(payload)
    elif stage == "applied":
        ctx["incoming"] = copy.deepcopy(payload)
    elif stage == "sealed":
        ctx["report"] = copy.deepcopy(payload)
    ctx["stage"] = stage
    ctx["audit"].append("stage:" + stage)
    return True


def abort(ctx, reason="abort"):
    """Restore the checkpoint recorded before the last update stage."""
    if not isinstance(ctx, dict):
        return None
    snapshot = ctx.get("checkpoint") or {}
    ctx["stage"] = snapshot.get("stage", "idle")
    for key in _UPDATE_FIELDS:
        ctx[key] = copy.deepcopy(snapshot.get(key))
    ctx["audit"].append("abort:" + str(reason))
    return ctx


def update(trusted, incoming, now):
    """Verify a full metadata set against the currently trusted root version."""
    errors = []
    if not isinstance(trusted, dict):
        trusted = {}
    if not isinstance(incoming, dict):
        incoming = {}
    parsed = {}
    for role in ROLES:
        raw = incoming.get(role)
        if raw is None:
            errors.append("missing:" + role)
            continue
        meta = parse_metadata(raw)
        if meta is None:
            errors.append("parse:" + role)
            continue
        parsed[role] = meta
    if "root" in parsed:
        if not check_versions(trusted.get("root_version", 0), parsed["root"]["version"], "root"):
            errors.append("version:root")
    for role, meta in parsed.items():
        if now >= meta["expires"]:
            errors.append("expired:" + role)
        if not verify_threshold(meta, meta["keys"]):
            errors.append("threshold:" + role)
    if "snapshot" in parsed and "targets" in parsed:
        if not verify_snapshot(parsed["snapshot"], parsed["targets"]):
            errors.append("snapshot")
    return {"ok": not errors, "errors": errors}