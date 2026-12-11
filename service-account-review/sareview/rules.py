"""Review rules.

Each rule inspects one service account and yields findings. Every rule can be
turned off or tuned in the ``rules:`` section of the config; anything not set
there uses DEFAULT_RULES below. Defaults follow the CIS AWS Foundations
Benchmark where it has an opinion (1.12 unused credentials 45 days, 1.13 one
active key, 1.14 rotate keys every 90 days).
"""
from __future__ import annotations

import copy
import fnmatch
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterator

from .models import Finding, ServiceAccount, Severity

DEFAULT_RULES: dict[str, dict[str, Any]] = {
    "inactive_account": {"enabled": True, "severity": "high", "days": 90},
    "stale_credential": {"enabled": True, "severity": "high", "days": 90},
    "unused_credential": {"enabled": True, "severity": "medium", "days": 45},
    "multiple_active_credentials": {"enabled": True, "severity": "low", "max": 1},
    "inactive_credential_present": {"enabled": True, "severity": "low"},
    "missing_owner": {"enabled": True, "severity": "medium"},
    # Owners must be in this list (or file, one per line) - catches accounts
    # owned by people who have left. Disabled unless a list is configured.
    "unknown_owner": {"enabled": True, "severity": "high", "valid_owners": None, "valid_owners_file": None},
    "privileged_access": {
        "enabled": True,
        "severity": "critical",
        "patterns": [
            "managed:AdministratorAccess*",
            "managed:IAMFullAccess*",
            "managed:PowerUserAccess*",
            "wildcard-admin:*",
            "wildcard-iam:*",
        ],
    },
    "console_access": {"enabled": True, "severity": "medium"},
    "missing_description": {"enabled": True, "severity": "low"},
    "disabled_with_credentials": {"enabled": True, "severity": "low"},
    # Evaluated by the engine, using attestations stored in the database.
    "attestation_overdue": {"enabled": True, "severity": "medium"},
}

RuleFn = Callable[[ServiceAccount, dict[str, Any], datetime], Iterator[tuple[str, str]]]
_RULES: dict[str, RuleFn] = {}


def rule(rule_id: str):
    def deco(fn: RuleFn) -> RuleFn:
        _RULES[rule_id] = fn
        return fn

    return deco


def merge_rule_config(user: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    merged = copy.deepcopy(DEFAULT_RULES)
    for rule_id, overrides in (user or {}).items():
        if rule_id not in merged:
            raise ValueError(f"unknown rule {rule_id!r}; available: {sorted(merged)}")
        if overrides is False:
            overrides = {"enabled": False}
        merged[rule_id].update(overrides or {})
    for cfg in merged.values():
        cfg["severity"] = Severity.parse(cfg["severity"])
    return merged


def evaluate(accounts: list[ServiceAccount], config: dict[str, dict[str, Any]], now: datetime) -> list[Finding]:
    findings: list[Finding] = []
    for sa in accounts:
        for rule_id, fn in _RULES.items():
            cfg = config[rule_id]
            if not cfg.get("enabled", True):
                continue
            for message, recommendation in fn(sa, cfg, now):
                findings.append(Finding(rule_id, cfg["severity"], sa.key, sa.name, sa.owner, message, recommendation))
    return findings


def _days(now: datetime, then: datetime) -> int:
    return (now - then).days


# --------------------------------------------------------------------- rules


@rule("inactive_account")
def _inactive_account(sa, cfg, now):
    if sa.disabled:
        return
    last = sa.effective_last_used
    days = cfg["days"]
    if last is None:
        if sa.created_at and _days(now, sa.created_at) >= days:
            yield (f"Never used since creation {_days(now, sa.created_at)} days ago",
                   "Confirm with the owner and delete the account if it is not needed.")
    elif _days(now, last) >= days:
        yield (f"No activity for {_days(now, last)} days (last used {last.date()})",
               "Confirm with the owner; disable, then delete if nothing breaks.")


@rule("stale_credential")
def _stale_credential(sa, cfg, now):
    for c in sa.active_credentials:
        if c.created_at and _days(now, c.created_at) >= cfg["days"]:
            yield (f"Credential {c.id} is {_days(now, c.created_at)} days old (limit {cfg['days']})",
                   "Rotate the key: create a new one, deploy it, then deactivate and delete the old one.")


@rule("unused_credential")
def _unused_credential(sa, cfg, now):
    days = cfg["days"]
    for c in sa.active_credentials:
        if c.last_used_at is None:
            if c.created_at and _days(now, c.created_at) >= days:
                yield (f"Credential {c.id} has never been used ({_days(now, c.created_at)} days since creation)",
                       "Deactivate and delete the unused key.")
        elif _days(now, c.last_used_at) >= days:
            yield (f"Credential {c.id} unused for {_days(now, c.last_used_at)} days",
                   "Deactivate the key; delete it if nothing breaks.")


@rule("multiple_active_credentials")
def _multiple_active(sa, cfg, now):
    n = len(sa.active_credentials)
    if n > cfg["max"]:
        yield (f"{n} active credentials (max {cfg['max']})",
               "Keep one active key; a second should only exist briefly during rotation.")


@rule("inactive_credential_present")
def _inactive_present(sa, cfg, now):
    inactive = [c.id for c in sa.credentials if not c.active]
    if inactive:
        yield (f"Deactivated credentials still exist: {', '.join(inactive)}",
               "Delete deactivated keys once you've confirmed nothing depends on them.")


@rule("missing_owner")
def _missing_owner(sa, cfg, now):
    if not sa.owner:
        yield ("No owner recorded", "Tag the account with its owning person or team (e.g. the Owner tag).")


_owner_cache: dict[str, set[str]] = {}


def _valid_owners(cfg) -> set[str] | None:
    owners: set[str] = set()
    configured = False
    if cfg.get("valid_owners"):
        configured = True
        owners |= {o.strip().lower() for o in cfg["valid_owners"]}
    path = cfg.get("valid_owners_file")
    if path:
        configured = True
        if path not in _owner_cache:
            lines = Path(path).read_text(encoding="utf-8").splitlines()
            _owner_cache[path] = {ln.strip().lower() for ln in lines if ln.strip() and not ln.startswith("#")}
        owners |= _owner_cache[path]
    return owners if configured else None


@rule("unknown_owner")
def _unknown_owner(sa, cfg, now):
    valid = _valid_owners(cfg)
    if valid is not None and sa.owner and sa.owner.strip().lower() not in valid:
        yield (f"Owner {sa.owner!r} is not a current employee or team",
               "Reassign the account to an active owner, or decommission it.")


@rule("privileged_access")
def _privileged(sa, cfg, now):
    hits = [p for p in sa.permissions if any(fnmatch.fnmatch(p, pat) for pat in cfg["patterns"])]
    if hits:
        yield (f"Privileged access: {', '.join(hits)}",
               "Replace with a least-privilege policy scoped to the actions and resources actually used "
               "(IAM Access Analyzer can generate one from CloudTrail activity).")


@rule("console_access")
def _console(sa, cfg, now):
    if "console-access" in sa.permissions:
        yield ("Service account has a console password",
               "Delete the login profile; service accounts should only use programmatic access.")


@rule("missing_description")
def _missing_description(sa, cfg, now):
    if not sa.description:
        yield ("No description of what the account is for",
               "Record its purpose (e.g. the Description tag) so reviewers can judge whether it's still needed.")


@rule("disabled_with_credentials")
def _disabled_with_creds(sa, cfg, now):
    if sa.disabled and sa.active_credentials:
        yield ("Account is disabled but still has active credentials",
               "Deactivate or delete the credentials.")
