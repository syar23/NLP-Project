"""Runs one review cycle: collect -> enrich -> evaluate -> compare -> persist."""
from __future__ import annotations

import fnmatch
import logging
from datetime import datetime

from .config import Config
from .models import Finding, ReviewResult, ServiceAccount, utcnow
from .rules import evaluate
from .sources import build_source
from .store import Store

log = logging.getLogger(__name__)


def collect(config: Config) -> tuple[list[ServiceAccount], dict[str, str]]:
    accounts: list[ServiceAccount] = []
    errors: dict[str, str] = {}
    for spec in config.sources:
        source = build_source(spec)
        try:
            accounts.extend(source.collect())
        except Exception as exc:
            # One broken source shouldn't hide the findings from the others,
            # but it must be visible in the report.
            log.exception("source %s failed", source.name)
            errors[source.name] = f"{type(exc).__name__}: {exc}"
        for sub, msg in source.errors.items():
            errors[f"{source.name}/{sub}"] = msg
    return accounts, errors


def apply_overrides(accounts: list[ServiceAccount], config: Config) -> list[ServiceAccount]:
    kept = []
    for sa in accounts:
        if any(fnmatch.fnmatch(sa.key, pat) for pat in config.exclude):
            continue
        for pattern, owner in config.owners.items():
            if fnmatch.fnmatch(sa.key, pattern):
                sa.owner = owner
                break
        kept.append(sa)
    return kept


def attestation_findings(accounts: list[ServiceAccount], store: Store, config: Config,
                         now: datetime) -> list[Finding]:
    cfg = config.rules["attestation_overdue"]
    if not cfg.get("enabled", True):
        return []
    latest = store.latest_attestations()
    out = []
    for sa in accounts:
        att = latest.get(sa.key)
        if att is None:
            out.append(Finding("attestation_overdue", cfg["severity"], sa.key, sa.name, sa.owner,
                               "Never attested by its owner",
                               f"Owner should confirm the account is still needed (`sareview attest {sa.key} ...`)."))
        elif att.decision == "revoke":
            # The owner already said it should go, yet it's still here: escalate.
            out.append(Finding("attestation_overdue", max(cfg["severity"], config.rules["inactive_account"]["severity"]),
                               sa.key, sa.name, sa.owner,
                               f"Marked for revocation by {att.attested_by} on {att.attested_at.date()} but still exists",
                               "Delete the account and its credentials."))
        elif (now - att.attested_at).days >= config.review_cycle_days:
            out.append(Finding("attestation_overdue", cfg["severity"], sa.key, sa.name, sa.owner,
                               f"Last attested {(now - att.attested_at).days} days ago by {att.attested_by} "
                               f"(cycle is {config.review_cycle_days} days)",
                               "Owner should re-confirm the account is still needed."))
    return out


def run_review(config: Config, store: Store, now: datetime | None = None, persist: bool = True) -> ReviewResult:
    now = now or utcnow()
    accounts, errors = collect(config)
    accounts = apply_overrides(accounts, config)

    findings = evaluate(accounts, config.rules, now)
    findings += attestation_findings(accounts, store, config, now)
    findings.sort(key=lambda f: (-f.severity, f.account_key, f.rule_id))

    previous = store.previous_account_keys()
    current = {a.key for a in accounts}
    result = ReviewResult(
        run_id=None,
        started_at=now,
        accounts=sorted(accounts, key=lambda a: a.key),
        findings=findings,
        new_accounts=sorted(current - previous) if previous is not None else [],
        # Don't report accounts as removed when their source (or, for an AWS
        # Organization, their member account) failed this time.
        # Error "src" covers keys "src:..."; error "src/123456789012" covers "src:123456789012:...".
        removed_accounts=sorted(k for k in (previous or set()) - current
                                if not any(k.startswith(e.replace("/", ":", 1) + ":") for e in errors)),
        source_errors=errors,
    )
    if persist:
        store.save_run(result)
    return result
