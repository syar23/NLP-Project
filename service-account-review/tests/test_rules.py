from datetime import datetime, timedelta, timezone

import pytest

from sareview.models import Credential, ServiceAccount, Severity
from sareview.rules import evaluate, merge_rule_config

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def days_ago(n):
    return NOW - timedelta(days=n)


def account(**kw):
    defaults = dict(id="1:user/x", name="x", source="aws", owner="team", description="does things",
                    created_at=days_ago(400), last_used_at=None, credentials=[], permissions=[])
    defaults.update(kw)
    return ServiceAccount(**defaults)


def rule_ids(sa, overrides=None):
    return sorted({f.rule_id for f in evaluate([sa], merge_rule_config(overrides), NOW)})


def test_healthy_account_has_no_findings():
    sa = account(credentials=[Credential("AKIA1", created_at=days_ago(30), last_used_at=days_ago(1))])
    assert rule_ids(sa) == []


def test_inactive_and_never_used():
    assert "inactive_account" in rule_ids(account(last_used_at=days_ago(120)))
    assert "inactive_account" in rule_ids(account())  # never used, created 400 days ago
    assert "inactive_account" not in rule_ids(account(created_at=days_ago(10)))  # brand new


def test_credential_rules():
    old_unused = Credential("AKIA1", created_at=days_ago(200), last_used_at=days_ago(60))
    never = Credential("AKIA2", created_at=days_ago(50))
    inactive = Credential("AKIA3", created_at=days_ago(10), active=False)
    ids = rule_ids(account(credentials=[old_unused, never, inactive]))
    assert {"stale_credential", "unused_credential", "multiple_active_credentials",
            "inactive_credential_present"} <= set(ids)


def test_ownership_rules(tmp_path):
    assert "missing_owner" in rule_ids(account(owner=None))
    roster = tmp_path / "owners.txt"
    roster.write_text("# active\nteam-a\n")
    cfg = {"unknown_owner": {"valid_owners_file": str(roster)}}
    assert "unknown_owner" in rule_ids(account(owner="someone-who-left"), cfg)
    assert "unknown_owner" not in rule_ids(account(owner="Team-A"), cfg)
    # Without a roster configured the rule is a no-op.
    assert "unknown_owner" not in rule_ids(account(owner="anyone"))


def test_privileged_and_console():
    f = evaluate([account(permissions=["managed:AdministratorAccess", "inline:read", "console-access"])],
                 merge_rule_config(None), NOW)
    priv = [x for x in f if x.rule_id == "privileged_access"]
    assert priv and priv[0].severity == Severity.CRITICAL and "inline:read" not in priv[0].message
    assert any(x.rule_id == "console_access" for x in f)
    assert "privileged_access" in rule_ids(account(permissions=["wildcard-admin:managed:p (via group g)"]))


def test_rule_overrides():
    sa = account(last_used_at=days_ago(120))
    assert "inactive_account" not in rule_ids(sa, {"inactive_account": {"days": 180}})
    assert "inactive_account" not in rule_ids(sa, {"inactive_account": False})
    f = evaluate([sa], merge_rule_config({"inactive_account": {"severity": "low"}}), NOW)
    assert [x.severity for x in f if x.rule_id == "inactive_account"] == [Severity.LOW]
    with pytest.raises(ValueError):
        merge_rule_config({"no_such_rule": {}})
