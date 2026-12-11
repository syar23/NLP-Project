import json
from datetime import datetime, timedelta, timezone

import pytest

from sareview.cli import main
from sareview.config import load_config
from sareview.engine import run_review
from sareview.models import Attestation
from sareview.store import Store

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def write_inventory(path, accounts):
    path.write_text(json.dumps(accounts))


@pytest.fixture
def setup(tmp_path):
    inv = tmp_path / "inventory.json"
    write_inventory(inv, [
        {"id": "ci", "owner": "team", "description": "d", "created_at": "2026-11-01T00:00:00Z",
         "last_used_at": "2026-11-30T00:00:00Z"},
        {"id": "old", "owner": "team", "description": "d", "created_at": "2024-01-01T00:00:00Z",
         "last_used_at": "2025-01-01T00:00:00Z", "permissions": ["managed:AdministratorAccess"]},
    ])
    cfg = tmp_path / "sareview.yaml"
    cfg.write_text(
        "sources:\n  - {type: file, name: inv, path: inventory.json}\n"
        "database: state/sareview.db\nreport: {dir: out}\n"
        "review_cycle_days: 90\n"
        "owners: {'inv:ci': ci-owners}\n"
    )
    return tmp_path, inv, cfg


def keys(findings, rule):
    return {f.account_key for f in findings if f.rule_id == rule}


def test_periodic_cycle_with_attestations_and_diffs(setup):
    tmp, inv, cfg_path = setup
    config = load_config(cfg_path)
    store = Store(config.database)

    r1 = run_review(config, store, now=NOW)
    assert r1.run_id == 1
    assert r1.new_accounts == []  # first run: nothing to diff against
    assert keys(r1.findings, "attestation_overdue") == {"inv:ci", "inv:old"}
    assert keys(r1.findings, "inactive_account") == {"inv:old"}
    assert keys(r1.findings, "privileged_access") == {"inv:old"}
    assert {a.key: a.owner for a in r1.accounts}["inv:ci"] == "ci-owners"  # owner override applied

    # Owners respond: ci is kept, old is to be revoked.
    store.add_attestation(Attestation("inv:ci", "alice", "keep", "", NOW))
    store.add_attestation(Attestation("inv:old", "bob", "revoke", "unused", NOW))

    # Next cycle: a new account appears; 'old' still exists although revoked.
    data = json.loads(inv.read_text())
    data.append({"id": "new", "owner": "team", "description": "d", "created_at": "2026-12-05T00:00:00Z"})
    write_inventory(inv, data)
    r2 = run_review(config, store, now=NOW + timedelta(days=10))
    assert r2.new_accounts == ["inv:new"]
    overdue = {f.account_key: f for f in r2.findings if f.rule_id == "attestation_overdue"}
    assert "inv:ci" not in overdue
    assert "still exists" in overdue["inv:old"].message
    assert "inv:new" in overdue

    # After a full cycle the 'keep' attestation expires.
    write_inventory(inv, [d for d in data if d["id"] != "new"])
    r3 = run_review(config, store, now=NOW + timedelta(days=95))
    assert r3.removed_accounts == ["inv:new"]
    assert "inv:ci" in keys(r3.findings, "attestation_overdue")
    store.close()


def test_failed_source_is_reported_not_treated_as_removal(setup):
    tmp, inv, cfg_path = setup
    config = load_config(cfg_path)
    store = Store(config.database)
    run_review(config, store, now=NOW)
    inv.unlink()
    r = run_review(config, store, now=NOW)
    assert "inv" in r.source_errors
    assert r.removed_accounts == []
    store.close()


def test_cli_run_attest_history(setup, capsys):
    tmp, inv, cfg_path = setup
    c = str(cfg_path)
    assert main(["-c", c, "run", "--no-notify"]) == 0
    assert main(["-c", c, "run", "--no-notify", "--fail-on", "critical"]) == 1  # AdministratorAccess
    out = capsys.readouterr().out
    assert "Reviewed 2 service accounts" in out
    md = sorted((tmp / "out").glob("*.md"))
    assert md and "inv:old" in md[-1].read_text()
    assert sorted((tmp / "out").glob("*.csv")) and sorted((tmp / "out").glob("*.json"))

    assert main(["-c", c, "attest", "inv:ci", "--by", "alice", "--decision", "keep"]) == 0
    assert main(["-c", c, "attest", "inv:typo", "--by", "alice", "--decision", "keep"]) == 1
    assert main(["-c", c, "history"]) == 0
    assert "#2" in capsys.readouterr().out
    assert main(["-c", c, "show", "1"]) == 0

    # dry run doesn't add history
    main(["-c", c, "run", "--dry-run"])
    assert len(Store(tmp / "state" / "sareview.db").list_runs()) == 2
