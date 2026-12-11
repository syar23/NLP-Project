"""Command-line interface.

  sareview run      collect accounts, evaluate rules, save history, write reports, notify
  sareview attest   record an owner's decision (keep / revoke / modify) for an account
  sareview history  list past review runs
  sareview show     print findings from a past run
"""
from __future__ import annotations

import argparse
import logging
import sys
import tempfile
from pathlib import Path

from .config import load_config
from .engine import run_review
from .models import Attestation, Severity, utcnow
from .notify import notify
from .report import write_reports
from .s3 import local_database, upload_reports
from .store import Store


def cmd_run(args) -> int:
    config = load_config(args.config)
    with local_database(config.database, write_back=not args.dry_run) as db_path:
        store = Store(db_path)
        try:
            result = run_review(config, store, persist=not args.dry_run)
        finally:
            store.close()

    report_dir = config.report_dir
    if str(report_dir).startswith("s3://"):
        with tempfile.TemporaryDirectory() as tmp:
            paths = write_reports(result, Path(tmp), config.report_formats)
            written = upload_reports(paths, str(report_dir))
    else:
        written = [str(p) for p in write_reports(result, Path(report_dir), config.report_formats)]

    counts = ", ".join(f"{n} {s}" for s, n in result.counts_by_severity().items() if n) or "no findings"
    print(f"Reviewed {len(result.accounts)} service accounts: {counts}")
    for src, err in result.source_errors.items():
        print(f"WARNING: source {src} failed: {err}", file=sys.stderr)
    for w in written:
        print(f"Report: {w}")

    if not args.no_notify and not args.dry_run:
        notify(result, config.notify)

    if result.source_errors and args.strict:
        return 2
    if args.fail_on:
        floor = Severity.parse(args.fail_on)
        if any(f.severity >= floor for f in result.findings):
            return 1
    return 0


def cmd_attest(args) -> int:
    config = load_config(args.config)
    with local_database(config.database) as db_path:
        store = Store(db_path)
        try:
            if not store.known_account(args.account) and not args.force:
                print(f"Unknown account {args.account!r} (not seen in any review run). "
                      "Check the key in the report, or pass --force.", file=sys.stderr)
                return 1
            store.add_attestation(Attestation(args.account, args.by, args.decision, args.note or "", utcnow()))
        finally:
            store.close()
    print(f"Recorded '{args.decision}' for {args.account} by {args.by}")
    return 0


def cmd_history(args) -> int:
    config = load_config(args.config)
    with local_database(config.database, write_back=False) as db_path:
        store = Store(db_path)
        rows = store.list_runs(args.limit)
        store.close()
    if not rows:
        print("No review runs yet.")
    for r in rows:
        print(f"#{r['id']:<4} {r['started_at'][:19]}  accounts={r['account_count']:<5} "
              f"findings={r['finding_count']:<5} worst={r['max_severity'] or '-'}")
    return 0


def cmd_show(args) -> int:
    config = load_config(args.config)
    with local_database(config.database, write_back=False) as db_path:
        store = Store(db_path)
        rows = store.run_findings(args.run_id)
        store.close()
    for r in rows:
        print(f"[{r['severity']:<8}] {r['account_key']}  ({r['owner'] or 'no owner'})\n"
              f"           {r['message']}\n           -> {r['recommendation']}")
    if not rows:
        print("No findings for that run (or the run does not exist).")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sareview", description="Periodic review of AWS service accounts.")
    p.add_argument("-c", "--config", default="sareview.yaml", help="config file (default: sareview.yaml)")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="command", required=True)

    r = sub.add_parser("run", help="run a review now")
    r.add_argument("--fail-on", metavar="SEVERITY",
                   help="exit 1 if any finding is at or above this severity (low/medium/high/critical)")
    r.add_argument("--strict", action="store_true", help="exit 2 if any source failed to collect")
    r.add_argument("--no-notify", action="store_true", help="skip Slack/email notifications")
    r.add_argument("--dry-run", action="store_true", help="don't save the run to history or notify")
    r.set_defaults(func=cmd_run)

    a = sub.add_parser("attest", help="record an owner's decision about an account")
    a.add_argument("account", help="account key as shown in the report, e.g. aws-prod:123456789012:user/ci-deployer")
    a.add_argument("--by", required=True, help="who is attesting (email or username)")
    a.add_argument("--decision", required=True, choices=["keep", "revoke", "modify"])
    a.add_argument("--note", help="justification")
    a.add_argument("--force", action="store_true", help="allow accounts not yet seen in a review")
    a.set_defaults(func=cmd_attest)

    h = sub.add_parser("history", help="list past review runs")
    h.add_argument("--limit", type=int, default=20)
    h.set_defaults(func=cmd_history)

    s = sub.add_parser("show", help="show findings for a past run")
    s.add_argument("run_id", type=int)
    s.set_defaults(func=cmd_show)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
