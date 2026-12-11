# sareview: periodic review of AWS service accounts

`sareview` reviews the IAM users (and optionally roles) that your systems use to call AWS.
It finds risky or abandoned accounts, keeps a history of every review, and tracks whether
each account's owner has confirmed it is still needed.

Each run:

1. **Collects** service accounts from one AWS account, several, or a whole AWS Organization.
2. **Evaluates rules**: inactivity, key age, unused keys, ownership, admin privileges, console access.
3. **Compares** with the previous run: new accounts, removed accounts.
4. **Checks attestations**: owners confirm each account is still needed, once per review cycle.
5. **Reports** in Markdown, CSV and JSON (local or S3), and **notifies** via Slack and/or email to each owner.

## What counts as a service account

AWS has no "service account" type, so you choose how to identify them (`identify` in the config).
A user matches if any of these criteria match:

| Criterion | Matches |
|---|---|
| `programmatic_only: true` (default) | users with access keys and no console password |
| `tag: {key: AccountType, value: service}` | users explicitly tagged |
| `path_prefix: /service/` | users created under an IAM path |

Set `include_roles: true` to also review IAM roles. Service-linked roles and IAM Identity Center roles are skipped.

## Checks

| Rule | Default | Flags |
|---|---|---|
| `inactive_account` | high, 90 days | no activity from the account or any of its keys, or never used |
| `stale_credential` | high, 90 days | active access key older than the limit (CIS 1.14) |
| `unused_credential` | medium, 45 days | active key unused or never used (CIS 1.12) |
| `multiple_active_credentials` | low, max 1 | more than one active key (CIS 1.13) |
| `inactive_credential_present` | low | deactivated keys not yet deleted |
| `missing_owner` | medium | no `Owner` tag and no owner override |
| `unknown_owner` | high | owner isn't on your roster of current staff/teams (needs `valid_owners_file`) |
| `privileged_access` | critical | `AdministratorAccess`, `IAMFullAccess`, `PowerUserAccess`, or any policy (inline, customer-managed, or via a group) that allows `*` or `iam:*` on `*` |
| `console_access` | medium | service account has a console password |
| `missing_description` | low | no `Description` tag |
| `attestation_overdue` | medium | owner never confirmed the account, or their confirmation is older than `review_cycle_days`. A `revoke` decision on an account that still exists is escalated. |

Every rule's threshold and severity can be changed, and any rule can be turned off, in `rules:`.

## Quick start

```bash
cd service-account-review
```

```bash
pip install .
```

```bash
cp examples/sareview.yaml sareview.yaml
```

Edit `sareview.yaml`, then run a review with credentials that have the permissions in
[`deploy/iam/reviewer-policy.json`](deploy/iam/reviewer-policy.json):

```bash
sareview -c sareview.yaml run
```

Other commands:

```bash
sareview -c sareview.yaml attest "aws-org:111122223333:user/ci-deployer" --by alice@example.com --decision keep --note "prod deploys"
```

```bash
sareview -c sareview.yaml history
```

```bash
sareview -c sareview.yaml show 3
```

`run` options: `--fail-on high` exits with code 1 when there are findings at or above that severity
(useful in CI), `--strict` exits with code 2 if any source failed to collect, `--dry-run` doesn't save
the run, and `--no-notify` skips Slack and email.

## Scheduling

See [`deploy/schedule.md`](deploy/schedule.md). On AWS the recommended setup is a Lambda function
triggered weekly by EventBridge Scheduler, storing its database and reports in S3, with the
read-only role in [`deploy/iam/reviewer-role.yaml`](deploy/iam/reviewer-role.yaml) deployed to each
member account by a StackSet. Cron on any host with AWS credentials also works.

## Accounts outside AWS

A `file` source reads a JSON or CSV inventory (format in `sareview/sources/file.py`), so accounts
exported from other systems go through the same rules, history and attestations.

## Development

```bash
pip install -e ".[test]"
```

```bash
pytest
```

The AWS collector is tested against [moto](https://github.com/getmoto/moto), which mocks IAM,
STS, Organizations and S3.

## Limitations

- IAM reports activity only for the account and its access keys. It doesn't show which actions an
  account uses, so `privileged_access` tells you an account is over-privileged but not what to narrow
  it to. IAM Access Analyzer policy generation can produce that policy from CloudTrail.
- Role trust policies (who can assume a role, including other AWS accounts) aren't reviewed yet.
- The SQLite database is downloaded from S3, updated and uploaded again. Don't run two reviews
  against the same S3 database at the same time, or one run's history will be lost.
