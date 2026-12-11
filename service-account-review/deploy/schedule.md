# Running the review on a schedule

`sareview run` does one full review and exits, so any scheduler works. History
(previous runs and attestations) lives in the database, which is what lets each
run compare against the last one.

## Option 1: AWS Lambda + EventBridge Scheduler (recommended on AWS)

1. In the security/management account, create an S3 bucket for state and reports
   (enable versioning and default encryption; block public access).
2. Build the package:

   ```bash
   pip install . -t build/
   ```

   ```bash
   cp sareview.yaml build/ && (cd build && zip -qr ../sareview.zip .)
   ```

   In `sareview.yaml`, set `database: s3://<bucket>/sareview/sareview.db` and
   `report.dir: s3://<bucket>/sareview/reports/`.
3. Create a Lambda function (Python 3.12, handler `sareview.lambda_handler.handler`,
   timeout 900 s, 512 MB) with env var `SAREVIEW_CONFIG=sareview.yaml`, plus
   `SAREVIEW_SLACK_WEBHOOK` if you use Slack (store it in Secrets Manager or as an
   encrypted environment variable).
4. Execution role permissions:
   - `organizations:ListAccounts` and `sts:AssumeRole` on
     `arn:aws:iam::*:role/ServiceAccountReviewer` (organization mode), or the
     policy in `iam/reviewer-policy.json` (single account mode);
   - `s3:GetObject`/`s3:PutObject` on the state prefix.
5. Deploy `iam/reviewer-role.yaml` to every member account with a StackSet,
   passing the Lambda execution role ARN as `ReviewerPrincipalArn`.
6. Schedule it, e.g. weekly on Monday 06:00 UTC, with EventBridge Scheduler:
   `cron(0 6 ? * MON *)`.

Lambda runs at most 15 minutes. For very large organizations (thousands of IAM
users), run the same package as an ECS Fargate scheduled task instead.

## Option 2: cron on a host with AWS credentials

```cron
# Weekly, Monday 06:00
0 6 * * 1  cd /opt/sareview && /opt/sareview/.venv/bin/sareview -c sareview.yaml run >> /var/log/sareview.log 2>&1
```

## Recording owner decisions

Owners (or the security team on their behalf) record whether each account is
still needed. A `keep` decision is valid for `review_cycle_days`; `revoke`
escalates the account until it's actually deleted.

```bash
sareview -c sareview.yaml attest "aws-org:111122223333:user/ci-deployer" --by alice@example.com --decision keep --note "Used by the prod deploy pipeline"
```
