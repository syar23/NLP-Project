"""Notifications: a Slack summary and/or one email per owner listing their findings.

Config (all optional):

notify:
  min_severity: medium            # only notify about findings at or above this
  slack_webhook_url_env: SAREVIEW_SLACK_WEBHOOK   # env var holding the webhook URL
  email:
    smtp_host: smtp.example.com
    smtp_port: 587
    starttls: true
    username_env: SAREVIEW_SMTP_USER
    password_env: SAREVIEW_SMTP_PASSWORD
    from: security@example.com
    fallback_to: security@example.com   # gets findings for accounts with no / non-email owner
    owner_domain: example.com           # owner "jdoe" -> jdoe@example.com

Secrets are read from environment variables, never from the config file.
"""
from __future__ import annotations

import json
import logging
import os
import smtplib
import urllib.request
from collections import defaultdict
from email.message import EmailMessage

from .models import Finding, ReviewResult, Severity

log = logging.getLogger(__name__)


def _filtered(result: ReviewResult, cfg: dict) -> list[Finding]:
    floor = Severity.parse(cfg.get("min_severity", "medium"))
    return [f for f in result.findings if f.severity >= floor]


def slack_message(result: ReviewResult, findings: list[Finding]) -> dict:
    counts = defaultdict(int)
    for f in findings:
        counts[str(f.severity)] += 1
    summary = ", ".join(f"{n} {s}" for s, n in counts.items()) or "nothing at or above the threshold"
    top = "\n".join(f"• *{f.severity}* `{f.account_key}` — {f.message}" for f in findings[:10])
    more = f"\n…and {len(findings) - 10} more" if len(findings) > 10 else ""
    errors = ""
    if result.source_errors:
        errors = "\n:warning: Collection errors: " + ", ".join(result.source_errors)
    return {"text": f"*Service account review* ({len(result.accounts)} accounts): {summary}\n{top}{more}{errors}"}


def send_slack(result: ReviewResult, cfg: dict) -> None:
    url = os.environ.get(cfg.get("slack_webhook_url_env", "SAREVIEW_SLACK_WEBHOOK"))
    if not url:
        return
    body = json.dumps(slack_message(result, _filtered(result, cfg))).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        resp.read()
    log.info("sent Slack summary")


def owner_address(owner: str | None, email_cfg: dict) -> str | None:
    if not owner:
        return None
    if "@" in owner:
        return owner
    domain = email_cfg.get("owner_domain")
    return f"{owner}@{domain}" if domain else None


def group_by_recipient(findings: list[Finding], email_cfg: dict) -> dict[str, list[Finding]]:
    groups: dict[str, list[Finding]] = defaultdict(list)
    fallback = email_cfg.get("fallback_to")
    for f in findings:
        to = owner_address(f.owner, email_cfg) or fallback
        if to:
            groups[to].append(f)
    return groups


def send_emails(result: ReviewResult, cfg: dict) -> None:
    email_cfg = cfg.get("email")
    if not email_cfg:
        return
    groups = group_by_recipient(_filtered(result, cfg), email_cfg)
    if not groups:
        return
    with smtplib.SMTP(email_cfg["smtp_host"], int(email_cfg.get("smtp_port", 587)), timeout=30) as smtp:
        if email_cfg.get("starttls", True):
            smtp.starttls()
        user = os.environ.get(email_cfg.get("username_env", "SAREVIEW_SMTP_USER"))
        if user:
            smtp.login(user, os.environ.get(email_cfg.get("password_env", "SAREVIEW_SMTP_PASSWORD"), ""))
        for to, findings in groups.items():
            msg = EmailMessage()
            msg["From"] = email_cfg["from"]
            msg["To"] = to
            msg["Subject"] = f"Action needed: {len(findings)} service account finding(s) to review"
            body = [
                "The periodic service account review found the following issues with accounts you own.",
                "Please fix them, or confirm each account is still needed by recording an attestation.",
                "",
            ]
            for f in findings:
                body += [f"[{str(f.severity).upper()}] {f.account_key}", f"  Issue:  {f.message}",
                         f"  Action: {f.recommendation}", ""]
            msg.set_content("\n".join(body))
            smtp.send_message(msg)
    log.info("sent %d owner email(s)", len(groups))


def notify(result: ReviewResult, cfg: dict) -> None:
    for sender in (send_slack, send_emails):
        try:
            sender(result, cfg)
        except Exception:
            # A failed notification must not lose the review itself (already saved).
            log.exception("notification via %s failed", sender.__name__)
