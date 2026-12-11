"""Report rendering: Markdown (for humans), CSV (for spreadsheets/tickets), JSON (for tooling)."""
from __future__ import annotations

import csv
import io
import json
from collections import defaultdict
from pathlib import Path

from .models import ReviewResult

FINDING_FIELDS = ["severity", "rule_id", "account_key", "account_name", "owner", "message", "recommendation"]


def _md_escape(text: str | None) -> str:
    return (text or "").replace("|", "\\|").replace("\n", " ")


def render_markdown(result: ReviewResult) -> str:
    lines = [
        f"# Service account review — {result.started_at:%Y-%m-%d %H:%M} UTC",
        "",
        f"Run #{result.run_id if result.run_id is not None else '—'} · "
        f"{len(result.accounts)} accounts reviewed · {len(result.findings)} findings",
        "",
        "| Severity | Findings |",
        "|---|---|",
    ]
    lines += [f"| {sev} | {n} |" for sev, n in result.counts_by_severity().items()]

    if result.source_errors:
        lines += ["", "## ⚠ Collection errors", "",
                  "These sources could not be fully read; their accounts are missing from this review.", ""]
        lines += [f"- **{src}**: {_md_escape(msg)}" for src, msg in result.source_errors.items()]

    if result.new_accounts or result.removed_accounts:
        lines += ["", "## Changes since the previous review", ""]
        lines += [f"- ➕ new: `{k}`" for k in result.new_accounts]
        lines += [f"- ➖ removed: `{k}`" for k in result.removed_accounts]

    by_owner: dict[str, list] = defaultdict(list)
    for f in result.findings:
        by_owner[f.owner or "(no owner)"].append(f)

    lines += ["", "## Findings by owner"]
    if not result.findings:
        lines += ["", "No findings. 🎉"]
    for owner in sorted(by_owner, key=lambda o: (o == "(no owner)", o.lower())):
        lines += ["", f"### {owner}", "", "| Severity | Account | Issue | Recommended action |", "|---|---|---|---|"]
        for f in by_owner[owner]:
            lines.append(f"| {f.severity} | `{_md_escape(f.account_key)}` | {_md_escape(f.message)} "
                         f"| {_md_escape(f.recommendation)} |")

    lines += ["", "## Inventory", "", "| Account | Owner | Last used | Active keys | Permissions |",
              "|---|---|---|---|---|"]
    for a in result.accounts:
        last = a.effective_last_used
        perms = ", ".join(a.permissions[:5]) + (f" (+{len(a.permissions) - 5})" if len(a.permissions) > 5 else "")
        lines.append(f"| `{_md_escape(a.key)}` | {_md_escape(a.owner) or '—'} | "
                     f"{last.date() if last else 'never'} | {len(a.active_credentials)} | {_md_escape(perms)} |")
    return "\n".join(lines) + "\n"


def render_csv(result: ReviewResult) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=FINDING_FIELDS, extrasaction="ignore")
    writer.writeheader()
    for f in result.findings:
        writer.writerow(f.to_dict())
    return buf.getvalue()


def render_json(result: ReviewResult) -> str:
    return json.dumps({
        "run_id": result.run_id,
        "started_at": result.started_at.isoformat(),
        "summary": result.counts_by_severity(),
        "source_errors": result.source_errors,
        "new_accounts": result.new_accounts,
        "removed_accounts": result.removed_accounts,
        "findings": [f.to_dict() for f in result.findings],
        "accounts": [a.to_dict() for a in result.accounts],
    }, indent=2)


RENDERERS = {"markdown": (render_markdown, "md"), "csv": (render_csv, "csv"), "json": (render_json, "json")}


def write_reports(result: ReviewResult, out_dir: Path, formats: list[str]) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = result.started_at.strftime("%Y%m%dT%H%M%SZ")
    if result.run_id is not None:
        stamp += f"-run{result.run_id}"
    written = []
    for fmt in formats:
        if fmt not in RENDERERS:
            raise ValueError(f"unknown report format {fmt!r}; available: {sorted(RENDERERS)}")
        render, ext = RENDERERS[fmt]
        path = out_dir / f"service-account-review-{stamp}.{ext}"
        path.write_text(render(result), encoding="utf-8")
        written.append(path)
    return written
