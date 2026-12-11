"""Configuration loading."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .rules import merge_rule_config


@dataclass
class Config:
    sources: list[dict[str, Any]]
    rules: dict[str, dict[str, Any]]
    review_cycle_days: int = 90
    # Local paths, or s3://bucket/key URIs (useful when running in Lambda/ECS).
    database: Path | str = Path("sareview.db")
    report_dir: Path | str = Path("reports")
    report_formats: list[str] = field(default_factory=lambda: ["markdown", "csv", "json"])
    # account_key glob -> owner; fills in / overrides owners the source doesn't know
    owners: dict[str, str] = field(default_factory=dict)
    # account_key globs to leave out of the review entirely
    exclude: list[str] = field(default_factory=list)
    notify: dict[str, Any] = field(default_factory=dict)
    base_dir: Path = Path(".")


def load_config(path: str | Path) -> Config:
    path = Path(path)
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    base = path.parent.resolve()

    def rel(p: str | None, default: str) -> Path | str:
        if p and str(p).startswith("s3://"):
            return str(p)
        p = Path(p or default)
        return p if p.is_absolute() else base / p

    sources = raw.get("sources") or []
    if not sources:
        raise ValueError("config must define at least one entry under 'sources'")
    for s in sources:
        s.setdefault("_base_dir", str(base))

    rules_raw = raw.get("rules") or {}
    uo = rules_raw.get("unknown_owner")
    if isinstance(uo, dict) and uo.get("valid_owners_file"):
        uo["valid_owners_file"] = str(rel(uo["valid_owners_file"], ""))

    report = raw.get("report") or {}
    return Config(
        sources=sources,
        rules=merge_rule_config(rules_raw),
        review_cycle_days=int(raw.get("review_cycle_days", 90)),
        database=rel(raw.get("database"), "sareview.db"),
        report_dir=rel(report.get("dir"), "reports"),
        report_formats=list(report.get("formats") or ["markdown", "csv", "json"]),
        owners=dict(raw.get("owners") or {}),
        exclude=list(raw.get("exclude") or []),
        notify=dict(raw.get("notify") or {}),
        base_dir=base,
    )
