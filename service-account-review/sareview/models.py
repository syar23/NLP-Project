"""Core data types shared by sources, rules, storage and reporting."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str | "Severity") -> "Severity":
        if isinstance(value, Severity):
            return value
        try:
            return cls[str(value).strip().upper()]
        except KeyError as exc:
            raise ValueError(f"unknown severity {value!r}; use one of {[s.name.lower() for s in cls]}") from exc

    def __str__(self) -> str:
        return self.name.lower()


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def parse_dt(value: Any) -> datetime | None:
    """Parse ISO-8601 strings / datetimes into timezone-aware UTC datetimes."""
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


@dataclass
class Credential:
    """A long-lived secret attached to a service account (access key, SA key, token...)."""

    id: str
    created_at: datetime | None = None
    last_used_at: datetime | None = None
    active: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "created_at": _iso(self.created_at),
            "last_used_at": _iso(self.last_used_at),
            "active": self.active,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Credential":
        return cls(
            id=str(d["id"]),
            created_at=parse_dt(d.get("created_at")),
            last_used_at=parse_dt(d.get("last_used_at")),
            active=bool(d.get("active", True)),
        )


@dataclass
class ServiceAccount:
    id: str
    name: str
    source: str
    owner: str | None = None
    description: str | None = None
    created_at: datetime | None = None
    last_used_at: datetime | None = None
    disabled: bool = False
    credentials: list[Credential] = field(default_factory=list)
    permissions: list[str] = field(default_factory=list)
    tags: dict[str, str] = field(default_factory=dict)

    @property
    def key(self) -> str:
        """Stable identifier across runs and sources."""
        return f"{self.source}:{self.id}"

    @property
    def active_credentials(self) -> list[Credential]:
        return [c for c in self.credentials if c.active]

    @property
    def effective_last_used(self) -> datetime | None:
        """Most recent activity of the account or any of its credentials."""
        stamps = [self.last_used_at] + [c.last_used_at for c in self.credentials]
        stamps = [s for s in stamps if s]
        return max(stamps) if stamps else None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["created_at"] = _iso(self.created_at)
        d["last_used_at"] = _iso(self.last_used_at)
        d["credentials"] = [c.to_dict() for c in self.credentials]
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any], default_source: str = "inventory") -> "ServiceAccount":
        perms = d.get("permissions") or []
        if isinstance(perms, str):
            perms = [p.strip() for p in perms.replace(";", ",").split(",") if p.strip()]
        return cls(
            id=str(d["id"]),
            name=str(d.get("name") or d["id"]),
            source=str(d.get("source") or default_source),
            owner=(d.get("owner") or None),
            description=(d.get("description") or None),
            created_at=parse_dt(d.get("created_at")),
            last_used_at=parse_dt(d.get("last_used_at")),
            disabled=str(d.get("disabled", False)).lower() in ("1", "true", "yes"),
            credentials=[Credential.from_dict(c) for c in d.get("credentials") or []],
            permissions=list(perms),
            tags=dict(d.get("tags") or {}),
        )


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    account_key: str
    account_name: str
    owner: str | None
    message: str
    recommendation: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = str(self.severity)
        return d


@dataclass
class Attestation:
    account_key: str
    attested_by: str
    decision: str  # keep | revoke | modify
    note: str
    attested_at: datetime


@dataclass
class ReviewResult:
    run_id: int | None
    started_at: datetime
    accounts: list[ServiceAccount]
    findings: list[Finding]
    new_accounts: list[str] = field(default_factory=list)
    removed_accounts: list[str] = field(default_factory=list)
    source_errors: dict[str, str] = field(default_factory=dict)

    def max_severity(self) -> Severity | None:
        return max((f.severity for f in self.findings), default=None)

    def counts_by_severity(self) -> dict[str, int]:
        counts = {str(s): 0 for s in sorted(Severity, reverse=True)}
        for f in self.findings:
            counts[str(f.severity)] += 1
        return counts
