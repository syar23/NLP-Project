"""Inventory file source (JSON or CSV) for accounts outside AWS.

Export accounts from any other system into this format and point a ``file``
source at it.

JSON: a list of objects (or ``{"accounts": [...]}``) with the ServiceAccount
fields: id, name, owner, description, created_at, last_used_at, disabled,
permissions (list), tags (object), credentials (list of
{id, created_at, last_used_at, active}).

CSV: one row per account with columns id, name, owner, description,
created_at, last_used_at, disabled, permissions (comma/semicolon separated).
Credentials cannot be expressed in CSV; use JSON for those.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

from ..models import ServiceAccount
from .base import Source, register


@register("file")
class FileSource(Source):
    def collect(self) -> list[ServiceAccount]:
        path = Path(self.options["path"])
        if not path.is_absolute() and self.options.get("_base_dir"):
            path = Path(self.options["_base_dir"]) / path
        if path.suffix.lower() == ".csv":
            with path.open(newline="", encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
        else:
            data = json.loads(path.read_text(encoding="utf-8"))
            rows = data["accounts"] if isinstance(data, dict) else data
        accounts = [ServiceAccount.from_dict(r) for r in rows]
        for sa in accounts:
            sa.source = self.name
        return accounts
