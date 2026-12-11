"""Source plugin interface and registry."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Callable

from ..models import ServiceAccount


class Source(ABC):
    """Collects service accounts from one system (a cloud account, project, file...)."""

    def __init__(self, name: str, options: dict[str, Any]):
        self.name = name
        self.options = options
        # Partial failures (e.g. one AWS account in an Organization) that did
        # not stop the whole collection. Reported alongside the review.
        self.errors: dict[str, str] = {}

    @abstractmethod
    def collect(self) -> list[ServiceAccount]:
        ...


_REGISTRY: dict[str, Callable[[str, dict[str, Any]], Source]] = {}


def register(type_name: str):
    def deco(cls):
        _REGISTRY[type_name] = cls
        return cls

    return deco


def build_source(spec: dict[str, Any]) -> Source:
    # Built-in sources register themselves on import; boto3 is only imported
    # inside the AWS source when it actually runs.
    from . import aws, file  # noqa: F401

    type_name = spec.get("type")
    if type_name not in _REGISTRY:
        raise ValueError(f"unknown source type {type_name!r}; available: {sorted(_REGISTRY)}")
    name = spec.get("name") or type_name
    options = {k: v for k, v in spec.items() if k not in ("type", "name")}
    return _REGISTRY[type_name](name, options)
