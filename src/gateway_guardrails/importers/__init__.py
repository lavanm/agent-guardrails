"""Translate existing API-gateway policies into guardrail policies.

Every importer returns an :class:`ImportResult`: the generated policy plus a
:class:`Finding` for every source element it read. Nothing is dropped silently, and
nothing is reported as ``exact`` unless the guardrail behaves the same way.
"""

from __future__ import annotations

from collections.abc import Callable

from .findings import Finding, FindingStatus, ImportResult


def _apim(text: str, **kwargs: object) -> ImportResult:
    from .apim import import_apim

    return import_apim(text, **kwargs)  # type: ignore[arg-type]


def _mulesoft(text: str, **kwargs: object) -> ImportResult:
    from .mulesoft import import_mulesoft

    return import_mulesoft(text, **kwargs)  # type: ignore[arg-type]


def _raml(text: str, **kwargs: object) -> ImportResult:
    from .raml import import_raml

    return import_raml(text, **kwargs)  # type: ignore[arg-type]


IMPORTERS: dict[str, Callable[..., ImportResult]] = {
    "apim": _apim,
    "mulesoft": _mulesoft,
    "raml": _raml,
}

__all__ = ["IMPORTERS", "Finding", "FindingStatus", "ImportResult"]
