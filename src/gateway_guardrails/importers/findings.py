from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from ..policy import Policy, Protocol, Rule


class FindingStatus(str, Enum):
    EXACT = "exact"
    """Translated with the same behavior."""
    APPROXIMATE = "approximate"
    """Translated; behavior differs in a documented way."""
    MANUAL = "manual"
    """Needs an operator action (for example, setting a secret) before it is enforced."""
    UNSUPPORTED = "unsupported"
    """Not translated. The guardrail does not enforce this."""


@dataclass(frozen=True)
class Finding:
    source_path: str
    status: FindingStatus
    message: str

    def as_dict(self) -> dict[str, str]:
        return {"source": self.source_path, "status": self.status.value, "message": self.message}


@dataclass
class ImportResult:
    policy: Policy
    findings: list[Finding]

    def has_gaps(self) -> bool:
        return any(f.status in (FindingStatus.MANUAL, FindingStatus.UNSUPPORTED) for f in self.findings)


@dataclass
class Builder:
    """Collects rules and findings while an importer walks the source document."""

    name: str
    protocol: Protocol
    rules: list[dict[str, Any]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    client_ip: dict[str, Any] | None = None
    _ids: set[str] = field(default_factory=set)

    def finding(self, path: str, status: FindingStatus, message: str) -> None:
        self.findings.append(Finding(path, status, message))

    def add_rule(self, base_id: str, rule: dict[str, Any]) -> str:
        rule_id = _slug(base_id)
        candidate, n = rule_id, 2
        while candidate in self._ids:
            candidate = f"{rule_id}-{n}"
            n += 1
        self._ids.add(candidate)
        self.rules.append({"id": candidate, **rule})
        return candidate

    def build(self) -> ImportResult:
        document: dict[str, Any] = {
            "version": 1,
            "name": _slug(self.name) or "imported",
            "protocol": self.protocol,
            "rules": self.rules,
        }
        if self.client_ip:
            document["client_ip"] = self.client_ip
        policy = Policy.model_validate(document)
        if not policy.rules:
            self.finding("$", FindingStatus.MANUAL, "no enforceable controls were found; the policy allows all traffic")
        return ImportResult(policy, self.findings)


def _slug(value: str) -> str:
    slug = re.sub(r"[^a-z0-9._-]+", "-", value.lower()).strip("-._")
    return slug[:63] or "rule"


__all__ = ["Builder", "Finding", "FindingStatus", "ImportResult", "Rule"]
