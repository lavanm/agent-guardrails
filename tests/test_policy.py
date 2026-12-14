from __future__ import annotations

import ipaddress
from pathlib import Path

import pytest
from pydantic import ValidationError

from gateway_guardrails.policy import Policy

BASE = {"name": "svc", "protocol": "mcp"}


def policy(*rules: dict) -> Policy:
    return Policy.model_validate({**BASE, "rules": list(rules)})


def test_minimal_policy_and_defaults() -> None:
    p = policy({"id": "ips", "ip_filter": {"allow": ["10.0.0.0/8"]}})
    assert p.version == 1
    assert "/.well-known/agent-card.json" in p.public_paths
    assert p.rules[0].control == "ip_filter"
    assert p.rules[0].match.is_catch_all
    assert ipaddress.ip_address("10.1.2.3") in p.rules[0].ip_filter.allow[0]  # type: ignore[union-attr]


@pytest.mark.parametrize(
    ("rule", "message"),
    [
        ({"id": "r"}, "exactly one control"),
        (
            {"id": "r", "ip_filter": {"allow": ["10.0.0.0/8"]}, "rate_limit": {"requests": 1, "per_seconds": 1}},
            "exactly one control",
        ),
        ({"id": "r", "ip_filter": {}}, "at least one"),
        ({"id": "R!", "ip_filter": {"allow": ["10.0.0.0/8"]}}, "pattern"),
        ({"id": "r", "rate_limit": {"requests": 0, "per_seconds": 1}}, "greater than 0"),
        ({"id": "r", "rate_limit": {"requests": 1, "per_seconds": 1, "key": "cookie"}}, "key must be"),
        ({"id": "r", "require_headers": {}}, "must not be empty"),
        ({"id": "r", "require_headers": {"bad header": ["x"]}}, "invalid header"),
        ({"id": "r", "jwt": {"algorithms": ["RS256"]}}, "exactly one of"),
        ({"id": "r", "jwt": {"jwks_url": "https://x", "public_keys": ["k"]}}, "exactly one of"),
        ({"id": "r", "jwt": {"jwks_url": "https://x", "algorithms": ["none"]}}, "never allowed"),
        ({"id": "r", "jwt": {"jwks_url": "https://x", "algorithms": ["HS256"]}}, "algorithm-confusion"),
        ({"id": "r", "jwt": {"hmac_secret_env": "S", "algorithms": ["RS256"]}}, "only be used with HS"),
        ({"id": "r", "jwt": {"jwks_url": "https://x", "algorithms": []}}, "must not be empty"),
        ({"id": "r", "ip_filter": {"allow": ["10.0.0.0/8"]}, "unknown": 1}, "Extra inputs"),
    ],
)
def test_invalid_rules_are_rejected(rule: dict, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        policy(rule)


def test_duplicate_rule_ids_are_rejected() -> None:
    rule = {"id": "same", "ip_filter": {"allow": ["10.0.0.0/8"]}}
    with pytest.raises(ValidationError, match="duplicate rule id"):
        policy(rule, rule)


def test_header_names_are_normalized() -> None:
    p = policy(
        {"id": "h", "require_headers": {"X-Tenant": ["acme"]}},
        {"id": "r", "rate_limit": {"requests": 1, "per_seconds": 1, "key": "header:X-Api-Key"}},
    )
    assert p.rules[0].require_headers == {"x-tenant": ["acme"]}
    assert p.rules[1].rate_limit.key == "header:x-api-key"  # type: ignore[union-attr]


def test_yaml_round_trip(tmp_path: Path) -> None:
    original = policy(
        {"id": "jwt", "jwt": {"jwks_url": "https://idp/jwks", "audiences": ["a"]}},
        {"id": "rl", "match": {"tools": ["transfer"]}, "rate_limit": {"requests": 5, "per_seconds": 60}},
    )
    path = tmp_path / "policy.yaml"
    path.write_text(original.to_yaml())
    assert Policy.load(path) == original


def test_yaml_must_be_a_mapping() -> None:
    with pytest.raises(ValueError, match="mapping"):
        Policy.from_yaml("- 1\n- 2\n")
