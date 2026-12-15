"""Command-line interface: ``gateway-guardrails import | validate | serve``."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import TextIO

import yaml
from pydantic import ValidationError

from . import __version__
from .importers import IMPORTERS, FindingStatus
from .policy import Policy

_STATUS_ORDER = [s.value for s in FindingStatus]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="gateway-guardrails",
        description="Policy-guided guardrails for MCP and A2A, imported from your API gateway.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    imp = sub.add_parser("import", help="translate gateway policies into a guardrail policy")
    imp.add_argument("source", choices=sorted(IMPORTERS), help="policy format to read")
    imp.add_argument("input", type=Path, help="policy file to read ('-' for stdin)")
    imp.add_argument("-o", "--output", type=Path, help="write the policy here (default: stdout)")
    imp.add_argument("--name", default=None, help="policy name (default: input file stem)")
    imp.add_argument("--protocol", choices=["mcp", "a2a"], default="mcp")
    imp.add_argument("--tool", help="APIM only: scope every rule to this MCP tool (operation-level policy)")
    imp.add_argument("--openid-config-url", help="RAML only: your identity provider's OpenID configuration URL")
    imp.add_argument("--issuer", action="append", default=[], help="RAML only: accepted token issuer (repeatable)")
    imp.add_argument("--audience", action="append", default=[], help="RAML only: accepted token audience (repeatable)")
    imp.add_argument("--tool-map", type=Path, help="RAML only: YAML mapping of 'METHOD /path' to MCP tool name")
    imp.add_argument("--findings", choices=["text", "json"], default="text", help="findings format on stderr")
    imp.add_argument(
        "--fail-on",
        choices=["never", "manual", "unsupported", "approximate"],
        default="unsupported",
        help="exit with status 3 when a finding at or above this level exists (default: unsupported)",
    )

    val = sub.add_parser("validate", help="validate a guardrail policy file")
    val.add_argument("policy", type=Path)

    serve = sub.add_parser("serve", help="run the guardrail as a reverse-proxy sidecar")
    serve.add_argument("--policy", type=Path, required=True)
    serve.add_argument("--upstream", required=True, help="URL of the MCP or A2A server")
    serve.add_argument("--host", default="0.0.0.0")  # noqa: S104 - container default
    serve.add_argument("--port", type=int, default=8080)
    serve.add_argument("--redis-url", help="share rate limits across replicas through Redis")
    serve.add_argument("--upstream-timeout", type=float, default=300.0)
    serve.add_argument("--log-level", default="info")

    args = parser.parse_args(argv)
    if args.command == "import":
        return _import(args, sys.stdout, sys.stderr)
    if args.command == "validate":
        return _validate(args.policy, sys.stdout, sys.stderr)
    return _serve(args)


def _import(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    text = sys.stdin.read() if str(args.input) == "-" else args.input.read_text(encoding="utf-8")
    name = args.name or (args.input.stem if str(args.input) != "-" else f"{args.source}-import")
    kwargs: dict[str, object] = {"name": name, "protocol": args.protocol}
    if args.tool:
        if args.source != "apim":
            err.write("--tool is only supported for apim\n")
            return 2
        kwargs["tool"] = args.tool
    raml_options = (args.openid_config_url, args.issuer, args.audience, args.tool_map)
    if any(raml_options) and args.source != "raml":
        err.write("--openid-config-url, --issuer, --audience, and --tool-map are only supported for raml\n")
        return 2
    if args.source == "raml":
        kwargs.update(openid_config_url=args.openid_config_url, issuers=args.issuer, audiences=args.audience)
        if args.tool_map:
            mapping = yaml.safe_load(args.tool_map.read_text(encoding="utf-8"))
            if not isinstance(mapping, dict):
                err.write("--tool-map must be a YAML mapping of 'METHOD /path' to tool name\n")
                return 2
            kwargs["tool_map"] = {str(k): str(v) for k, v in mapping.items()}
    try:
        result = IMPORTERS[args.source](text, **kwargs)
    except (ValueError, ValidationError) as exc:
        err.write(f"error: could not import {args.input}: {exc}\n")
        return 2

    rendered = result.policy.to_yaml()
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        out.write(rendered)

    if args.findings == "json":
        err.write(json.dumps([f.as_dict() for f in result.findings], indent=2) + "\n")
    else:
        for f in result.findings:
            err.write(f"{f.status.value:<12} {f.source_path}: {f.message}\n")
        counts = {s: sum(1 for f in result.findings if f.status.value == s) for s in _STATUS_ORDER}
        err.write("summary: " + ", ".join(f"{n} {s}" for s, n in counts.items()) + "\n")

    if args.fail_on != "never":
        threshold = {"approximate": 1, "manual": 2, "unsupported": 3}[args.fail_on]
        if any(_STATUS_ORDER.index(f.status.value) >= threshold for f in result.findings):
            return 3
    return 0


def _validate(path: Path, out: TextIO, err: TextIO) -> int:
    try:
        policy = Policy.load(path)
    except (OSError, ValueError, ValidationError) as exc:
        err.write(f"invalid policy {path}:\n{exc}\n")
        return 1
    out.write(f"ok: {policy.name} ({policy.protocol}, {len(policy.rules)} rules)\n")
    return 0


def _serve(args: argparse.Namespace) -> int:  # pragma: no cover - exercised in container tests
    try:
        import uvicorn
    except ImportError:
        sys.stderr.write("serve requires: pip install 'gateway-guardrails[proxy]'\n")
        return 2
    from .proxy import create_proxy_app
    from .ratelimit import RedisRateLimiter

    logging.basicConfig(level=args.log_level.upper(), format="%(message)s")
    policy = Policy.load(args.policy)
    limiter = RedisRateLimiter.from_url(args.redis_url) if args.redis_url else None
    app = create_proxy_app(policy, args.upstream, limiter=limiter, timeout=args.upstream_timeout)
    uvicorn.run(app, host=args.host, port=args.port, log_level=args.log_level, proxy_headers=False)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
