from __future__ import annotations

import json
from pathlib import Path

import pytest

from gateway_guardrails.cli import main
from gateway_guardrails.policy import Policy

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
APIM = EXAMPLES / "apim/payments-api-policy.xml"


def test_import_writes_policy_and_reports_findings(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "guardrails.yaml"
    code = main(["import", "apim", str(APIM), "-o", str(out), "--fail-on", "never"])
    assert code == 0
    policy = Policy.load(out)
    assert policy.name == "payments-api-policy"
    err = capsys.readouterr().err
    assert "unsupported" in err
    assert err.strip().splitlines()[-1].startswith("summary:")


@pytest.mark.parametrize(("fail_on", "expected"), [("unsupported", 3), ("manual", 3), ("never", 0)])
def test_fail_on_threshold(fail_on: str, expected: int, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["import", "apim", str(APIM), "--fail-on", fail_on]) == expected
    assert "rules:" in capsys.readouterr().out


def test_clean_import_passes_strictest_threshold(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    src = tmp_path / "op.xml"
    src.write_text(
        '<policies><inbound><ip-filter action="allow"><address>10.0.0.1</address></ip-filter></inbound></policies>'
    )
    assert main(["import", "apim", str(src), "--fail-on", "approximate", "--tool", "transfer"]) == 0


def test_json_findings(capsys: pytest.CaptureFixture[str]) -> None:
    main(
        [
            "import",
            "mulesoft",
            str(EXAMPLES / "mulesoft/flex-gateway-policies.yaml"),
            "--findings",
            "json",
            "--fail-on",
            "never",
        ]
    )
    findings = json.loads(capsys.readouterr().err)
    assert {"source", "status", "message"} <= set(findings[0])


def test_tool_flag_is_apim_only(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["import", "mulesoft", str(EXAMPLES / "mulesoft/flex-gateway-policies.yaml"), "--tool", "x"])
    assert code == 2


def test_import_error_exit_code(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad = tmp_path / "bad.xml"
    bad.write_text("<root/>")
    assert main(["import", "apim", str(bad)]) == 2
    assert "could not import" in capsys.readouterr().err


def test_validate(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    good = tmp_path / "good.yaml"
    good.write_text("name: svc\nprotocol: mcp\nrules:\n- id: ips\n  ip_filter: {allow: [10.0.0.0/8]}\n")
    assert main(["validate", str(good)]) == 0
    assert "ok: svc (mcp, 1 rules)" in capsys.readouterr().out
    bad = tmp_path / "bad.yaml"
    bad.write_text("name: svc\nprotocol: mcp\nrules:\n- id: ips\n")
    assert main(["validate", str(bad)]) == 1
    assert "exactly one control" in capsys.readouterr().err
