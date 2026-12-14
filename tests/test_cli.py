"""CLI tests for pii-airlock."""

from __future__ import annotations

import json

from typer.testing import CliRunner

from pii_airlock.cli import app

runner = CliRunner()


def test_cli_version() -> None:
    res = runner.invoke(app, ["--version"])
    assert res.exit_code == 0
    assert "pii-airlock" in res.stdout


def test_cli_demo_json() -> None:
    res = runner.invoke(app, ["demo", "--json"])
    assert res.exit_code == 0
    data = json.loads(res.stdout)
    assert data["schema_version"] == "1.0"
    assert data["tool"] == "pii-airlock"
    assert data["status"] == "ok"
    assert data["metrics"]["entities_masked"] == 5
    assert "[PAN_1]" in data["metrics"]["sanitized_sent"]
    assert "ABCPK1234F" in data["metrics"]["rehydrated_reply"]


def test_cli_scan_json() -> None:
    res = runner.invoke(app, ["scan", "--text", "PAN ABCPK1234F UPI aj@okicici", "--json"])
    assert res.exit_code == 0
    data = json.loads(res.stdout)
    assert data["metrics"]["entities_found"] == 2
    assert data["metrics"]["entity_types"] == ["PAN", "UPI"]
