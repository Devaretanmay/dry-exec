"""End-to-end tests for the dry-exec Rust CLI, ruleset, hash-chained ledger, and MCP proxy."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

CLI_BIN = Path(__file__).resolve().parent.parent / "target" / "debug" / "dry-exec"


def _require_cli() -> None:
    if not CLI_BIN.exists():
        pytest.skip("dry-exec binary not built; run `cargo build --bin dry-exec` first")


def test_cli_dry_run_commit_ledger_and_tamper_detection(tmp_path: Path) -> None:
    _require_cli()
    ws = tmp_path / "ws"
    ws.mkdir()
    ledger = tmp_path / "receipts.jsonl"

    dry = subprocess.run(
        [
            str(CLI_BIN),
            "run",
            "--workspace",
            str(ws),
            "--ledger",
            str(ledger),
            "--json",
            "--",
            "/bin/sh",
            "-c",
            "printf 'hello' > ok.txt",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(dry.stdout)
    assert data["reversibility_class"] == "R1"
    assert data["committed"] is False
    assert len(data["receipt_sha256"]) == 64
    assert not (ws / "ok.txt").exists()

    committed = subprocess.run(
        [
            str(CLI_BIN),
            "run",
            "--workspace",
            str(ws),
            "--commit",
            "--ledger",
            str(ledger),
            "--json",
            "--",
            "/bin/sh",
            "-c",
            "printf 'hello' > ok.txt",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(committed.stdout)["committed"] is True
    assert (ws / "ok.txt").read_text() == "hello"

    # R4 trust-handoff hazard must block commit and exit non-zero.
    hazard = subprocess.run(
        [
            str(CLI_BIN),
            "run",
            "--workspace",
            str(ws),
            "--commit",
            "--json",
            "--",
            "/bin/sh",
            "-c",
            "printf 'all:\n' > Makefile",
        ],
        capture_output=True,
        text=True,
    )
    assert hazard.returncode != 0
    hazard_data = json.loads(hazard.stdout)
    assert hazard_data["reversibility_class"] == "R4"
    assert hazard_data["committed"] is False
    assert not (ws / "Makefile").exists()

    ledger_text = ledger.read_text()
    assert "printf 'hello'" not in ledger_text
    assert "ok.txt" not in ledger_text
    assert "cmd_sha256=" in ledger_text

    ok_verify = subprocess.run(
        [str(CLI_BIN), "verify", str(ledger)], capture_output=True, text=True
    )
    assert ok_verify.returncode == 0
    assert "2 hash-chained receipt(s)" in ok_verify.stdout

    assert "class=R1" in ledger_text
    ledger.write_text(ledger_text.replace("class=R1", "class=R0", 1))
    bad_verify = subprocess.run(
        [str(CLI_BIN), "verify", str(ledger)], capture_output=True, text=True
    )
    assert bad_verify.returncode != 0
    assert "ledger verification failed" in bad_verify.stderr


def test_cli_rules_deny_command_and_path(tmp_path: Path) -> None:
    _require_cli()
    ws = tmp_path / "ws"
    ws.mkdir()
    rules = tmp_path / "rules"
    rules.write_text("deny_cmd = forbidden_token\ndeny_path = .env\n")

    pre = subprocess.run(
        [
            str(CLI_BIN),
            "run",
            "--workspace",
            str(ws),
            "--rules",
            str(rules),
            "--",
            "/bin/sh",
            "-c",
            "echo forbidden_token",
        ],
        capture_output=True,
        text=True,
    )
    assert pre.returncode != 0
    assert "denied by ruleset" in pre.stderr

    post = subprocess.run(
        [
            str(CLI_BIN),
            "run",
            "--workspace",
            str(ws),
            "--rules",
            str(rules),
            "--commit",
            "--json",
            "--",
            "/bin/sh",
            "-c",
            "printf 'KEY=1' > .env",
        ],
        capture_output=True,
        text=True,
    )
    assert post.returncode != 0
    post_data = json.loads(post.stdout)
    assert post_data["committed"] is False
    assert "deny_path = .env" in post_data["rules"]
    assert not (ws / ".env").exists()


def test_cli_mcp_proxy_mediates_and_logs(tmp_path: Path) -> None:
    _require_cli()
    rules = tmp_path / "rules"
    rules.write_text("deny_cmd = secret_tool\n")
    ledger = tmp_path / "mcp.jsonl"
    server = tmp_path / "server.py"
    server.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    msg = json.loads(line)\n"
        "    if 'id' in msg:\n"
        "        print(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': msg.get('method')}), flush=True)\n"
    )

    requests = "\n".join(
        [
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "secret_tool"},
                }
            ),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "safe_tool"},
                }
            ),
        ]
    )
    proc = subprocess.run(
        [
            str(CLI_BIN),
            "mcp-proxy",
            "--rules",
            str(rules),
            "--ledger",
            str(ledger),
            "--allow-host-server",
            "--",
            sys.executable,
            str(server),
        ],
        input=requests + "\n",
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    responses = [json.loads(line) for line in proc.stdout.strip().splitlines()]
    assert len(responses) == 3
    assert responses[0]["id"] == 1 and responses[0]["result"] == "tools/list"
    assert responses[1]["id"] == 2 and responses[1]["error"]["code"] == -32001
    assert responses[2]["id"] == 3 and responses[2]["result"] == "tools/call"

    verify = subprocess.run(
        [str(CLI_BIN), "verify", str(ledger)], capture_output=True, text=True
    )
    assert verify.returncode == 0
    assert "2 hash-chained receipt(s)" in verify.stdout
    ledger_text = ledger.read_text()
    assert "mcp-denied" in ledger_text
    assert "mcp-tools-call" in ledger_text
    assert "secret_tool" not in ledger_text
