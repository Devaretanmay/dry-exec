"""macOS native real-command verification."""

import sys

import pytest

from dry_exec import Action, DryExecClient, Environment

pytestmark = pytest.mark.skipif(
    sys.platform != "darwin", reason="Requires macOS Seatbelt and APFS backend"
)


@pytest.mark.asyncio
async def test_macos_real_command_captures_stdout():
    action = Action(
        action_id="macos_echo_001",
        target_resource="shell_command",
        mutation_type="execute",
        payload={"command": ["/bin/echo", "hello"]},
    )
    delta = await DryExecClient().execute_ephemeral_action(
        Environment(name="macos-real-command", allowed_mutation_targets={"*"}),
        action,
    )

    assert delta.exit_code == 0
    assert delta.stdout == b"hello\n"
    assert delta.stderr == b""


@pytest.mark.asyncio
async def test_macos_real_command_separates_stdout_and_stderr():
    action = Action(
        action_id="macos_stdio_002",
        target_resource="shell_command",
        mutation_type="execute",
        payload={
            "command": [
                "/bin/sh",
                "-c",
                "printf 'std_out_data\n'; printf 'std_err_data\n' >&2",
            ]
        },
    )
    delta = await DryExecClient().execute_ephemeral_action(
        Environment(name="macos-stdio-separation", allowed_mutation_targets={"*"}),
        action,
    )

    assert delta.exit_code == 0
    assert delta.stdout == b"std_out_data\n"
    assert delta.stderr == b"std_err_data\n"


@pytest.mark.asyncio
async def test_macos_real_command_executes_system_binary_in_allowed_exec_path():
    action = Action(
        action_id="macos_date_003",
        target_resource="shell_command",
        mutation_type="execute",
        payload={"command": ["/bin/date", "+%Y"]},
    )
    delta = await DryExecClient().execute_ephemeral_action(
        Environment(name="macos-date-exec", allowed_mutation_targets={"*"}),
        action,
    )

    assert delta.exit_code == 0
    assert delta.stdout.strip().isdigit()
    assert len(delta.stdout.strip()) == 4
    assert delta.stderr == b""


@pytest.mark.asyncio
async def test_macos_real_command_reports_filesystem_delta(tmp_path):
    (tmp_path / "existing.txt").write_text("before")

    action = Action(
        action_id="macos_fs_delta_005",
        target_resource="shell_command",
        mutation_type="execute",
        payload={
            "command": [
                "/bin/sh",
                "-c",
                "printf 'after' > existing.txt; printf 'new' > created.txt",
            ]
        },
    )
    delta = await DryExecClient().execute_ephemeral_action(
        Environment(
            name="macos-fs-delta",
            allowed_mutation_targets={"*"},
            allowed_filesystem_roots=[str(tmp_path)],
        ),
        action,
    )

    assert delta.exit_code == 0
    mutations = {mutation.path: mutation for mutation in delta.fs_mutations}
    assert mutations["created.txt"].mutation_type == "created"
    modified = mutations["existing.txt"]
    assert modified.mutation_type == "modified"
    assert b"after" in b"".join(part.mutated for part in modified.deltas)


@pytest.mark.asyncio
async def test_macos_credential_paths_are_denied(tmp_path):
    from pathlib import Path

    outside_target = tmp_path / "outside_write.txt"

    home = str(Path.home())
    read_action = Action(
        action_id="macos_secret_004",
        target_resource="shell_command",
        mutation_type="execute",
        payload={"command": ["/bin/ls", f"{home}/.ssh"]},
    )
    read_delta = await DryExecClient().execute_ephemeral_action(
        Environment(name="macos-cred-deny", allowed_mutation_targets={"*"}),
        read_action,
    )
    assert read_delta.exit_code != 0
    assert b"Operation not permitted" in read_delta.stderr

    write_action = Action(
        action_id="macos_write_deny_004",
        target_resource="shell_command",
        mutation_type="execute",
        payload={"command": ["/bin/sh", "-c", f"printf leak > {outside_target}"]},
    )
    write_delta = await DryExecClient().execute_ephemeral_action(
        Environment(name="macos-write-deny", allowed_mutation_targets={"*"}),
        write_action,
    )
    assert write_delta.exit_code != 0
    assert b"Operation not permitted" in write_delta.stderr
    assert not outside_target.exists()


@pytest.mark.asyncio
async def test_macos_proxy_applies_simulated_egress_latency():
    import time

    from dry_exec import MockResponse

    env = Environment(
        name="macos-proxy-latency",
        allowed_mutation_targets={"*"},
        allowed_api_endpoints={
            "GET /v1/slow": MockResponse(
                status_code=200,
                body='{"ok":true}',
                latency_ms=50,
                jitter_ms=0,
            )
        },
    )
    action = Action(
        action_id="macos_latency_006",
        target_resource="api",
        mutation_type="call",
    )

    start = time.monotonic()
    delta = await DryExecClient().execute_ephemeral_action(
        env,
        action,
        request_to_trigger=("GET", "/v1/slow", ""),
    )
    elapsed = time.monotonic() - start

    assert elapsed >= 0.045
    assert len(delta.network_mutations) == 1
    assert delta.network_mutations[0].response_status == 200
    assert delta.network_mutations[0].response_body == b'{"ok":true}'


@pytest.mark.asyncio
async def test_macos_rejects_system_filesystem_root():
    from dry_exec.exceptions import IsolationSetupError

    action = Action(
        action_id="macos_reject_etc_007",
        target_resource="shell_command",
        mutation_type="execute",
        payload={"command": ["/bin/sh", "-c", "true"]},
    )
    with pytest.raises(IsolationSetupError, match="protected system path"):
        await DryExecClient().execute_ephemeral_action(
            Environment(
                name="macos-reject-system-root",
                allowed_filesystem_roots=["/etc"],
            ),
            action,
        )

    with pytest.raises(IsolationSetupError, match="allowed_filesystem_roots"):
        await DryExecClient().execute_ephemeral_action(
            Environment(
                name="macos-reject-non-ephemeral-root",
                allowed_filesystem_roots=["/Users"],
            ),
            action,
        )
