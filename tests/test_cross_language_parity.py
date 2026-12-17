"""Cross-language behavioral parity tests proving C (libdryexec) and Python (dry_exec) share one engine."""

import asyncio
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from dry_exec import Action, DryExecClient, Environment
from dry_exec.client import _dry_exec_ffi

REPO_ROOT = Path(__file__).resolve().parent.parent

pytestmark = pytest.mark.skipif(
    sys.platform not in ("linux", "darwin")
    or _dry_exec_ffi is None
    or shutil.which("cc") is None,
    reason="Requires native boundary, Rust FFI, and a C99 compiler",
)

PARITY_RUNNER_C = r"""
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dryexec.h"

static void print_hex32(FILE *out, const uint8_t d[32]) {
    for (int i = 0; i < 32; i++) {
        fprintf(out, "%02x", d[i]);
    }
}

static const char *kind_str(DryexecFsMutationKind k) {
    switch (k) {
    case DRYEXEC_FS_MUTATION_KIND_CREATED: return "created";
    case DRYEXEC_FS_MUTATION_KIND_MODIFIED: return "modified";
    case DRYEXEC_FS_MUTATION_KIND_DELETED: return "deleted";
    default: return "invalid";
    }
}

static const char *choice_str(DryexecChoice c) {
    switch (c) {
    case DRYEXEC_CHOICE_ALLOWED: return "allowed";
    case DRYEXEC_CHOICE_BLOCKED: return "blocked";
    case DRYEXEC_CHOICE_VIOLATED: return "violated";
    default: return "missing";
    }
}

static const char *noul_str(DryexecNoul n) {
    switch (n) {
    case DRYEXEC_NOUL_AUTO_COMMIT: return "auto_commit";
    case DRYEXEC_NOUL_ESCALATE: return "escalate";
    default: return "missing";
    }
}

int main(int argc, char **argv) {
    if (argc < 5) {
        return 2;
    }
    const char *ws = argv[1];
    const char *mode = argv[2];
    const char *json_path = argv[3];

    DryexecTrialOptions opts;
    if (dryexec_trial_options_init(&opts, sizeof(opts)) != DRYEXEC_STATUS_OK) {
        return 3;
    }
    opts.workspace_dir = ws;
    opts.argv = (const char *const *)&argv[4];
    opts.argc = (size_t)(argc - 4);

    DryexecTrial *trial = NULL;
    DryexecError *err = NULL;
    if (dryexec_trial_run(&opts, &trial, &err) != DRYEXEC_STATUS_OK) {
        fprintf(stderr, "c runner trial error: %s\n", dryexec_error_message(err));
        dryexec_error_free(err);
        return 4;
    }

    FILE *out = fopen(json_path, "wb");
    if (!out) {
        dryexec_trial_free(trial);
        return 5;
    }
    size_t out_len = 0, err_len = 0;
    const uint8_t *out_bytes = dryexec_trial_stdout(trial, &out_len);
    const uint8_t *err_bytes = dryexec_trial_stderr(trial, &err_len);

    fprintf(out, "{\"exit_code\":%d,\"stdout_len\":%zu,\"stderr_len\":%zu,",
            dryexec_trial_exit_code(trial), out_len, err_len);
    fprintf(out, "\"choice\":\"%s\",\"noul\":\"%s\",\"mutations\":[",
            choice_str(dryexec_trial_decision_choice(trial)),
            noul_str(dryexec_trial_decision_noul(trial)));
    size_t count = dryexec_trial_fs_mutation_count(trial);
    for (size_t i = 0; i < count; i++) {
        DryexecFsMutationKind kind = dryexec_trial_fs_mutation_kind(trial, i);
        const char *path = dryexec_trial_fs_mutation_path(trial, i);
        if (i > 0) fprintf(out, ",");
        fprintf(out, "{\"type\":\"%s\",\"path\":\"%s\"", kind_str(kind), path);
        if (kind == DRYEXEC_FS_MUTATION_KIND_MODIFIED) {
            uint8_t orig_d[32], mut_d[32];
            int has_o = dryexec_trial_fs_mutation_original_sha256(trial, i, orig_d);
            int has_m = dryexec_trial_fs_mutation_mutated_sha256(trial, i, mut_d);
            fprintf(out, ",\"orig_size\":%llu,\"mut_size\":%llu,\"complete\":%s,\"truncated\":%s",
                    (unsigned long long)dryexec_trial_fs_mutation_original_size(trial, i),
                    (unsigned long long)dryexec_trial_fs_mutation_mutated_size(trial, i),
                    dryexec_trial_fs_mutation_capture_complete(trial, i) ? "true" : "false",
                    dryexec_trial_fs_mutation_is_truncated(trial, i) ? "true" : "false");
            if (has_o && has_m) {
                fprintf(out, ",\"orig_sha\":\"");
                print_hex32(out, orig_d);
                fprintf(out, "\",\"mut_sha\":\"");
                print_hex32(out, mut_d);
                fprintf(out, "\"");
            }
        }
        fprintf(out, "}");
    }
    fprintf(out, "]}\n");
    fclose(out);
    (void)out_bytes;
    (void)err_bytes;

    if (strcmp(mode, "commit") == 0) {
        if (dryexec_trial_commit(trial, DRYEXEC_COMMIT_AUTHORIZATION_NORMAL, &err) != DRYEXEC_STATUS_OK) {
            fprintf(stderr, "c commit error: %s\n", dryexec_error_message(err));
            dryexec_error_free(err);
            dryexec_trial_free(trial);
            return 6;
        }
    } else {
        dryexec_trial_rollback(trial, &err);
        dryexec_error_free(err);
    }

    dryexec_trial_free(trial);
    return 0;
}
"""


def _ensure_libdryexec() -> Path:
    ext = "dylib" if sys.platform == "darwin" else "so"
    for profile in ("debug", "release"):
        candidate = REPO_ROOT / "target" / profile / f"libdryexec.{ext}"
        if candidate.is_file():
            return candidate
    subprocess.run(
        ["cargo", "build", "-p", "dry-exec-c"],
        cwd=REPO_ROOT,
        check=True,
    )
    built = REPO_ROOT / "target" / "debug" / f"libdryexec.{ext}"
    assert built.is_file()
    return built


def _compile_parity_bin(tmp_path: Path, lib_path: Path) -> Path:
    src = tmp_path / "parity.c"
    src.write_text(PARITY_RUNNER_C, encoding="utf-8")
    bin_path = tmp_path / "parity_bin"
    subprocess.run(
        [
            "cc",
            "-std=c99",
            "-Wall",
            "-Wextra",
            "-Werror",
            f"-I{REPO_ROOT / 'include'}",
            str(src),
            str(lib_path),
            f"-Wl,-rpath,{lib_path.parent}",
            "-o",
            str(bin_path),
        ],
        check=True,
    )
    return bin_path


@pytest.mark.asyncio
async def test_c_and_python_produce_equivalent_workspace_deltas_and_commits(
    tmp_path: Path,
):
    lib_path = _ensure_libdryexec()
    bin_path = _compile_parity_bin(tmp_path, lib_path)

    ws_c = tmp_path / "ws_c"
    ws_py = tmp_path / "ws_py"
    for ws in (ws_c, ws_py):
        ws.mkdir()
        (ws / "state.txt").write_text("before", encoding="utf-8")
        (ws / "keep.txt").write_text("keep", encoding="utf-8")

    cmd = [
        "/bin/sh",
        "-c",
        "printf after > state.txt; printf created > created.txt; rm keep.txt; printf out-ok",
    ]

    c_json_path = tmp_path / "c_result.json"
    await asyncio.to_thread(
        subprocess.run,
        [str(bin_path), str(ws_c), "commit", str(c_json_path), *cmd],
        check=True,
    )
    c_data = json.loads(c_json_path.read_text(encoding="utf-8"))

    action = Action(
        action_id="parity_commit",
        target_resource="shell_command",
        mutation_type="execute",
        payload={"command": cmd},
    )
    trial = await DryExecClient().run_trial(
        Environment(name="parity", allowed_mutation_targets={"*"}),
        action,
        workspace_dir=str(ws_py),
    )

    assert trial.delta.exit_code == c_data["exit_code"] == 0
    assert len(trial.delta.stdout) == c_data["stdout_len"]
    assert len(trial.delta.stderr) == c_data["stderr_len"] == 0
    assert trial.decision is not None
    assert trial.decision.choice.value == c_data["choice"]
    assert trial.decision.noul_trigger.value == c_data["noul"]

    py_muts = sorted(
        [
            {
                "type": m.mutation_type,
                "path": os.path.basename(m.path),
                "orig_size": m.original_size,
                "mut_size": m.mutated_size,
                "complete": m.capture_complete,
                "truncated": m.truncated,
                "orig_sha": m.original_sha256,
                "mut_sha": m.mutated_sha256,
            }
            for m in trial.delta.fs_mutations
        ],
        key=lambda x: str(x["path"]),
    )
    c_muts = sorted(c_data["mutations"], key=lambda x: str(x["path"]))
    assert len(py_muts) == len(c_muts) == 3

    for pm, cm in zip(py_muts, c_muts, strict=True):
        assert pm["type"] == cm["type"]
        assert pm["path"] == cm["path"]
        if pm["type"] == "modified":
            assert pm["orig_size"] == cm["orig_size"] == 6
            assert pm["mut_size"] == cm["mut_size"] == 5
            assert pm["complete"] is True and cm["complete"] is True
            assert pm["truncated"] is False and cm["truncated"] is False
            assert pm["orig_sha"] == cm["orig_sha"]
            assert pm["mut_sha"] == cm["mut_sha"]

    await trial.commit()
    assert (
        (ws_py / "state.txt").read_text() == (ws_c / "state.txt").read_text() == "after"
    )
    assert (
        (ws_py / "created.txt").read_text()
        == (ws_c / "created.txt").read_text()
        == "created"
    )
    assert not (ws_py / "keep.txt").exists() and not (ws_c / "keep.txt").exists()


@pytest.mark.asyncio
async def test_python_native_trial_rejects_stale_workspace_conflict(tmp_path: Path):
    ws = tmp_path / "ws_conflict"
    ws.mkdir()
    (ws / "state.txt").write_text("before", encoding="utf-8")

    action = Action(
        action_id="py_conflict",
        target_resource="shell_command",
        mutation_type="execute",
        payload={"command": ["/bin/sh", "-c", "printf trial! > state.txt"]},
    )
    trial = await DryExecClient().run_trial(
        Environment(name="py-conflict", allowed_mutation_targets={"*"}),
        action,
        workspace_dir=str(ws),
    )

    # Simulate concurrent external write before commit
    (ws / "state.txt").write_text("extval", encoding="utf-8")

    with pytest.raises(RuntimeError, match=r"changed|conflict|since trial"):
        await trial.commit()

    assert (ws / "state.txt").read_text() == "extval"
    await trial.rollback()
