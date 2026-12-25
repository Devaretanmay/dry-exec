"""Async client for dry-exec ephemeral kernel isolation."""

import asyncio
import os
import shutil
import sys
import tempfile
import uuid
from collections.abc import AsyncIterator, Coroutine, Mapping
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from pathlib import Path
from types import TracebackType
from typing import Any, TypeVar

from dry_exec._callable import extract_command_from_mapping
from dry_exec.decision import enforce_escalation, parse_decision
from dry_exec.exceptions import (
    IsolationSetupError,
    SchemaViolationError,
    StateDeltaComputationError,
    SyscallBoundaryError,
)
from dry_exec.models import (
    ByteDelta,
    DecisionReceipt,
    FsMutation,
    InterceptedRequest,
    PageMutation,
    StateDelta,
)
from dry_exec.schemas import Action, Environment, SecurityLevel

_T = TypeVar("_T")


def _load_native_ffi() -> Any | None:
    try:
        from dry_exec import _dry_exec_ffi as ffi

        return ffi
    except ImportError:
        return None


_dry_exec_ffi: Any | None = _load_native_ffi()


def _sanitize_credentials(
    raw_delta: Mapping[str, Any], credential_masks: dict[str, str]
) -> dict[str, Any]:
    """Return a non-mutating scrubbed copy of `raw_delta` with real secrets masked."""
    str_masks = sorted(
        ((real, phantom) for phantom, real in credential_masks.items() if real),
        key=lambda pair: len(pair[0]),
        reverse=True,
    )
    byte_masks = [
        (real.encode("utf-8"), phantom.encode("utf-8")) for real, phantom in str_masks
    ]

    def scrub_bytes(b: bytes | bytearray | list[int]) -> bytes:
        res = bytes(b)
        for real_b, phant_b in byte_masks:
            res = res.replace(real_b, phant_b)
        return res

    def scrub_str(s: str) -> str:
        res = s
        for real_s, phant_s in str_masks:
            res = res.replace(real_s, phant_s)
        return res

    def scrub_deltas(deltas: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for d in deltas:
            dc = dict(d)
            if "original" in dc:
                dc["original"] = scrub_bytes(dc["original"])
            if "mutated" in dc:
                dc["mutated"] = scrub_bytes(dc["mutated"])
            out.append(dc)
        return out

    sanitized: dict[str, Any] = dict(raw_delta)
    if not str_masks:
        return sanitized

    for stream in ("stdout", "stderr"):
        val = sanitized.get(stream)
        if isinstance(val, (bytes, bytearray, list)):
            sanitized[stream] = scrub_bytes(val)

    if "memory_mutations" in sanitized:
        sanitized["memory_mutations"] = [
            {
                **pm,
                **({"deltas": scrub_deltas(pm["deltas"])} if "deltas" in pm else {}),
            }
            for pm in sanitized["memory_mutations"]
        ]

    if "fs_mutations" in sanitized:
        sanitized["fs_mutations"] = [
            {
                **fm,
                **({"deltas": scrub_deltas(fm["deltas"])} if "deltas" in fm else {}),
            }
            for fm in sanitized["fs_mutations"]
        ]

    if "network_mutations" in sanitized:
        cleaned_net: list[dict[str, Any]] = []
        for nm in sanitized["network_mutations"]:
            nc = dict(nm)
            if "url" in nc:
                nc["url"] = scrub_str(nc["url"])
            if "request_body" in nc:
                nc["request_body"] = scrub_bytes(nc["request_body"])
            if "response_body" in nc:
                nc["response_body"] = scrub_bytes(nc["response_body"])
            if isinstance(nc.get("headers"), dict):
                nc["headers"] = {
                    scrub_str(k): scrub_str(v) for k, v in nc["headers"].items()
                }
            cleaned_net.append(nc)
        sanitized["network_mutations"] = cleaned_net

    if isinstance(sanitized.get("decision"), dict):
        dec = dict(sanitized["decision"])
        if "reason" in dec:
            dec["reason"] = scrub_str(dec["reason"])
        sanitized["decision"] = dec

    return sanitized


async def _wait_for_completion(awaitable: Coroutine[Any, Any, _T]) -> _T:
    """Keep native work alive until it is safe for its owner to clean up."""
    task = asyncio.ensure_future(awaitable)
    cancelled = False
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            cancelled = True
    result = task.result()
    if cancelled:
        raise asyncio.CancelledError
    return result


class Trial:
    """Ephemeral trial execution primitive supporting journaled commit and rollback."""

    def __init__(
        self,
        delta: StateDelta,
        environment: Environment,
        action: Action,
        scratch_dir: str | None = None,
        workspace_dir: str | None = None,
        ephemeral_dir: str | None = None,
        trial_root: str | None = None,
        _native_trial: Any | None = None,
    ):
        self._delta = delta
        self._scratch_dir = scratch_dir
        self._workspace_dir = workspace_dir
        self._ephemeral_dir = ephemeral_dir
        self._trial_root = trial_root
        self._native_trial = _native_trial
        self._committed = False
        self._rolled_back = False
        self._lifecycle_lock = asyncio.Lock()

    @property
    def delta(self) -> StateDelta:
        """Deterministic state delta produced during the trial."""
        return self._delta

    @property
    def decision(self) -> DecisionReceipt | None:
        """System-One decision receipt for this trial."""
        return self._delta.decision

    @property
    def is_committed(self) -> bool:
        """Whether this trial has been committed."""
        return self._committed

    @property
    def is_rolled_back(self) -> bool:
        """Whether this trial has been rolled back."""
        return self._rolled_back

    @property
    def scratch_dir(self) -> str | None:
        """Isolated scratch directory populated during this trial, if present."""
        return self._scratch_dir

    async def commit(self, force: bool = False) -> None:
        """Applies journaled trial mutations to the target workspace.

        Enforces the System-One escalation gate: halts with DecisionEscalationError
        if the receipt routes to escalation and force is False.
        """
        async with self._lifecycle_lock:
            await _wait_for_completion(self._commit(force))

    async def _commit(self, force: bool) -> None:
        if self._committed:
            return
        if self._rolled_back:
            raise RuntimeError(
                "Cannot commit a trial that has already been rolled back."
            )

        if self._native_trial is not None:
            enforce_escalation(self._delta.decision, force=force)
            await asyncio.to_thread(self._native_trial.commit, force)
            self._committed = True
            return

        enforce_escalation(self._delta.decision, force=force)

        if self._workspace_dir and self._scratch_dir:
            await self._apply_mutations_to_workspace()

        self._committed = True
        self._cleanup_scratch()

    async def rollback(self) -> None:
        """Discards ephemeral trial state, leaving target workspace untouched."""
        async with self._lifecycle_lock:
            await _wait_for_completion(self._rollback())

    async def _rollback(self) -> None:
        if self._rolled_back or self._committed:
            return
        if self._native_trial is not None:
            await asyncio.to_thread(self._native_trial.rollback)
        self._rolled_back = True
        self._cleanup_scratch()

    def _cleanup_scratch(self) -> None:
        if self._trial_root and os.path.exists(self._trial_root):
            shutil.rmtree(self._trial_root, ignore_errors=True)
            return
        for path in (self._scratch_dir, self._ephemeral_dir):
            if path and os.path.exists(path):
                shutil.rmtree(path, ignore_errors=True)

    @staticmethod
    def _relative_source(raw_path: str, scratch: Path) -> Path | None:
        candidate = Path(raw_path)
        if candidate.is_absolute():
            # Resolve parent symlinks (for /tmp -> /private/tmp canonicalization) but keep the
            # final component lexical so a created symlink is preserved instead of followed.
            normalized = Path(os.path.realpath(candidate.parent)) / candidate.name
            try:
                rel = normalized.relative_to(scratch)
            except ValueError:
                return None
        else:
            rel = candidate
        rel = Path(os.path.normpath(str(rel)))
        if rel.is_absolute() or ".." in rel.parts or rel == Path("."):
            return None
        if rel.parts and rel.parts[0].startswith(".dex_"):
            return None
        return rel

    @staticmethod
    def _assert_inside_workspace(target: Path, workspace: Path) -> None:
        """Reject writes that would traverse a workspace symlink outside the target tree."""
        parent = target.parent.resolve()
        if os.path.commonpath([str(parent), str(workspace)]) != str(workspace):
            raise RuntimeError(
                f"Refusing to apply mutation outside workspace via symlink: {target}"
            )

    @staticmethod
    def _copy_file_durable(source: Path, target: Path) -> None:
        with open(source, "rb") as src, open(target, "wb") as dst:
            shutil.copyfileobj(src, dst)
            dst.flush()
            os.fsync(dst.fileno())
        shutil.copystat(source, target)

    @staticmethod
    def _fsync_directory(path: Path) -> None:
        try:
            fd = os.open(str(path), os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)

    async def _apply_mutations_to_workspace(self) -> None:
        if not self._workspace_dir or not self._scratch_dir:
            return
        await asyncio.to_thread(self._apply_mutations_sync)

    def _apply_mutations_sync(self) -> None:
        if not self._workspace_dir or not self._scratch_dir:
            return
        ws = Path(self._workspace_dir).resolve()
        sc = Path(self._scratch_dir).resolve()

        operations: dict[Path, str] = {}
        for fs_mut in self._delta.fs_mutations:
            rel = self._relative_source(fs_mut.path, sc)
            if rel is not None:
                if rel in operations:
                    raise RuntimeError(
                        f"Refusing to commit duplicate mutations for path: {rel}"
                    )
                operations[rel] = fs_mut.mutation_type

        if not operations:
            return

        journal = Path(tempfile.mkdtemp(prefix=".dex_journal_", dir=str(ws)))
        stage = Path(tempfile.mkdtemp(prefix=".dex_stage_", dir=str(ws)))
        backups: dict[Path, Path] = {}
        applied: list[Path] = []
        created_dirs: list[Path] = []
        preserve_journal = False

        try:
            for rel in sorted(operations):
                mutation_type = operations[rel]
                target = ws / rel
                source = sc / rel

                if os.path.commonpath([os.path.abspath(target), str(ws)]) != str(ws):
                    raise RuntimeError(
                        f"Refusing to apply mutation outside workspace: {rel}"
                    )
                self._assert_inside_workspace(target, ws)

                if mutation_type in ("created", "modified") and not os.path.lexists(
                    source
                ):
                    continue

                if os.path.lexists(target):
                    backup = journal / f"bak-{uuid.uuid4().hex}"
                    os.replace(target, backup)
                    backups[target] = backup

                if mutation_type not in ("created", "modified"):
                    continue

                missing: list[Path] = []
                parent = target.parent
                while parent != ws and not os.path.lexists(parent):
                    missing.append(parent)
                    parent = parent.parent
                target.parent.mkdir(parents=True, exist_ok=True)
                created_dirs.extend(reversed(missing))

                if source.is_symlink():
                    staged = stage / uuid.uuid4().hex
                    os.symlink(os.readlink(source), staged)
                    os.replace(staged, target)
                    applied.append(target)
                elif source.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    applied.append(target)
                elif source.is_file():
                    staged = stage / uuid.uuid4().hex
                    self._copy_file_durable(source, staged)
                    os.replace(staged, target)
                    applied.append(target)

            for directory in {path.parent for path in applied} | {
                path.parent for path in backups
            }:
                self._fsync_directory(directory)
        except BaseException as error:
            recovery_errors = []
            for target in reversed(applied):
                try:
                    if target.is_dir() and not target.is_symlink():
                        shutil.rmtree(target, ignore_errors=True)
                    else:
                        target.unlink(missing_ok=True)
                except OSError as recovery_error:
                    recovery_errors.append(recovery_error)
            for target, backup in backups.items():
                try:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    os.replace(backup, target)
                except OSError as recovery_error:
                    recovery_errors.append(recovery_error)
            for directory in reversed(created_dirs):
                try:
                    directory.rmdir()
                except OSError:
                    pass
            if recovery_errors:
                preserve_journal = True
                raise RuntimeError(
                    f"Commit failed and recovery was incomplete. Original files are retained "
                    f"in {journal}. Recovery error: {recovery_errors[0]}"
                ) from error
            raise
        finally:
            if not preserve_journal:
                shutil.rmtree(journal, ignore_errors=True)
            shutil.rmtree(stage, ignore_errors=True)

    async def __aenter__(self) -> "Trial":
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        if not self._committed and not self._rolled_back:
            await self.rollback()


class DryExecClient:
    """Client for dry-run execution and state delta tracking."""

    def __init__(
        self,
        ffi_module: Any = None,
    ):
        self._ffi = ffi_module if ffi_module is not None else _dry_exec_ffi

    def _available_security_level(self) -> SecurityLevel:
        """Isolation strength the current native backend actually provides."""
        if self._ffi is None or sys.platform not in ("linux", "darwin"):
            return SecurityLevel.NONE

        capabilities = getattr(self._ffi, "isolation_capabilities", None)
        if callable(capabilities):
            try:
                caps = capabilities()
            except (TypeError, ValueError, AttributeError, RuntimeError) as exc:
                raise IsolationSetupError(
                    f"Isolation capability probe failed: {exc}"
                ) from exc
            if (
                not isinstance(caps, tuple)
                or len(caps) != 2
                or not all(isinstance(value, bool) for value in caps)
            ):
                raise IsolationSetupError(
                    "Isolation capability probe returned an invalid result"
                )
            has_landlock, has_userns = caps
            if has_landlock and has_userns:
                return SecurityLevel.USERNS_LANDLOCK
            if sys.platform == "linux" and not has_landlock:
                return SecurityLevel.NONE
            return SecurityLevel.PROCESS

        raise IsolationSetupError("Native isolation capability probe is unavailable")

    def _assert_security_level(self, environment: Environment) -> None:
        required = environment.minimum_security_level
        available = self._available_security_level()
        levels = list(SecurityLevel)
        if levels.index(required) > levels.index(available):
            raise IsolationSetupError(
                f"Environment '{environment.name}' requires {required.value} isolation, "
                f"but this backend provides only {available.value}. Refusing to run rather "
                "than silently degrading the boundary."
            )

    async def execute_ephemeral_action(
        self,
        environment: Environment,
        action: Action,
        trigger_blocked_syscall: bool = False,
        request_to_trigger: tuple[str, str, str] | None = None,
    ) -> StateDelta:
        """Runs action within ephemeral boundary and returns computed StateDelta."""
        return await self._execute_internal(
            environment,
            action,
            trigger_blocked_syscall=trigger_blocked_syscall,
            request_to_trigger=request_to_trigger,
        )

    @staticmethod
    def _build_mock_endpoint_tuples(
        environment: Environment,
    ) -> list[tuple[Any, ...]] | None:
        if not environment.allowed_api_endpoints:
            return None
        mock_endpoints_tuples: list[tuple[Any, ...]] = []
        for route_key, mock_resp in environment.allowed_api_endpoints.items():
            parts = route_key.strip().split(maxsplit=1)
            if len(parts) == 2:
                method, path = parts[0].upper(), parts[1]
            elif len(parts) == 1 and parts[0]:
                method = (
                    "GET"
                    if parts[0].startswith(("http://", "https://", "/"))
                    else parts[0].upper()
                )
                path = (
                    parts[0]
                    if parts[0].startswith(("http://", "https://", "/"))
                    else "/"
                )
            else:
                method, path = "GET", "/"
            mock_endpoints_tuples.append(
                (
                    method,
                    path,
                    mock_resp.status_code,
                    mock_resp.headers,
                    mock_resp.body.encode("utf-8"),
                    mock_resp.latency_ms,
                    mock_resp.jitter_ms,
                )
            )
        return mock_endpoints_tuples

    @staticmethod
    def _map_ffi_exception(exc: Exception, ffi: Any | None = None) -> Exception:
        ffi_mod = ffi if ffi is not None else _dry_exec_ffi

        def _make_syscall(e: Exception) -> Exception:
            return SyscallBoundaryError(
                str(e),
                syscall_nr=getattr(e, "syscall_nr", 0),
                instruction_pointer=getattr(e, "instruction_pointer", 0),
            )

        def _make_schema(e: Exception) -> Exception:
            return SchemaViolationError(
                str(e),
                invalid_target=getattr(e, "invalid_target", ""),
                violation_type=getattr(e, "violation_type", "native_schema_boundary"),
            )

        rules = (
            (
                getattr(ffi_mod, "SyscallBoundaryError", None) if ffi_mod else None,
                "SyscallBoundaryError",
                _make_syscall,
            ),
            (
                getattr(ffi_mod, "StateDeltaComputationError", None)
                if ffi_mod
                else None,
                "StateDeltaComputationError",
                lambda e: StateDeltaComputationError(str(e)),
            ),
            (
                getattr(ffi_mod, "SchemaViolationError", None) if ffi_mod else None,
                "SchemaViolationError",
                _make_schema,
            ),
            (
                getattr(ffi_mod, "IsolationSetupError", None) if ffi_mod else None,
                "IsolationSetupError",
                lambda e: IsolationSetupError(str(e)),
            ),
        )
        for cls, _, builder in rules:
            if isinstance(cls, type) and isinstance(exc, cls):
                return builder(exc)
        if hasattr(exc, "syscall_nr"):
            return _make_syscall(exc)
        exc_name = type(exc).__name__
        for _, name, builder in rules:
            if exc_name == name:
                return builder(exc)
        return exc

    @staticmethod
    def _raw_to_state_delta(
        raw_delta: Mapping[str, Any], environment: Environment
    ) -> StateDelta:
        if environment.credential_masks:
            raw_delta = _sanitize_credentials(raw_delta, environment.credential_masks)

        memory_mutations = []
        for pm in raw_delta.get("memory_mutations", []):
            page_deltas = [
                ByteDelta(
                    offset=d["offset"],
                    original=bytes(d["original"]),
                    mutated=bytes(d["mutated"]),
                )
                for d in pm.get("deltas", [])
            ]
            memory_mutations.append(
                PageMutation(
                    page_index=pm["page_index"],
                    page_address=pm["page_address"],
                    deltas=page_deltas,
                )
            )

        fs_mutations = []
        for fm in raw_delta.get("fs_mutations", []):
            fs_mutations.append(
                FsMutation(
                    mutation_type=fm["mutation_type"],
                    path=fm["path"],
                    mode=fm.get("mode"),
                    size=fm.get("size"),
                    deltas=[
                        ByteDelta(
                            offset=d["offset"],
                            original=bytes(d["original"]),
                            mutated=bytes(d["mutated"]),
                        )
                        for d in fm.get("deltas", [])
                    ],
                    is_deferred_execution_hazard=fm.get(
                        "is_deferred_execution_hazard", False
                    ),
                    original_size=fm.get("original_size"),
                    mutated_size=fm.get("mutated_size"),
                    captured_original_bytes=fm.get("captured_original_bytes"),
                    captured_mutated_bytes=fm.get("captured_mutated_bytes"),
                    capture_complete=fm.get("capture_complete"),
                    truncated=fm.get("truncated", False),
                    original_sha256=fm.get("original_sha256"),
                    mutated_sha256=fm.get("mutated_sha256"),
                )
            )

        network_mutations = []
        for nm in raw_delta.get("network_mutations", []):
            network_mutations.append(
                InterceptedRequest(
                    method=nm["method"],
                    url=nm["url"],
                    headers=nm.get("headers", {}),
                    request_body=bytes(nm.get("request_body", b"")),
                    response_status=nm.get("response_status", 200),
                    response_body=bytes(nm.get("response_body", b"")),
                )
            )

        return StateDelta(
            memory_mutations=memory_mutations,
            fs_mutations=fs_mutations,
            network_mutations=network_mutations,
            schema_breaches=raw_delta.get("schema_breaches", 0),
            network_calls=raw_delta.get("network_calls", len(network_mutations)),
            deferred_execution_hazards=raw_delta.get("deferred_execution_hazards", 0),
            total_bytes_mutated=raw_delta.get("total_bytes_mutated", 0),
            duration_nanos=raw_delta.get("duration_nanos", 0),
            stdout=bytes(raw_delta.get("stdout", b"")),
            stderr=bytes(raw_delta.get("stderr", b"")),
            stdout_truncated=raw_delta.get("stdout_truncated", False),
            stderr_truncated=raw_delta.get("stderr_truncated", False),
            exit_code=raw_delta.get("exit_code", 0),
            decision=parse_decision(raw_delta.get("decision")),
        )

    def _prepare_ffi_inputs(
        self,
        environment: Environment,
        action: Action,
    ) -> tuple[
        str,
        list[tuple[Any, ...]] | None,
        tuple[int, int, float],
        list[str] | None,
    ]:
        self._assert_security_level(environment)
        environment.validate_action(action)
        return (
            action.model_dump_json(),
            self._build_mock_endpoint_tuples(environment),
            (
                environment.max_mutated_bytes,
                environment.max_network_calls,
                environment.max_risk_threshold,
            ),
            extract_command_from_mapping(action.payload),
        )

    async def _execute_internal(
        self,
        environment: Environment,
        action: Action,
        trigger_blocked_syscall: bool = False,
        request_to_trigger: tuple[str, str, str] | None = None,
        workspace_root: str | None = None,
    ) -> StateDelta:
        (
            action_payload_json,
            mock_endpoints_tuples,
            decision_thresholds,
            command,
        ) = self._prepare_ffi_inputs(environment, action)

        if self._ffi is None:
            raise IsolationSetupError(
                "Rust FFI primitive _dry_exec_ffi is not loaded. "
                "Ensure native extension is built ('maturin build' or 'pip install .')."
            )

        tmpfs_path = (
            environment.allowed_filesystem_roots[0]
            if environment.allowed_filesystem_roots
            else "/tmp/dry_exec_ephemeral"
        )

        try:
            raw_delta: Mapping[str, Any] = await _wait_for_completion(
                asyncio.to_thread(
                    self._ffi.execute_isolated_action,
                    action_payload_json,
                    environment.memory_limit_bytes,
                    tmpfs_path,
                    trigger_blocked_syscall,
                    mock_endpoints_tuples,
                    request_to_trigger,
                    decision_thresholds,
                    command,
                    sorted(environment.allowed_mutation_targets),
                    workspace_root,
                    environment.minimum_security_level == SecurityLevel.USERNS_LANDLOCK,
                )
            )
        except Exception as exc:
            raise self._map_ffi_exception(exc, self._ffi) from exc

        return self._raw_to_state_delta(raw_delta, environment)

    async def _clone_workspace(self, source: str, destination: str) -> None:
        clone_fn = getattr(self._ffi, "clone_directory", None) if self._ffi else None
        if callable(clone_fn):
            try:
                await _wait_for_completion(
                    asyncio.to_thread(clone_fn, source, destination)
                )
            except Exception as exc:
                raise self._map_ffi_exception(exc, self._ffi) from exc
            return
        await _wait_for_completion(
            asyncio.to_thread(
                shutil.copytree,
                source,
                destination,
                dirs_exist_ok=True,
                symlinks=True,
            )
        )

    @staticmethod
    def _resolve_workspace_dir(workspace_dir: str) -> str:
        if not workspace_dir.strip():
            raise ValueError("workspace_dir must not be empty")
        ws_path = Path(workspace_dir).resolve()
        if not ws_path.is_dir():
            raise FileNotFoundError(
                f"workspace_dir does not exist or is not a directory: {ws_path}"
            )
        return str(ws_path)

    async def run_trial(
        self,
        environment: Environment,
        action: Action,
        workspace_dir: str | None = None,
        trigger_blocked_syscall: bool = False,
        request_to_trigger: tuple[str, str, str] | None = None,
    ) -> Trial:
        """Executes an action within an ephemeral trial boundary with journaled commit/rollback.

        When the native `run_native_trial` primitive is present and the action executes a command
        without synthetic probe flags, execution and commit/rollback share `dry-exec-core::trial`
        directly with `libdryexec`.
        """
        (
            action_payload_json,
            mock_endpoints_tuples,
            decision_thresholds,
            command,
        ) = self._prepare_ffi_inputs(environment, action)
        run_native_fn = (
            getattr(self._ffi, "run_native_trial", None) if self._ffi else None
        )
        if (
            command is not None
            and not trigger_blocked_syscall
            and request_to_trigger is None
            and callable(run_native_fn)
        ):
            resolved_ws: str | None = None
            if workspace_dir is not None:
                resolved_ws = await asyncio.to_thread(
                    self._resolve_workspace_dir, workspace_dir
                )
            try:
                raw_delta, native_trial = await _wait_for_completion(
                    asyncio.to_thread(
                        run_native_fn,
                        action_payload_json,
                        environment.memory_limit_bytes,
                        mock_endpoints_tuples,
                        decision_thresholds,
                        command,
                        sorted(environment.allowed_mutation_targets),
                        resolved_ws,
                        environment.minimum_security_level
                        == SecurityLevel.USERNS_LANDLOCK,
                    )
                )
            except Exception as exc:
                raise self._map_ffi_exception(exc, self._ffi) from exc

            delta = self._raw_to_state_delta(raw_delta, environment)
            return Trial(
                delta=delta,
                environment=environment,
                action=action,
                scratch_dir=native_trial.scratch_dir,
                workspace_dir=resolved_ws,
                _native_trial=native_trial,
            )

        trial_root = tempfile.mkdtemp(prefix="dry_exec_trial_")
        scratch_dir = os.path.join(trial_root, "workspace")
        ephemeral_dir = os.path.join(trial_root, "ephemeral")

        try:
            os.makedirs(ephemeral_dir, exist_ok=True)
            if workspace_dir is not None:
                workspace_dir = await asyncio.to_thread(
                    self._resolve_workspace_dir, workspace_dir
                )
                await self._clone_workspace(workspace_dir, scratch_dir)
            else:
                os.makedirs(scratch_dir, exist_ok=True)

            trial_env = environment.model_copy(
                update={"allowed_filesystem_roots": [ephemeral_dir]}
            )
            delta = await self._execute_internal(
                trial_env,
                action,
                trigger_blocked_syscall=trigger_blocked_syscall,
                request_to_trigger=request_to_trigger,
                workspace_root=scratch_dir,
            )
        except BaseException:
            shutil.rmtree(trial_root, ignore_errors=True)
            raise

        return Trial(
            delta=delta,
            environment=environment,
            action=action,
            scratch_dir=scratch_dir,
            workspace_dir=workspace_dir,
            ephemeral_dir=ephemeral_dir,
            trial_root=trial_root,
        )

    def trial(
        self,
        environment: Environment,
        action: Action,
        workspace_dir: str | None = None,
        trigger_blocked_syscall: bool = False,
        request_to_trigger: tuple[str, str, str] | None = None,
    ) -> AbstractAsyncContextManager[Trial]:
        """Async context manager for an ephemeral trial."""

        @asynccontextmanager
        async def _trial_context() -> AsyncIterator[Trial]:
            trial = await self.run_trial(
                environment=environment,
                action=action,
                workspace_dir=workspace_dir,
                trigger_blocked_syscall=trigger_blocked_syscall,
                request_to_trigger=request_to_trigger,
            )
            try:
                yield trial
            finally:
                if not trial.is_committed and not trial.is_rolled_back:
                    await trial.rollback()

        return _trial_context()
