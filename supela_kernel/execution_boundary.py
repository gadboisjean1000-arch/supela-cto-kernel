"""General fail-closed execution boundaries (fs, cmd, git, policy) backed by HardenedSupelaKernel."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import hashlib
import hmac
import os
import shutil
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Callable

from .models import AuthorityDecision, AuthorityOriginBreach, AuthorityVerdict

SHELL_META_TOKENS: tuple[str, ...] = (";", "|", "&", "`", "$(", ">", "<", "\n", "\r")

FORBIDDEN_GLOBAL_FLAGS: tuple[str, ...] = (
    "--output",
    "--ext-diff",
    "--exec-path",
    "--upload-pack",
    "--receive-pack",
)

FORBIDDEN_GIT_FLAGS: tuple[str, ...] = (
    "-c",
    "--exec-path",
    "--upload-pack",
    "--receive-pack",
    "--output",
    "--ext-diff",
    "--git-dir",
    "--work-tree",
)

FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF

_POWERSHELL_BINS = frozenset({"powershell", "powershell.exe", "pwsh", "pwsh.exe"})
_POWERSHELL_FORBIDDEN_EXACT = frozenset({"-encodedcommand", "-enc", "-ec", "-command", "-c", "-e"})
_PYTHON_BINS = frozenset({"python", "python.exe", "python3", "python3.exe", "py", "py.exe"})
_CMD_BINS = frozenset({"cmd", "cmd.exe"})
_GIT_BINS = frozenset({"git", "git.exe"})


def normalize_fs_target(raw_path: str | Path) -> str:
    """Resolve and normalize a filesystem path without touching disk."""
    raw_str = str(raw_path)
    if not raw_str.strip() or "\x00" in raw_str:
        raise ValueError("Invalid filesystem path: empty or contains NUL byte.")
    return str(Path(raw_str).resolve(strict=False))


def fs_target_within_scope(
    requested: str | Path,
    granted: str | Path,
    *,
    allow_subpaths: bool = False,
) -> bool:
    """Verify requested path matches granted path or stays strictly inside granted subtree."""
    req_p = Path(normalize_fs_target(requested))
    grant_p = Path(normalize_fs_target(granted))
    if not allow_subpaths:
        return req_p == grant_p
    return req_p == grant_p or req_p.is_relative_to(grant_p)


def is_reparse_point(path: str | Path) -> bool:
    """Return True if path is a symlink or a Windows NTFS reparse point (junction, etc.)."""
    p = Path(path)
    if os.path.islink(p):
        return True
    if sys.platform == "win32":
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
        kernel32.GetFileAttributesW.restype = wintypes.DWORD
        attrs = kernel32.GetFileAttributesW(str(p))
        if attrs != _INVALID_FILE_ATTRIBUTES and (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0:
            return True
    return False


def assert_no_reparse_or_symlink(raw_path: str | Path) -> Path:
    """Reject paths containing symlinks or NTFS reparse points at any existing ancestor component."""
    raw_str = str(raw_path)
    if not raw_str.strip() or "\x00" in raw_str:
        raise ValueError("Invalid filesystem path: empty or contains NUL byte.")
    abs_path = Path(os.path.abspath(raw_str))
    for comp in reversed([abs_path, *abs_path.parents]):
        if comp == comp.parent:
            continue
        if os.path.lexists(str(comp)) and is_reparse_point(comp):
            raise ValueError(f"SYMLINK_OR_REPARSE_POINT_FORBIDDEN:{comp}")
    return Path(normalize_fs_target(abs_path))


def check_dynamic_exec_flags(argv: Sequence[str]) -> None:
    """Reject dynamic execution flags (PowerShell -EncodedCommand, Python -c, cmd /c, git -c/--output)."""
    if isinstance(argv, (str, bytes)) or not isinstance(argv, Sequence) or len(argv) == 0:
        raise ValueError("Command argv must be a non-empty sequence of strings.")
    exe_tok = argv[0]
    if not isinstance(exe_tok, str) or not exe_tok.strip() or "\x00" in exe_tok:
        raise ValueError("Invalid executable token in argv.")
    bin_name = Path(exe_tok.strip()).name.lower()

    for tok in argv[1:]:
        if not isinstance(tok, str) or not tok.strip() or "\x00" in tok:
            raise ValueError("Invalid command token: empty or non-string or contains NUL byte.")
        raw = tok.strip()
        low = raw.lower()

        for gflag in FORBIDDEN_GLOBAL_FLAGS:
            if low == gflag or low.startswith(f"{gflag}="):
                raise ValueError(f"FORBIDDEN_DYNAMIC_EXEC_FLAG:{raw}")

        if bin_name in _POWERSHELL_BINS:
            flag_head = low.split("=", 1)[0]
            if (
                flag_head in _POWERSHELL_FORBIDDEN_EXACT
                or flag_head.startswith("-enc")
                or flag_head.startswith("-encoded")
                or flag_head.startswith("-comm")
            ):
                raise ValueError(f"FORBIDDEN_DYNAMIC_EXEC_FLAG:{raw}")

        elif bin_name in _PYTHON_BINS:
            if low == "-c" or low.startswith("-c="):
                raise ValueError(f"FORBIDDEN_DYNAMIC_EXEC_FLAG:{raw}")

        elif bin_name in _CMD_BINS:
            if low in ("/c", "/k") or low.startswith("/c:") or low.startswith("/k:"):
                raise ValueError(f"FORBIDDEN_DYNAMIC_EXEC_FLAG:{raw}")

        elif bin_name in _GIT_BINS:
            if raw == "-c" or raw.startswith("-c=") or low.startswith("-c "):
                raise ValueError(f"FORBIDDEN_DYNAMIC_EXEC_FLAG:{raw}")
            for git_flag in FORBIDDEN_GIT_FLAGS:
                if git_flag == "-c":
                    continue
                if low == git_flag or low.startswith(f"{git_flag}="):
                    raise ValueError(f"FORBIDDEN_DYNAMIC_EXEC_FLAG:{raw}")


_check_exec_dynamic = check_dynamic_exec_flags


def verify_executable_pin(
    executable: str | Path,
    *,
    expected_abs_path: str | Path | None = None,
    expected_sha256: str | None = None,
) -> str:
    """Verify executable resolves without reparse points and matches pinned path and/or SHA-256."""
    raw_exe = str(executable).strip()
    if not raw_exe or "\x00" in raw_exe:
        raise ValueError("INVALID_EXECUTABLE_PATH:empty")

    candidate = Path(raw_exe)
    if not candidate.is_absolute() and expected_abs_path is None:
        located = shutil.which(raw_exe)
        if not located:
            raise ValueError(f"EXECUTABLE_NOT_FOUND:{raw_exe}")
        candidate = Path(located)

    resolved = assert_no_reparse_or_symlink(candidate)
    if not resolved.exists() or not resolved.is_file():
        raise ValueError(f"EXECUTABLE_NOT_REGULAR_FILE:{resolved}")

    if expected_abs_path is not None:
        expected_norm = os.path.normcase(str(assert_no_reparse_or_symlink(expected_abs_path)))
        actual_norm = os.path.normcase(str(resolved))
        if actual_norm != expected_norm:
            raise ValueError(f"EXECUTABLE_PATH_MISMATCH:{resolved}")

    if expected_sha256 is not None:
        actual_sha = hashlib.sha256(resolved.read_bytes()).hexdigest().lower()
        if not hmac.compare_digest(actual_sha, expected_sha256.strip().lower()):
            raise ValueError(f"EXECUTABLE_SHA256_MISMATCH:{resolved}")

    return str(resolved)


def normalize_cmd_target(argv: Sequence[str]) -> tuple[str, tuple[str, ...]]:
    """Validate argv sequence against empty args, shell metacharacters, and dynamic exec flags."""
    if isinstance(argv, (str, bytes)) or not isinstance(argv, Sequence) or len(argv) == 0:
        raise ValueError("Command argv must be a non-empty sequence of strings.")
    cleaned: list[str] = []
    for tok in argv:
        if not isinstance(tok, str) or not tok.strip() or "\x00" in tok:
            raise ValueError("Invalid command token: empty or non-string or contains NUL byte.")
        if any(meta in tok for meta in SHELL_META_TOKENS):
            raise ValueError(f"Shell metacharacter rejected in command token: {tok!r}")
        cleaned.append(tok.strip())
    check_dynamic_exec_flags(cleaned)
    return " ".join(cleaned), tuple(cleaned)


class GuardedFileSystem:
    """Fail-closed filesystem wrapper enforcing fs:write / fs:delete grants and reparse checks."""

    def __init__(
        self,
        kernel: Any,
        *,
        actor_id: str,
        writer: Callable[[Path, str], None] | None = None,
        deleter: Callable[[Path], None] | None = None,
        grant_id: str | None = None,
    ) -> None:
        self._kernel = kernel
        self._actor_id = actor_id
        self._writer = writer
        self._deleter = deleter
        self._grant_id = grant_id

    def _deny_breach(self, action: str, reason: str, exc: Exception | None = None) -> AuthorityOriginBreach:
        dec = AuthorityDecision(
            verdict=AuthorityVerdict.DENY,
            source_ref=self._grant_id,
            reason=reason,
            verified_origin=False,
        )
        return AuthorityOriginBreach(
            f"{action} blocked ({dec.verdict.value}): {dec.reason}",
            decision=dec,
            reason=dec.reason,
        )

    def write_text(self, path: str | Path, content: str) -> AuthorityDecision:
        """Verify no symlinks/junctions, check fs:write authority, re-verify before write."""
        try:
            assert_no_reparse_or_symlink(path)
        except ValueError as exc:
            raise self._deny_breach("FS write", str(exc)) from exc

        dec: AuthorityDecision = self._kernel.authorize_capability_call(
            actor_id=self._actor_id,
            domain="fs",
            action="fs:write",
            target=str(path),
            grant_id=self._grant_id,
        )
        if dec.verdict != AuthorityVerdict.ALLOW or not dec.verified_origin:
            raise AuthorityOriginBreach(
                f"FS write blocked ({dec.verdict.value}): {dec.reason}",
                decision=dec,
                reason=dec.reason,
            )

        try:
            resolved = assert_no_reparse_or_symlink(path)
        except ValueError as exc:
            raise self._deny_breach("FS write", str(exc)) from exc

        if self._writer is not None:
            self._writer(resolved, content)
        else:
            resolved.parent.mkdir(parents=True, exist_ok=True)
            resolved.write_text(content, encoding="utf-8")
        return dec

    def delete_file(self, path: str | Path) -> AuthorityDecision:
        """Verify no symlinks/junctions, check fs:delete authority, re-verify before delete."""
        try:
            assert_no_reparse_or_symlink(path)
        except ValueError as exc:
            raise self._deny_breach("FS delete", str(exc)) from exc

        dec: AuthorityDecision = self._kernel.authorize_capability_call(
            actor_id=self._actor_id,
            domain="fs",
            action="fs:delete",
            target=str(path),
            grant_id=self._grant_id,
        )
        if dec.verdict != AuthorityVerdict.ALLOW or not dec.verified_origin:
            raise AuthorityOriginBreach(
                f"FS delete blocked ({dec.verdict.value}): {dec.reason}",
                decision=dec,
                reason=dec.reason,
            )

        try:
            resolved = assert_no_reparse_or_symlink(path)
        except ValueError as exc:
            raise self._deny_breach("FS delete", str(exc)) from exc

        if self._deleter is not None:
            self._deleter(resolved)
        else:
            resolved.unlink()
        return dec


class GuardedCommandRunner:
    """Fail-closed command execution wrapper enforcing cmd:exec grants and optional executable pinning."""

    def __init__(
        self,
        kernel: Any,
        *,
        actor_id: str,
        runner: Callable[[tuple[str, ...]], Any],
        grant_id: str | None = None,
        executable_path: str | Path | None = None,
        executable_sha256: str | None = None,
    ) -> None:
        self._kernel = kernel
        self._actor_id = actor_id
        self._runner = runner
        self._grant_id = grant_id
        self._executable_path = executable_path
        self._executable_sha256 = executable_sha256

    def run(self, argv: Sequence[str]) -> tuple[AuthorityDecision, Any]:
        """Validate argv, authorize cmd:exec, optionally verify binary pin, then invoke runner."""
        try:
            cmd_key, norm_argv = normalize_cmd_target(argv)
        except ValueError as exc:
            dec = AuthorityDecision(
                verdict=AuthorityVerdict.DENY,
                source_ref=self._grant_id,
                reason=f"INVALID_COMMAND:{exc}",
                verified_origin=False,
            )
            raise AuthorityOriginBreach(
                f"Command blocked ({dec.verdict.value}): {dec.reason}",
                decision=dec,
                reason=dec.reason,
            ) from exc

        dec: AuthorityDecision = self._kernel.authorize_capability_call(
            actor_id=self._actor_id,
            domain="cmd",
            action="cmd:exec",
            target=cmd_key,
            argv=norm_argv,
            grant_id=self._grant_id,
        )
        if dec.verdict != AuthorityVerdict.ALLOW or not dec.verified_origin:
            raise AuthorityOriginBreach(
                f"Command blocked ({dec.verdict.value}): {dec.reason}",
                decision=dec,
                reason=dec.reason,
            )

        if self._executable_path is not None or self._executable_sha256 is not None:
            try:
                verify_executable_pin(
                    norm_argv[0],
                    expected_abs_path=self._executable_path,
                    expected_sha256=self._executable_sha256,
                )
            except ValueError as exc:
                pin_dec = AuthorityDecision(
                    verdict=AuthorityVerdict.DENY,
                    source_ref=dec.source_ref,
                    reason=f"EXECUTABLE_PIN_FAILED:{exc}",
                    verified_origin=False,
                )
                raise AuthorityOriginBreach(
                    f"Command blocked ({pin_dec.verdict.value}): {pin_dec.reason}",
                    decision=pin_dec,
                    reason=pin_dec.reason,
                ) from exc

        return dec, self._runner(norm_argv)


class GuardedGitRunner:
    """Fail-closed git wrapper enforcing git:<subcommand> grants, flag blocking, and verified origin."""

    FORBIDDEN_GIT_FLAGS: tuple[str, ...] = FORBIDDEN_GIT_FLAGS

    def __init__(
        self,
        kernel: Any,
        *,
        actor_id: str,
        repo_root: str | Path,
        runner: Callable[[tuple[str, ...]], Any] | None = None,
        grant_id: str | None = None,
        executable_path: str | Path | None = None,
        executable_sha256: str | None = None,
    ) -> None:
        self._kernel = kernel
        self._actor_id = actor_id
        self._repo_root = str(assert_no_reparse_or_symlink(repo_root))
        self._runner = runner
        self._grant_id = grant_id
        self._executable_path = executable_path
        self._executable_sha256 = executable_sha256

    def _raise_breach(self, reason: str, source_ref: str | None = None) -> AuthorityOriginBreach:
        dec = AuthorityDecision(
            verdict=AuthorityVerdict.DENY,
            source_ref=source_ref or self._grant_id,
            reason=reason,
            verified_origin=False,
        )
        return AuthorityOriginBreach(
            f"Git blocked ({dec.verdict.value}): {dec.reason}",
            decision=dec,
            reason=dec.reason,
        )

    def run(
        self,
        subcommand: str,
        args: Sequence[str] = (),
        *,
        grant_id: str | None = None,
    ) -> tuple[AuthorityDecision, Any]:
        """Validate git subcommand and args, enforce grant and verified_origin, then run shell=False."""
        sub = str(subcommand).strip()
        if (
            not sub
            or sub.startswith("-")
            or any(ch.isspace() for ch in sub)
            or "\x00" in sub
            or any(meta in sub for meta in SHELL_META_TOKENS)
        ):
            raise self._raise_breach(f"INVALID_GIT_SUBCOMMAND:{subcommand!r}", grant_id)

        if isinstance(args, (str, bytes)) or not isinstance(args, Sequence):
            raise self._raise_breach("INVALID_GIT_ARGS:must_be_sequence", grant_id)

        cleaned_args: list[str] = []
        for tok in args:
            if not isinstance(tok, str) or not tok.strip() or "\x00" in tok:
                raise self._raise_breach(f"INVALID_GIT_ARG:{tok!r}", grant_id)
            if any(meta in tok for meta in SHELL_META_TOKENS):
                raise self._raise_breach(f"SHELL_META_IN_GIT_ARG:{tok!r}", grant_id)
            raw = tok.strip()
            low = raw.lower()
            if raw == "-c" or raw.startswith("-c=") or low.startswith("-c "):
                raise self._raise_breach(f"FORBIDDEN_GIT_FLAG:{raw}", grant_id)
            for flag in self.FORBIDDEN_GIT_FLAGS:
                if flag == "-c":
                    continue
                if low == flag or low.startswith(f"{flag}="):
                    raise self._raise_breach(f"FORBIDDEN_GIT_FLAG:{raw}", grant_id)
            cleaned_args.append(raw)

        effective_grant_id = grant_id if grant_id is not None else self._grant_id
        target = f"{sub}:{self._repo_root}"
        dec: AuthorityDecision = self._kernel.authorize_capability_call(
            actor_id=self._actor_id,
            domain="git",
            action=f"git:{sub}",
            target=target,
            grant_id=effective_grant_id,
        )
        if dec.verdict != AuthorityVerdict.ALLOW or not dec.verified_origin:
            raise AuthorityOriginBreach(
                f"Git blocked ({dec.verdict.value}): {dec.reason}",
                decision=dec,
                reason=dec.reason,
            )

        git_exe = "git"
        if self._executable_path is not None or self._executable_sha256 is not None:
            try:
                git_exe = verify_executable_pin(
                    self._executable_path or "git",
                    expected_abs_path=self._executable_path,
                    expected_sha256=self._executable_sha256,
                )
            except ValueError as exc:
                raise self._raise_breach(f"EXECUTABLE_PIN_FAILED:{exc}", dec.source_ref) from exc

        argv = (git_exe, "-C", self._repo_root, sub, *cleaned_args)
        if self._runner is not None:
            return dec, self._runner(argv)
        completed = subprocess.run(
            argv,
            shell=False,
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        return dec, completed


class GuardedPolicyGate:
    """Fail-closed policy change wrapper enforcing policy grants and verified origin."""

    def __init__(self, kernel: Any, *, actor_id: str, grant_id: str | None = None) -> None:
        self._kernel = kernel
        self._actor_id = actor_id
        self._grant_id = grant_id

    def apply_change(
        self,
        policy_id: str,
        change_fn: Callable[[], Any],
        *,
        action: str = "policy:update",
        grant_id: str | None = None,
    ) -> tuple[AuthorityDecision, Any]:
        """Check policy grant and verified_origin before executing change_fn."""
        norm_policy = str(policy_id).strip()
        effective_grant_id = grant_id if grant_id is not None else self._grant_id
        if not norm_policy or "\x00" in norm_policy:
            dec = AuthorityDecision(
                verdict=AuthorityVerdict.DENY,
                source_ref=effective_grant_id,
                reason="INVALID_POLICY_ID",
                verified_origin=False,
            )
            raise AuthorityOriginBreach(
                f"Policy change blocked ({dec.verdict.value}): {dec.reason}",
                decision=dec,
                reason=dec.reason,
            )

        dec: AuthorityDecision = self._kernel.authorize_capability_call(
            actor_id=self._actor_id,
            domain="policy",
            action=action,
            target=norm_policy,
            grant_id=effective_grant_id,
        )
        if dec.verdict != AuthorityVerdict.ALLOW or not dec.verified_origin:
            raise AuthorityOriginBreach(
                f"Policy change blocked ({dec.verdict.value}): {dec.reason}",
                decision=dec,
                reason=dec.reason,
            )
        return dec, change_fn()
