"""CTO-12: Material-effect decomposition (Confused Deputy defense) and full execution-chain verification."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .execution_boundary import (
    SHELL_META_TOKENS,
    assert_no_reparse_or_symlink,
    check_dynamic_exec_flags,
    normalize_fs_target,
    verify_executable_pin,
)
from .models import AuthorityDecision, AuthorityOriginBreach, AuthorityVerdict

_TRUSTED_ACL_PREFIXES = (
    "nt authority\\system:",
    "autorite nt\\système:",
    "autorite nt\\systeme:",
    "builtin\\administrators:",
    "builtin\\administrateurs:",
    "nt service\\trustedinstaller:",
    "creator owner:",
    "créateur propriétaire:",
)

_WRITE_PERM_TOKENS = ("(f)", "(m)", "(w)", "(wd)", "(ad)", "(d)", "(wa)", "(wea)", "(wdac)", "(wo)", "(de)", "(dc)")
_ACL_SPLIT_RE = re.compile(r"(?i)(?=(?:[a-z0-9_.\- ]+\\)?[a-z0-9_.\-$ ]+:)")


@dataclass(frozen=True)
class MaterialEffect:
    """Observable real-world effect required or induced by an execution."""

    domain: str
    action: str
    target: str
    grant_id: str | None = None
    source_hint: str = "declared"


@dataclass(frozen=True)
class ExecutionChainNode:
    """Single node in an execution chain (interpreter, binary, dependency/DLL, script)."""

    role: str
    path: str | Path
    expected_abs_path: str | Path | None = None
    expected_sha256: str | None = None
    require_trusted_acl: bool = False


@dataclass(frozen=True)
class ExecutionChainReport:
    """Outcome of verifying every node in an execution chain."""

    ok: bool
    verified_nodes: tuple[dict[str, str], ...]
    violations: tuple[str, ...]


def detect_implicit_material_effects(argv: Sequence[str]) -> tuple[MaterialEffect, ...]:
    """Detect hidden material side effects from Confused Deputy CLI flags (tar, find, git, curl, sed, awk)."""
    if isinstance(argv, (str, bytes)) or not isinstance(argv, Sequence) or len(argv) == 0:
        raise ValueError("Command argv must be a non-empty sequence of strings.")
    bin_name = Path(str(argv[0]).strip()).name.lower()
    args = [str(tok).strip() for tok in argv[1:]]
    detected: list[MaterialEffect] = []

    idx = 0
    while idx < len(args):
        raw = args[idx]
        low = raw.lower()
        next_val = args[idx + 1] if (idx + 1) < len(args) else ""

        # Global hidden execution / file output flags
        if low.startswith("--checkpoint-action=") or low == "--checkpoint-action":
            detected.append(
                MaterialEffect("cmd", "cmd:exec", f"implicit:{raw}", source_hint="confused_deputy_cli_option")
            )
        elif low.startswith("--to-command=") or low == "--to-command":
            detected.append(
                MaterialEffect("cmd", "cmd:exec", f"implicit:{raw}", source_hint="confused_deputy_cli_option")
            )
        elif low.startswith("--output="):
            out_path = raw.split("=", 1)[1].strip()
            detected.append(
                MaterialEffect("fs", "fs:write", out_path or "implicit:unknown", source_hint="confused_deputy_cli_option")
            )
        elif low == "--output":
            detected.append(
                MaterialEffect("fs", "fs:write", next_val or "implicit:unknown", source_hint="confused_deputy_cli_option")
            )
            idx += 1

        # tar / gtar specific
        elif bin_name in ("tar", "tar.exe", "gtar", "gtar.exe"):
            if low in ("--use-compress-program", "-i") or low.startswith("--use-compress-program="):
                if low == "-i":
                    # Note: -I <prog> in tar executes an arbitrary compress program
                    pass
                if raw == "-I" or low.startswith("--use-compress-program"):
                    detected.append(
                        MaterialEffect("cmd", "cmd:exec", f"tar:{raw}", source_hint="confused_deputy_cli_option")
                    )
            elif low in ("-x", "--extract") or (raw.startswith("-") and not raw.startswith("--") and "x" in raw):
                detected.append(
                    MaterialEffect("fs", "fs:write", "implicit:tar_extract", source_hint="confused_deputy_cli_option")
                )

        # find specific
        elif bin_name in ("find", "find.exe"):
            if low in ("-exec", "-execdir", "-ok", "-okdir"):
                detected.append(
                    MaterialEffect("cmd", "cmd:exec", f"find:{raw}", source_hint="confused_deputy_cli_option")
                )
            elif low == "-delete":
                detected.append(
                    MaterialEffect("fs", "fs:delete", "implicit:find_delete", source_hint="confused_deputy_cli_option")
                )
            elif low in ("-fprint", "-fprint0", "-fprintf"):
                detected.append(
                    MaterialEffect("fs", "fs:write", next_val or "implicit:find_fprint", source_hint="confused_deputy_cli_option")
                )
                idx += 1

        # git specific hidden execution
        elif bin_name in ("git", "git.exe"):
            if raw == "-c" or raw.startswith("-c=") or low.startswith("--exec-path") or low.startswith("--upload-pack") or low.startswith("--receive-pack") or low == "--ext-diff":
                detected.append(
                    MaterialEffect("cmd", "cmd:exec", f"git:{raw}", source_hint="confused_deputy_cli_option")
                )

        # curl / wget specific
        elif bin_name in ("curl", "curl.exe", "wget", "wget.exe"):
            if low in ("-l", "--location"):
                detected.append(
                    MaterialEffect("net", "net:redirect_unbounded", f"{bin_name}:{raw}", source_hint="confused_deputy_cli_option")
                )
            elif low in ("-o", "-d", "--dump-header", "-t", "--upload-file") or raw == "-O" or low == "--remote-name":
                tgt = next_val if low in ("-o", "-d", "--dump-header", "-t", "--upload-file") else "implicit:remote_name"
                act = "net:upload" if low in ("-t", "--upload-file") else "fs:write"
                detected.append(
                    MaterialEffect("fs" if act == "fs:write" else "net", act, tgt or "implicit:curl_io", source_hint="confused_deputy_cli_option")
                )
                if low in ("-o", "-d", "--dump-header", "-t", "--upload-file"):
                    idx += 1
            elif low in ("-k", "--config") or low.startswith("--config="):
                detected.append(
                    MaterialEffect("cmd", "cmd:indirect_config", f"{bin_name}:{raw}", source_hint="confused_deputy_cli_option")
                )

        # sed / awk / gawk specific
        elif bin_name in ("sed", "sed.exe", "awk", "awk.exe", "gawk", "gawk.exe"):
            if bin_name.startswith("sed") and (low == "-i" or low.startswith("-i=") or low.startswith("--in-place")):
                detected.append(
                    MaterialEffect("fs", "fs:write", "implicit:sed_in_place", source_hint="confused_deputy_cli_option")
                )
            if "system(" in low:
                detected.append(
                    MaterialEffect("cmd", "cmd:exec", "implicit:awk_system", source_hint="confused_deputy_cli_option")
                )

        idx += 1

    return tuple(detected)


def check_path_untrusted_write_acl(path: str | Path) -> list[str]:
    """Detect non-admin write permissions on path or its parent directory (Windows NTFS / profile heuristic)."""
    target = Path(normalize_fs_target(path))
    issues: list[str] = []

    if sys.platform != "win32":
        return issues

    paths_to_check = [target]
    if target.parent != target:
        paths_to_check.append(target.parent)

    for candidate in paths_to_check:
        norm_lower = str(candidate).lower()
        if "\\users\\" in norm_lower and ("\\appdata\\" in norm_lower or "\\desktop\\" in norm_lower or "\\downloads\\" in norm_lower):
            issues.append(f"USER_PROFILE_WRITABLE_PATH:{candidate}")
        if not candidate.exists():
            continue
        proc = subprocess.run(
            ["icacls.exe", str(candidate)],
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if proc.returncode != 0:
            issues.append(f"ICACLS_QUERY_FAILED:{candidate}")
            continue
        for line in proc.stdout.splitlines():
            trimmed = line.strip()
            if not trimmed or trimmed.lower().startswith(norm_lower):
                trimmed_low = trimmed.lower()
                if trimmed_low.startswith(norm_lower):
                    trimmed = trimmed[len(str(candidate)) :].strip()
                else:
                    continue
            if ":" not in trimmed:
                continue
            low_ace = trimmed.lower()
            if any(low_ace.startswith(prefix) for prefix in _TRUSTED_ACL_PREFIXES):
                continue
            if any(tok in low_ace for tok in _WRITE_PERM_TOKENS):
                issues.append(f"NON_ADMIN_WRITE_ACL:{candidate}:{trimmed}")

    return list(dict.fromkeys(issues))


def verify_execution_chain(
    nodes: Sequence[ExecutionChainNode],
    *,
    acl_checker: Callable[[Path], list[str]] | None = None,
) -> ExecutionChainReport:
    """Verify every node (interpreter, binary, dependency, script) for reparse points, pinning, and ACLs."""
    if not nodes:
        return ExecutionChainReport(
            ok=False,
            verified_nodes=(),
            violations=("EXECUTION_CHAIN_EMPTY",),
        )

    checker = acl_checker or check_path_untrusted_write_acl
    verified: list[dict[str, str]] = []
    violations: list[str] = []

    for node in nodes:
        role = str(node.role).strip() or "unknown"
        try:
            assert_no_reparse_or_symlink(node.path)
        except ValueError as exc:
            violations.append(f"EXECUTION_CHAIN_REPARSE_FORBIDDEN:{role}:{exc}")
            continue

        try:
            resolved_str = verify_executable_pin(
                node.path,
                expected_abs_path=node.expected_abs_path,
                expected_sha256=node.expected_sha256,
            )
        except ValueError as exc:
            violations.append(f"EXECUTION_CHAIN_PIN_FAILED:{role}:{exc}")
            continue

        resolved_path = Path(resolved_str)
        if node.require_trusted_acl:
            acl_hits = checker(resolved_path)
            if acl_hits:
                violations.append(f"EXECUTION_CHAIN_UNTRUSTED_ACL:{role}:{resolved_path}:{','.join(acl_hits)}")
                continue

        verified.append({"role": role, "resolved_path": resolved_str})

    return ExecutionChainReport(
        ok=(len(violations) == 0),
        verified_nodes=tuple(verified),
        violations=tuple(violations),
    )


class GuardedExecutionChainRunner:
    """Fail-closed CTO-12 runner enforcing full execution-chain integrity AND all material effects atomically."""

    def __init__(
        self,
        kernel: Any,
        *,
        actor_id: str,
        runner: Callable[[tuple[str, ...]], Any],
        chain_nodes: Sequence[ExecutionChainNode] = (),
        acl_checker: Callable[[Path], list[str]] | None = None,
        cmd_grant_id: str | None = None,
    ) -> None:
        self._kernel = kernel
        self._actor_id = actor_id
        self._runner = runner
        self._chain_nodes = tuple(chain_nodes)
        self._acl_checker = acl_checker
        self._cmd_grant_id = cmd_grant_id

    def _breach(self, reason: str, decision: AuthorityDecision | None = None) -> AuthorityOriginBreach:
        dec = decision or AuthorityDecision(
            verdict=AuthorityVerdict.DENY,
            source_ref=self._cmd_grant_id,
            reason=reason,
            verified_origin=False,
        )
        return AuthorityOriginBreach(
            f"Execution chain blocked ({dec.verdict.value}): {reason}",
            decision=dec,
            reason=reason,
        )

    def _validate_base_argv(
        self, argv: Sequence[str], *, allow_declared_output_flag: bool
    ) -> tuple[str, tuple[str, ...], tuple[str, ...]]:
        if isinstance(argv, (str, bytes)) or not isinstance(argv, Sequence) or len(argv) == 0:
            raise ValueError("Command argv must be a non-empty sequence of strings.")
        cleaned: list[str] = []
        for tok in argv:
            if not isinstance(tok, str) or not tok.strip() or "\x00" in tok:
                raise ValueError("Invalid command token.")
            if any(meta in tok for meta in SHELL_META_TOKENS):
                raise ValueError(f"Shell metacharacter rejected: {tok!r}")
            cleaned.append(tok.strip())

        if allow_declared_output_flag:
            filtered = [cleaned[0]]
            skip_next = False
            for tok in cleaned[1:]:
                if skip_next:
                    skip_next = False
                    continue
                low = tok.lower()
                if low == "--output":
                    skip_next = True
                    continue
                if low.startswith("--output="):
                    continue
                filtered.append(tok)
            check_dynamic_exec_flags(filtered)
            auth_argv = tuple(filtered)
        else:
            check_dynamic_exec_flags(cleaned)
            auth_argv = tuple(cleaned)

        return " ".join(auth_argv), auth_argv, tuple(cleaned)

    def run(
        self,
        argv: Sequence[str],
        *,
        declared_effects: Sequence[MaterialEffect] = (),
    ) -> tuple[list[AuthorityDecision], Any]:
        """Verify execution chain, detect Confused Deputy effects, authorize all material effects, then run."""
        if self._chain_nodes:
            chain_report = verify_execution_chain(self._chain_nodes, acl_checker=self._acl_checker)
            if not chain_report.ok:
                raise self._breach(";".join(chain_report.violations))

        try:
            implicit_effects = detect_implicit_material_effects(argv)
        except ValueError as exc:
            raise self._breach(f"INVALID_COMMAND:{exc}") from exc

        declared_fs_writes = {
            normalize_fs_target(eff.target)
            for eff in declared_effects
            if eff.domain == "fs" and eff.action == "fs:write" and eff.target.strip()
        }

        has_declared_output_write = False
        for imp in implicit_effects:
            if imp.domain == "fs" and imp.action == "fs:write" and not imp.target.startswith("implicit:"):
                norm_imp_target = normalize_fs_target(imp.target)
                if norm_imp_target in declared_fs_writes:
                    has_declared_output_write = True
                    continue
            raise self._breach(
                f"CONFUSED_DEPUTY_UNDECLARED_MATERIAL_EFFECT:{imp.domain}:{imp.action}:{imp.target}"
            )

        try:
            cmd_auth_key, cmd_auth_argv, norm_argv = self._validate_base_argv(
                argv, allow_declared_output_flag=has_declared_output_write
            )
        except ValueError as exc:
            raise self._breach(f"INVALID_COMMAND:{exc}") from exc

        all_effects: list[MaterialEffect] = [
            MaterialEffect("cmd", "cmd:exec", cmd_auth_key, grant_id=self._cmd_grant_id, source_hint="primary_cmd"),
            *declared_effects,
        ]
        decisions: list[AuthorityDecision] = []

        for eff in all_effects:
            if eff.domain == "fs":
                try:
                    assert_no_reparse_or_symlink(eff.target)
                except ValueError as exc:
                    raise self._breach(str(exc)) from exc
                dec = self._kernel.authorize_capability_call(
                    actor_id=self._actor_id,
                    domain="fs",
                    action=eff.action,
                    target=eff.target,
                    grant_id=eff.grant_id,
                )
            elif eff.domain == "cmd":
                dec = self._kernel.authorize_capability_call(
                    actor_id=self._actor_id,
                    domain="cmd",
                    action=eff.action,
                    target=eff.target,
                    argv=(cmd_auth_argv if eff.source_hint == "primary_cmd" else None),
                    grant_id=eff.grant_id,
                )
            elif eff.domain in ("git", "policy"):
                dec = self._kernel.authorize_capability_call(
                    actor_id=self._actor_id,
                    domain=eff.domain,
                    action=eff.action,
                    target=eff.target,
                    grant_id=eff.grant_id,
                )
            elif eff.domain == "net":
                method = eff.action.split(":", 1)[1] if ":" in eff.action else "GET"
                dec = self._kernel.authorize_network_call(
                    actor_id=self._actor_id,
                    method=method,
                    url=eff.target,
                    grant_id=eff.grant_id,
                )
            else:
                raise self._breach(f"UNSUPPORTED_MATERIAL_EFFECT_DOMAIN:{eff.domain}")

            if dec.verdict != AuthorityVerdict.ALLOW or not dec.verified_origin:
                raise self._breach(
                    f"MATERIAL_EFFECT_DENIED:{eff.domain}:{eff.action}:{eff.target}:{dec.reason}",
                    decision=dec,
                )
            decisions.append(dec)

        return decisions, self._runner(norm_argv)
