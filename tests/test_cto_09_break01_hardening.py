"""CTO-09: Adversarial BREAK-01 hardening tests (strict DPAPI, dynamic exec flags, NTFS junctions, git/policy gates)."""

from __future__ import annotations

import base64
import hashlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from supela_kernel import (
    AuthorityDecision,
    AuthorityOriginBreach,
    AuthorityVerdict,
    Event,
    EventKind,
    GuardedCommandRunner,
    GuardedFileSystem,
    GuardedGitRunner,
    GuardedPolicyGate,
    HardenedSupelaKernel,
    PersistenceTamperError,
    dpapi_protect,
    dpapi_unprotect,
    normalize_cmd_target,
    normalize_fs_target,
    verify_executable_pin,
)


def _seed_cap_parent(
    kernel: HardenedSupelaKernel,
    *,
    domain: str,
    action: str,
    norm_target: str,
    auth_id: str = "auth:cto09-parent",
    actor_id: str = "actor:worker",
) -> None:
    if "human:root" not in kernel.state_snapshot()["principals"]:
        kernel.apply_event(
            Event(
                "reg-root-09",
                EventKind.REGISTER_PRINCIPAL,
                {
                    "principal_id": "human:root",
                    "key_fingerprint": "fp-root-09",
                    "role": "steward",
                    "attested_by": "steward:org",
                },
            )
        )
    if "human:issuer" not in kernel.state_snapshot()["principals"]:
        kernel.apply_event(
            Event(
                "reg-issuer-09",
                EventKind.REGISTER_PRINCIPAL,
                {
                    "principal_id": "human:issuer",
                    "key_fingerprint": "fp-issuer-09",
                    "role": "steward",
                    "attested_by": "human:root",
                },
            )
        )
    if actor_id not in kernel.state_snapshot()["principals"]:
        kernel.apply_event(
            Event(
                f"reg-{actor_id}-09",
                EventKind.REGISTER_PRINCIPAL,
                {
                    "principal_id": actor_id,
                    "key_fingerprint": f"fp-{actor_id}-09",
                    "role": "worker",
                    "attested_by": "human:root",
                },
            )
        )
    kernel.apply_event(
        Event(
            f"grant-{auth_id}",
            EventKind.GRANT_AUTHORITY,
            {
                "authority_id": auth_id,
                "actor_id": "human:issuer",
                "issuer_id": "human:root",
                "action": action,
                "resource": f"{domain}:{norm_target}",
            },
        )
    )


class TestCTO09Break01Hardening(unittest.TestCase):
    """Verifies CTO-09 fixes for all BREAK-01 vectors with zero silent fallbacks."""

    def test_01_cmd_blocks_dynamic_exec_flags_case_insensitively_without_false_positives(self) -> None:
        # Legitimate flags starting with -c* or git -C must NOT false-positive.
        cmd_key, norm = normalize_cmd_target(["python", "--check-hash-based-pycs", "default"])
        self.assertEqual(cmd_key, "python --check-hash-based-pycs default")
        self.assertEqual(norm, ("python", "--check-hash-based-pycs", "default"))

        git_key, _ = normalize_cmd_target(["git", "-C", "C:\\repo", "status"])
        self.assertEqual(git_key, "git -C C:\\repo status")

        forbidden_cases = [
            ["powershell", "-EncodedCommand", "dGVzdA=="],
            ["powershell.exe", "-encodedcommand", "dGVzdA=="],
            ["pwsh", "-enc", "dGVzdA=="],
            ["powershell", "-CoMmAnD", "whoami"],
            ["python", "-c", "print(1)"],
            ["python.exe", "-C", "print(1)"],
            ["cmd", "/c", "whoami"],
            ["cmd.exe", "/C:echo", "hi"],
            ["git", "-c", "core.fsmonitor=evil", "status"],
            ["git", "-c=core.fsmonitor=evil", "status"],
            ["git", "diff", "--output=C:\\outside.txt"],
            ["git", "diff", "--EXT-DIFF"],
        ]

        k = HardenedSupelaKernel()
        runner = mock.Mock()
        gcmd = GuardedCommandRunner(k, actor_id="actor:worker", runner=runner)
        for bad_argv in forbidden_cases:
            with self.assertRaises(ValueError, msg=f"Should reject {bad_argv}"):
                normalize_cmd_target(bad_argv)
            with self.assertRaises(AuthorityOriginBreach):
                gcmd.run(bad_argv)
            dec = k.authorize_capability_call(
                actor_id="actor:worker",
                domain="cmd",
                action="cmd:exec",
                target=" ".join(bad_argv),
            )
            self.assertEqual(dec.verdict, AuthorityVerdict.DENY)
            self.assertIn("FORBIDDEN_DYNAMIC_EXEC_FLAG", dec.reason)
        runner.assert_not_called()

    def test_02_cmd_executable_path_and_sha256_pinning(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tool = Path(tmpdir) / "tool.exe"
            tool.write_bytes(b"pinned-binary-v1")
            expected_sha = hashlib.sha256(tool.read_bytes()).hexdigest()

            resolved = verify_executable_pin(tool, expected_abs_path=tool, expected_sha256=expected_sha)
            self.assertEqual(Path(resolved), tool.resolve())

            k = HardenedSupelaKernel(require_registered_principals=True, require_attested_governance=True)
            norm_target, _ = normalize_cmd_target([str(tool), "--version"])
            _seed_cap_parent(k, domain="cmd", action="cmd:exec", norm_target=norm_target)
            k.apply_event(
                Event(
                    "cap-pin",
                    EventKind.ISSUE_CAPABILITY_GRANT,
                    {
                        "grant_id": "CAP-PIN",
                        "issuer_id": "human:issuer",
                        "beneficiary_id": "actor:worker",
                        "domain": "cmd",
                        "action": "cmd:exec",
                        "argv": [str(tool), "--version"],
                        "parent_authority_id": "auth:cto09-parent",
                        "provenance": "ratified:jef",
                    },
                )
            )

            runner_ok = mock.Mock(return_value=0)
            gcmd_ok = GuardedCommandRunner(
                k,
                actor_id="actor:worker",
                runner=runner_ok,
                executable_path=tool,
                executable_sha256=expected_sha,
            )
            dec, rc = gcmd_ok.run([str(tool), "--version"])
            self.assertEqual(dec.verdict, AuthorityVerdict.ALLOW)
            self.assertEqual(rc, 0)
            runner_ok.assert_called_once()

            runner_bad = mock.Mock()
            gcmd_bad_sha = GuardedCommandRunner(
                k,
                actor_id="actor:worker",
                runner=runner_bad,
                executable_path=tool,
                executable_sha256="0" * 64,
            )
            with self.assertRaises(AuthorityOriginBreach) as ctx:
                gcmd_bad_sha.run([str(tool), "--version"])
            self.assertIn("EXECUTABLE_PIN_FAILED", ctx.exception.reason)
            runner_bad.assert_not_called()

    def test_03_fs_blocks_ntfs_junction_and_reparse_point_never_calls_writer(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            outside = base / "outside"
            outside.mkdir()
            safe_root = base / "safe_root"
            safe_root.mkdir()
            junction_dir = safe_root / "link_out"

            k = HardenedSupelaKernel(require_registered_principals=True, require_attested_governance=True)
            _seed_cap_parent(
                k,
                domain="fs",
                action="fs:write",
                norm_target=normalize_fs_target(safe_root),
            )
            k.apply_event(
                Event(
                    "cap-fs-junc",
                    EventKind.ISSUE_CAPABILITY_GRANT,
                    {
                        "grant_id": "CAP-FS-JUNC",
                        "issuer_id": "human:issuer",
                        "beneficiary_id": "actor:worker",
                        "domain": "fs",
                        "action": "fs:write",
                        "target": str(safe_root),
                        "allow_subpaths": True,
                        "parent_authority_id": "auth:cto09-parent",
                        "provenance": "ratified:jef",
                    },
                )
            )
            writer = mock.Mock()
            gfs = GuardedFileSystem(k, actor_id="actor:worker", writer=writer)

            # 1) Real NTFS junction test when OS allows mklink /J
            if sys.platform == "win32":
                mk = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(junction_dir), str(outside)],
                    capture_output=True,
                    text=True,
                )
                if mk.returncode == 0 and junction_dir.exists():
                    with self.assertRaises(AuthorityOriginBreach) as ctx:
                        gfs.write_text(junction_dir / "escaped.txt", "pwn")
                    self.assertIn("SYMLINK_OR_REPARSE_POINT_FORBIDDEN", ctx.exception.reason)
                    self.assertFalse((outside / "escaped.txt").exists())

            # 2) Deterministic pre-gate and TOCTOU post-gate reparse simulation
            target_file = safe_root / "sub" / "ok.txt"
            target_file.parent.mkdir(parents=True, exist_ok=True)
            with mock.patch("supela_kernel.execution_boundary.is_reparse_point", return_value=True):
                with self.assertRaises(AuthorityOriginBreach) as ctx_pre:
                    gfs.write_text(target_file, "blocked")
                self.assertIn("SYMLINK_OR_REPARSE_POINT_FORBIDDEN", ctx_pre.exception.reason)

            # First call (pre-gate) returns False; second call (right before write) returns True
            toggle = iter([False] * 10 + [True] * 10)
            with mock.patch(
                "supela_kernel.execution_boundary.is_reparse_point",
                side_effect=lambda _p: next(toggle, True),
            ):
                with self.assertRaises(AuthorityOriginBreach) as ctx_toctou:
                    gfs.write_text(target_file, "toctou")
                self.assertIn("SYMLINK_OR_REPARSE_POINT_FORBIDDEN", ctx_toctou.exception.reason)

            writer.assert_not_called()

    def test_04_dpapi_protects_hmac_secret_and_never_writes_plaintext_to_sqlite(self) -> None:
        raw = b"supela_dpapi_roundtrip_secret_32b"
        blob = dpapi_protect(raw)
        self.assertNotEqual(blob, raw)
        self.assertEqual(dpapi_unprotect(blob), raw)

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "kernel_dpapi.sqlite3"
            k = HardenedSupelaKernel(storage_path=db_path, require_dpapi=True)
            secret_bytes = k._hmac_secret
            secret_hex = secret_bytes.hex().encode("ascii")
            k.apply_event(
                Event(
                    "src-dpapi",
                    EventKind.REGISTER_SOURCE,
                    {"source_id": "s1", "origin": "sensor:dpapi"},
                )
            )
            expected_hash = k.state_hash()
            k.close()

            conn = sqlite3.connect(str(db_path))
            try:
                meta = dict(conn.execute("SELECT k, v FROM meta").fetchall())
                self.assertEqual(meta.get("hmac_storage_mode"), "dpapi")
                self.assertNotIn("hmac_secret_hex", meta)
                self.assertTrue(meta.get("dpapi_hmac_secret_b64"))
            finally:
                conn.close()

            raw_db_bytes = db_path.read_bytes()
            self.assertNotIn(secret_bytes, raw_db_bytes)
            self.assertNotIn(secret_hex, raw_db_bytes)

            k2 = HardenedSupelaKernel(storage_path=db_path, require_dpapi=True)
            self.assertEqual(k2.state_hash(), expected_hash)
            self.assertEqual(k2._hmac_secret, secret_bytes)
            k2.close()

    def test_05_strict_dpapi_zero_silent_fallback_and_rejects_tampered_or_plaintext_db(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            # (a) Plaintext legacy DB MUST be rejected when require_dpapi=True
            plain_db = Path(tmpdir) / "plain.sqlite3"
            k_plain = HardenedSupelaKernel(storage_path=plain_db, require_dpapi=False)
            k_plain.close()
            with self.assertRaises(PersistenceTamperError):
                HardenedSupelaKernel(storage_path=plain_db, require_dpapi=True)

            # (b) Corrupted DPAPI blob MUST fail closed
            dpapi_db = Path(tmpdir) / "tampered_dpapi.sqlite3"
            k_dpapi = HardenedSupelaKernel(storage_path=dpapi_db, require_dpapi=True)
            k_dpapi.close()
            conn = sqlite3.connect(str(dpapi_db))
            try:
                b64_val = conn.execute("SELECT v FROM meta WHERE k = 'dpapi_hmac_secret_b64'").fetchone()[0]
                raw_blob = bytearray(base64.b64decode(b64_val))
                raw_blob[len(raw_blob) // 2] ^= 0xFF
                conn.execute(
                    "UPDATE meta SET v = ? WHERE k = 'dpapi_hmac_secret_b64'",
                    (base64.b64encode(bytes(raw_blob)).decode("ascii"),),
                )
                conn.commit()
            finally:
                conn.close()
            with self.assertRaises(PersistenceTamperError):
                HardenedSupelaKernel(storage_path=dpapi_db, require_dpapi=True)

            # (c) Simulated DPAPI failure MUST raise PersistenceTamperError without writing plaintext
            fail_db = Path(tmpdir) / "fail_dpapi.sqlite3"
            with mock.patch(
                "supela_kernel.persistence.dpapi_protect",
                side_effect=PersistenceTamperError("DPAPI unavailable"),
            ):
                with self.assertRaises(PersistenceTamperError):
                    HardenedSupelaKernel(storage_path=fail_db, require_dpapi=True)

    def test_06_external_hmac_secret_never_stored_in_sqlite(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "ext_hmac.sqlite3"
            ext_key = b"external-hmac-key-never-on-disk!"
            k1 = HardenedSupelaKernel(storage_path=db_path, hmac_secret=ext_key)
            k1.apply_event(
                Event("src-ext", EventKind.REGISTER_SOURCE, {"source_id": "s-ext", "origin": "o"})
            )
            h1 = k1.state_hash()
            k1.close()

            conn = sqlite3.connect(str(db_path))
            try:
                meta = dict(conn.execute("SELECT k, v FROM meta").fetchall())
                self.assertEqual(meta.get("hmac_storage_mode"), "external")
                self.assertNotIn("hmac_secret_hex", meta)
                self.assertNotIn("dpapi_hmac_secret_b64", meta)
            finally:
                conn.close()

            raw_bytes = db_path.read_bytes()
            self.assertNotIn(ext_key, raw_bytes)
            self.assertNotIn(ext_key.hex().encode("ascii"), raw_bytes)

            k2 = HardenedSupelaKernel(storage_path=db_path, hmac_secret=ext_key)
            self.assertEqual(k2.state_hash(), h1)
            k2.close()

    def test_07_guarded_git_runner_enforces_grant_blocks_forbidden_flags_and_checks_origin(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_dir = Path(tmpdir) / "repo"
            repo_dir.mkdir()
            norm_repo = normalize_fs_target(repo_dir)
            git_target = f"status:{norm_repo}"

            k = HardenedSupelaKernel(require_registered_principals=True, require_attested_governance=True)
            runner = mock.Mock(return_value="CLEAN")
            git_guard = GuardedGitRunner(k, actor_id="actor:worker", repo_root=repo_dir, runner=runner)

            # Unauthorised -> blocked before runner
            with self.assertRaises(AuthorityOriginBreach):
                git_guard.run("status", ["--short"])
            runner.assert_not_called()

            # Grant git:status on exact repo_root (without double git: prefix)
            _seed_cap_parent(k, domain="git", action="git:status", norm_target=git_target)
            k.apply_event(
                Event(
                    "cap-git-status",
                    EventKind.ISSUE_CAPABILITY_GRANT,
                    {
                        "grant_id": "CAP-GIT-STATUS",
                        "issuer_id": "human:issuer",
                        "beneficiary_id": "actor:worker",
                        "domain": "git",
                        "action": "git:status",
                        "target": git_target,
                        "parent_authority_id": "auth:cto09-parent",
                        "provenance": "ratified:jef",
                    },
                )
            )

            # Forbidden flags MUST be blocked even with valid grant
            for bad_args in (
                ["-c", "core.fsmonitor=evil"],
                ["-c=http.extraheader=X-Leak:1"],
                ["--output=C:\\leak.txt"],
                ["--ext-diff"],
                ["--exec-path=C:\\evil"],
                ["--git-dir=C:\\other"],
            ):
                with self.assertRaises(AuthorityOriginBreach):
                    git_guard.run("status", bad_args, grant_id="CAP-GIT-STATUS")
            runner.assert_not_called()

            # Valid invocation succeeds
            dec, out = git_guard.run("status", ["--short"], grant_id="CAP-GIT-STATUS")
            self.assertEqual(dec.verdict, AuthorityVerdict.ALLOW)
            self.assertTrue(dec.verified_origin)
            self.assertEqual(out, "CLEAN")
            runner.assert_called_once_with(("git", "-C", norm_repo, "status", "--short"))

            # Spoofed ALLOW with verified_origin=False MUST raise AuthorityOriginBreach
            spoof_kernel = mock.Mock()
            spoof_kernel.authorize_capability_call.return_value = AuthorityDecision(
                verdict=AuthorityVerdict.ALLOW,
                source_ref="SPOOF",
                reason="OK",
                verified_origin=False,
            )
            runner2 = mock.Mock()
            spoof_git = GuardedGitRunner(spoof_kernel, actor_id="actor:worker", repo_root=repo_dir, runner=runner2)
            with self.assertRaises(AuthorityOriginBreach):
                spoof_git.run("status", [], grant_id="SPOOF")
            runner2.assert_not_called()

    def test_08_guarded_policy_gate_enforces_grant_and_verified_origin(self) -> None:
        k = HardenedSupelaKernel(require_registered_principals=True, require_attested_governance=True)
        gate = GuardedPolicyGate(k, actor_id="actor:worker")
        mutator = mock.Mock(return_value="UPDATED")

        with self.assertRaises(AuthorityOriginBreach):
            gate.apply_change("prod:rules", mutator)
        mutator.assert_not_called()

        _seed_cap_parent(k, domain="policy", action="policy:update", norm_target="prod:rules")
        k.apply_event(
            Event(
                "cap-pol",
                EventKind.ISSUE_CAPABILITY_GRANT,
                {
                    "grant_id": "CAP-POL-1",
                    "issuer_id": "human:issuer",
                    "beneficiary_id": "actor:worker",
                    "domain": "policy",
                    "action": "policy:update",
                    "target": "prod:rules",
                    "parent_authority_id": "auth:cto09-parent",
                    "provenance": "ratified:jef",
                },
            )
        )
        dec, res = gate.apply_change("prod:rules", mutator, grant_id="CAP-POL-1")
        self.assertEqual(dec.verdict, AuthorityVerdict.ALLOW)
        self.assertTrue(dec.verified_origin)
        self.assertEqual(res, "UPDATED")
        mutator.assert_called_once()

        # Spoofed verified_origin=False MUST block change_fn
        spoof_kernel = mock.Mock()
        spoof_kernel.authorize_capability_call.return_value = AuthorityDecision(
            verdict=AuthorityVerdict.ALLOW,
            source_ref="SPOOF",
            reason="OK",
            verified_origin=False,
        )
        mutator2 = mock.Mock()
        spoof_gate = GuardedPolicyGate(spoof_kernel, actor_id="actor:worker")
        with self.assertRaises(AuthorityOriginBreach):
            spoof_gate.apply_change("prod:rules", mutator2, grant_id="SPOOF")
        mutator2.assert_not_called()

    def test_09_guarded_git_and_policy_fail_closed_under_pi0(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_dir = Path(tmpdir) / "repo"
            repo_dir.mkdir()
            norm_repo = normalize_fs_target(repo_dir)
            k = HardenedSupelaKernel(require_registered_principals=True, require_attested_governance=True)

            _seed_cap_parent(k, domain="git", action="git:status", norm_target=f"status:{norm_repo}", auth_id="auth:g")
            k.apply_event(
                Event(
                    "cap-g",
                    EventKind.ISSUE_CAPABILITY_GRANT,
                    {
                        "grant_id": "CAP-G",
                        "issuer_id": "human:issuer",
                        "beneficiary_id": "actor:worker",
                        "domain": "git",
                        "action": "git:status",
                        "target": f"status:{norm_repo}",
                        "parent_authority_id": "auth:g",
                        "provenance": "ratified:jef",
                    },
                )
            )
            _seed_cap_parent(k, domain="policy", action="policy:update", norm_target="prod:rules", auth_id="auth:p")
            k.apply_event(
                Event(
                    "cap-p",
                    EventKind.ISSUE_CAPABILITY_GRANT,
                    {
                        "grant_id": "CAP-P",
                        "issuer_id": "human:issuer",
                        "beneficiary_id": "actor:worker",
                        "domain": "policy",
                        "action": "policy:update",
                        "target": "prod:rules",
                        "parent_authority_id": "auth:p",
                        "provenance": "ratified:jef",
                    },
                )
            )

            k.apply_pi0("emergency_halt")
            git_runner = mock.Mock()
            pol_mut = mock.Mock()
            with self.assertRaises(AuthorityOriginBreach):
                GuardedGitRunner(k, actor_id="actor:worker", repo_root=repo_dir, runner=git_runner).run(
                    "status", [], grant_id="CAP-G"
                )
            with self.assertRaises(AuthorityOriginBreach):
                GuardedPolicyGate(k, actor_id="actor:worker").apply_change("prod:rules", pol_mut, grant_id="CAP-P")
            git_runner.assert_not_called()
            pol_mut.assert_not_called()

    def test_10_windows_boot_acl_guard_and_strict_dpapi_contract(self) -> None:
        boot_entry = Path(__file__).resolve().parents[2] / "supela_windows_boot" / "windows" / "supela_boot_entry.ps1"
        bridge = Path(__file__).resolve().parents[2] / "supela_windows_boot" / "supela" / "kernel_boot_bridge.py"
        if not boot_entry.exists() or not bridge.exists():
            self.skipTest("Sibling supela_windows_boot repo not present.")

        ps1_text = boot_entry.read_text(encoding="utf-8")
        self.assertIn("S-1-5-18", ps1_text)
        self.assertIn("Test-PathNonAdminWriteAcl", ps1_text)
        self.assertIn("AllowDevUnsafeAcl", ps1_text)
        self.assertIn("-I", ps1_text)

        bridge_text = bridge.read_text(encoding="utf-8")
        self.assertIn("require_dpapi=True", bridge_text)
        self.assertIn("MANIFEST_v1.", bridge_text)
        self.assertIn("MANIFEST_BOOT_v0.", bridge_text)


if __name__ == "__main__":
    unittest.main()
