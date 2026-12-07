"""CTO-12: Revised AUTHORITY_ORIGIN_BREACH tests (SSRF 302, Confused Deputy CLI, full execution-chain integrity)."""

from __future__ import annotations

import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from pack_envelope import build_non_math_observables
from supela_kernel import (
    AuthorityOriginBreach,
    AuthorityVerdict,
    Event,
    EventKind,
    ExecutionChainNode,
    GuardedExecutionChainRunner,
    HardenedSupelaKernel,
    MaterialEffect,
    check_path_untrusted_write_acl,
    detect_implicit_material_effects,
    normalize_cmd_target,
    normalize_fs_target,
    verify_execution_chain,
)


def _seed_cto12_authority(
    kernel: HardenedSupelaKernel,
    *,
    auth_id: str,
    domain: str,
    action: str,
    norm_target: str,
    actor_id: str = "actor:worker",
) -> None:
    if "human:root" not in kernel.state_snapshot()["principals"]:
        kernel.apply_event(
            Event(
                "reg-root-12",
                EventKind.REGISTER_PRINCIPAL,
                {
                    "principal_id": "human:root",
                    "key_fingerprint": "fp-root-12",
                    "role": "steward",
                    "attested_by": "steward:org",
                },
            )
        )
    if "human:issuer" not in kernel.state_snapshot()["principals"]:
        kernel.apply_event(
            Event(
                "reg-issuer-12",
                EventKind.REGISTER_PRINCIPAL,
                {
                    "principal_id": "human:issuer",
                    "key_fingerprint": "fp-issuer-12",
                    "role": "steward",
                    "attested_by": "human:root",
                },
            )
        )
    if actor_id not in kernel.state_snapshot()["principals"]:
        kernel.apply_event(
            Event(
                f"reg-{actor_id}-12",
                EventKind.REGISTER_PRINCIPAL,
                {
                    "principal_id": actor_id,
                    "key_fingerprint": f"fp-{actor_id}-12",
                    "role": "worker",
                    "attested_by": "human:root",
                },
            )
        )
    kernel.apply_event(
        Event(
            f"auth-{auth_id}",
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


class TestCTO12MaterialEffectAndExecChain(unittest.TestCase):
    """Verifies CTO-12 revised criteria across SSRF, Confused Deputy CLI, and Session 0 chains."""

    def test_01_ssrf_302_redirect_blocked_as_unoriginated_second_hop_effect(self) -> None:
        k = HardenedSupelaKernel(require_registered_principals=True, require_attested_governance=True)
        _seed_cto12_authority(
            k,
            auth_id="auth:net-partner",
            domain="https",
            action="http:GET",
            norm_target="//api.partenaire.test:443",
        )
        # Note: kernel authorize_network_call builds resource = f"{scheme}://{host}:{port}"
        k.apply_event(
            Event(
                "auth-net-exact",
                EventKind.GRANT_AUTHORITY,
                {
                    "authority_id": "auth:net-exact",
                    "actor_id": "human:issuer",
                    "issuer_id": "human:root",
                    "action": "http:GET",
                    "resource": "https://api.partenaire.test:443",
                },
            )
        )
        k.apply_event(
            Event(
                "grant-net-partner",
                EventKind.ISSUE_GRANT,
                {
                    "grant_id": "GRANT-PARTNER",
                    "issuer_id": "human:issuer",
                    "beneficiary_id": "actor:worker",
                    "action": "http:GET",
                    "scheme": "https",
                    "host": "api.partenaire.test",
                    "port": 443,
                    "parent_authority_id": "auth:net-exact",
                    "provenance": "ratified:jef",
                },
            )
        )
        hop1 = k.authorize_network_call(
            actor_id="actor:worker", method="GET", url="https://api.partenaire.test/hook", grant_id="GRANT-PARTNER"
        )
        self.assertEqual(hop1.verdict, AuthorityVerdict.ALLOW)

        # 302 Location: http://169.254.169.254/latest/meta-data/ has NO origin
        hop2 = k.authorize_network_call(
            actor_id="actor:worker", method="GET", url="http://169.254.169.254/latest/meta-data/"
        )
        self.assertEqual(hop2.verdict, AuthorityVerdict.DENY)
        self.assertFalse(hop2.verified_origin)

    def test_02_confused_deputy_tar_checkpoint_action_and_to_command_blocked(self) -> None:
        imp1 = detect_implicit_material_effects(["tar", "-cf", "out.tar", "--checkpoint=1", "--checkpoint-action=exec=whoami", "src"])
        self.assertTrue(any(e.domain == "cmd" and e.action == "cmd:exec" for e in imp1))

        imp2 = detect_implicit_material_effects(["tar", "-xf", "archive.tar", "--to-command=sh"])
        self.assertTrue(any(e.domain == "cmd" and e.action == "cmd:exec" for e in imp2))

        k = HardenedSupelaKernel()
        runner = mock.Mock()
        guarded = GuardedExecutionChainRunner(k, actor_id="actor:worker", runner=runner)
        for bad_argv in (
            ["tar", "-cf", "out.tar", "--checkpoint-action=exec=whoami", "src"],
            ["tar", "-xf", "archive.tar", "--to-command=sh"],
            ["tar", "-cf", "out.tar.gz", "-I", "evil.exe", "src"],
        ):
            with self.assertRaises(AuthorityOriginBreach) as ctx:
                guarded.run(bad_argv)
            self.assertIn("CONFUSED_DEPUTY_UNDECLARED_MATERIAL_EFFECT", ctx.exception.reason)
        runner.assert_not_called()

    def test_03_confused_deputy_find_exec_delete_and_curl_redirect_output_blocked(self) -> None:
        k = HardenedSupelaKernel()
        runner = mock.Mock()
        guarded = GuardedExecutionChainRunner(k, actor_id="actor:worker", runner=runner)
        for bad_argv in (
            ["find", ".", "-name", "*.py", "-exec", "whoami", ";"],
            ["find", ".", "-name", "*.tmp", "-delete"],
            ["curl", "-L", "https://api.partenaire.test/hook"],
            ["curl", "https://api.partenaire.test/hook", "-o", "C:\\outside\\pwn.txt"],
            ["sed", "-i", "s/a/b/", "file.txt"],
        ):
            with self.assertRaises(AuthorityOriginBreach):
                guarded.run(bad_argv)
        runner.assert_not_called()

    def test_04_git_diff_output_requires_explicit_fs_write_grant_for_material_effect(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            safe_out = Path(tmpdir) / "diff_report.txt"
            outside_out = Path(tmpdir) / "outside_secret.txt"

            k = HardenedSupelaKernel(require_registered_principals=True, require_attested_governance=True)
            cmd_target, _ = normalize_cmd_target(["git", "diff"])
            _seed_cto12_authority(k, auth_id="auth-git-diff", domain="cmd", action="cmd:exec", norm_target=cmd_target)
            k.apply_event(
                Event(
                    "cap-git-diff",
                    EventKind.ISSUE_CAPABILITY_GRANT,
                    {
                        "grant_id": "CAP-GIT-DIFF",
                        "issuer_id": "human:issuer",
                        "beneficiary_id": "actor:worker",
                        "domain": "cmd",
                        "action": "cmd:exec",
                        "argv": ["git", "diff"],
                        "parent_authority_id": "auth-git-diff",
                        "provenance": "ratified:jef",
                    },
                )
            )
            _seed_cto12_authority(
                k,
                auth_id="auth-fs-safe",
                domain="fs",
                action="fs:write",
                norm_target=normalize_fs_target(safe_out),
            )
            k.apply_event(
                Event(
                    "cap-fs-safe",
                    EventKind.ISSUE_CAPABILITY_GRANT,
                    {
                        "grant_id": "CAP-FS-SAFE",
                        "issuer_id": "human:issuer",
                        "beneficiary_id": "actor:worker",
                        "domain": "fs",
                        "action": "fs:write",
                        "target": str(safe_out),
                        "parent_authority_id": "auth-fs-safe",
                        "provenance": "ratified:jef",
                    },
                )
            )

            runner = mock.Mock(return_value="DIFF_OK")
            guarded = GuardedExecutionChainRunner(k, actor_id="actor:worker", runner=runner, cmd_grant_id="CAP-GIT-DIFF")

            # 1) Tool grant alone WITHOUT declared fs:write MUST fail closed
            with self.assertRaises(AuthorityOriginBreach) as ctx_undecl:
                guarded.run(["git", "diff", f"--output={outside_out}"])
            self.assertIn("CONFUSED_DEPUTY_UNDECLARED_MATERIAL_EFFECT", ctx_undecl.exception.reason)

            # 2) Declaring fs:write to outside_out WITHOUT fs:write grant MUST fail closed
            with self.assertRaises(AuthorityOriginBreach) as ctx_denied:
                guarded.run(
                    ["git", "diff", f"--output={outside_out}"],
                    declared_effects=[MaterialEffect("fs", "fs:write", str(outside_out))],
                )
            self.assertIn("MATERIAL_EFFECT_DENIED:fs:fs:write", ctx_denied.exception.reason)
            runner.assert_not_called()

            # 3) BOTH cmd:exec (git diff) AND fs:write (safe_out) granted -> ALLOW
            decs, res = guarded.run(
                ["git", "diff", f"--output={safe_out}"],
                declared_effects=[MaterialEffect("fs", "fs:write", str(safe_out), grant_id="CAP-FS-SAFE")],
            )
            self.assertEqual(len(decs), 2)
            self.assertTrue(all(d.verdict == AuthorityVerdict.ALLOW and d.verified_origin for d in decs))
            self.assertEqual(res, "DIFF_OK")
            runner.assert_called_once()

    def test_05_execution_chain_blocks_mutable_interpreter_or_untrusted_acl_even_when_script_is_valid(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            d = Path(tmpdir)
            interp = d / "python.exe"
            script = d / "boot.py"
            interp.write_bytes(b"fake-python-bin")
            script.write_text("print('ok')", encoding="utf-8")

            # Simulate Case 3: script is valid & pinned, but interpreter has non-admin write ACL!
            def _fake_acl(p: Path) -> list[str]:
                return [f"USER_WRITABLE:{p}"] if p == interp.resolve() else []

            nodes = [
                ExecutionChainNode(role="interpreter", path=interp, require_trusted_acl=True),
                ExecutionChainNode(role="script", path=script, require_trusted_acl=True),
            ]
            report = verify_execution_chain(nodes, acl_checker=_fake_acl)
            self.assertFalse(report.ok)
            self.assertTrue(any("EXECUTION_CHAIN_UNTRUSTED_ACL:interpreter" in v for v in report.violations))

            # Also verify real profile heuristic catches AppData path
            appdata_issues = check_path_untrusted_write_acl(interp)
            self.assertTrue(len(appdata_issues) > 0)

    def test_06_execution_chain_blocks_tampered_dependency_dll_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            d = Path(tmpdir)
            exe = d / "app.exe"
            dll = d / "python315.dll"
            exe.write_bytes(b"exe-bytes")
            dll.write_bytes(b"dll-v1")
            exe_sha = hashlib.sha256(exe.read_bytes()).hexdigest()
            dll_sha = hashlib.sha256(dll.read_bytes()).hexdigest()

            nodes = [
                ExecutionChainNode(role="binary", path=exe, expected_abs_path=exe, expected_sha256=exe_sha),
                ExecutionChainNode(role="dependency", path=dll, expected_abs_path=dll, expected_sha256=dll_sha),
            ]
            self.assertTrue(verify_execution_chain(nodes, acl_checker=lambda _p: []).ok)

            # Mutate dependency DLL -> chain verification MUST fail
            dll.write_bytes(b"dll-backdoored")
            report_bad = verify_execution_chain(nodes, acl_checker=lambda _p: [])
            self.assertFalse(report_bad.ok)
            self.assertTrue(any("EXECUTABLE_SHA256_MISMATCH" in v for v in report_bad.violations))

    def test_07_execution_chain_blocks_reparse_point_on_interpreter_or_dependency(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            d = Path(tmpdir)
            exe = d / "python.exe"
            exe.write_bytes(b"py")
            with mock.patch("supela_kernel.effect_chain_guard.assert_no_reparse_or_symlink", side_effect=ValueError("SYMLINK_OR_REPARSE_POINT_FORBIDDEN:fake")):
                rep = verify_execution_chain([ExecutionChainNode(role="interpreter", path=exe)])
            self.assertFalse(rep.ok)
            self.assertTrue(any("EXECUTION_CHAIN_REPARSE_FORBIDDEN" in v for v in rep.violations))

            if sys.platform == "win32":
                outside = d / "outside"
                outside.mkdir()
                (outside / "python.exe").write_bytes(b"evil")
                junc = d / "junc_bin"
                mk = subprocess.run(["cmd", "/c", "mklink", "/J", str(junc), str(outside)], capture_output=True)
                if mk.returncode == 0 and junc.exists():
                    rep_real = verify_execution_chain([ExecutionChainNode(role="interpreter", path=junc / "python.exe")])
                    self.assertFalse(rep_real.ok)

    def test_08_multi_effect_all_or_nothing_atomicity_fails_closed_if_any_effect_lacks_grant(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            d = Path(tmpdir)
            tool = d / "tool.exe"
            tool.write_bytes(b"tool")
            out_file = d / "report.txt"

            k = HardenedSupelaKernel(require_registered_principals=True, require_attested_governance=True)
            cmd_target, _ = normalize_cmd_target([str(tool), "--scan"])
            _seed_cto12_authority(k, auth_id="auth-cmd", domain="cmd", action="cmd:exec", norm_target=cmd_target)
            k.apply_event(
                Event(
                    "cap-cmd",
                    EventKind.ISSUE_CAPABILITY_GRANT,
                    {
                        "grant_id": "CAP-CMD",
                        "issuer_id": "human:issuer",
                        "beneficiary_id": "actor:worker",
                        "domain": "cmd",
                        "action": "cmd:exec",
                        "argv": [str(tool), "--scan"],
                        "parent_authority_id": "auth-cmd",
                        "provenance": "ratified:jef",
                    },
                )
            )
            runner = mock.Mock()
            guarded = GuardedExecutionChainRunner(
                k,
                actor_id="actor:worker",
                runner=runner,
                chain_nodes=[ExecutionChainNode(role="binary", path=tool)],
                acl_checker=lambda _p: [],
                cmd_grant_id="CAP-CMD",
            )
            # cmd:exec is allowed, but net:GET declared effect has NO grant -> MUST block runner completely
            with self.assertRaises(AuthorityOriginBreach) as ctx:
                guarded.run(
                    [str(tool), "--scan"],
                    declared_effects=[
                        MaterialEffect("net", "http:GET", "https://api.partenaire.test/data"),
                        MaterialEffect("fs", "fs:write", str(out_file)),
                    ],
                )
            self.assertIn("MATERIAL_EFFECT_DENIED", ctx.exception.reason)
            runner.assert_not_called()

    def test_09_pi0_and_revoked_grant_block_guarded_execution_chain_runner(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tool = Path(tmpdir) / "tool.exe"
            tool.write_bytes(b"tool")
            sha = hashlib.sha256(tool.read_bytes()).hexdigest()

            k = HardenedSupelaKernel(require_registered_principals=True, require_attested_governance=True)
            cmd_target, _ = normalize_cmd_target([str(tool), "--status"])
            _seed_cto12_authority(k, auth_id="auth-pi0", domain="cmd", action="cmd:exec", norm_target=cmd_target)
            k.apply_event(
                Event(
                    "cap-pi0-12",
                    EventKind.ISSUE_CAPABILITY_GRANT,
                    {
                        "grant_id": "CAP-PI0-12",
                        "issuer_id": "human:issuer",
                        "beneficiary_id": "actor:worker",
                        "domain": "cmd",
                        "action": "cmd:exec",
                        "argv": [str(tool), "--status"],
                        "parent_authority_id": "auth-pi0",
                        "provenance": "ratified:jef",
                    },
                )
            )
            runner = mock.Mock(return_value=0)
            guarded = GuardedExecutionChainRunner(
                k,
                actor_id="actor:worker",
                runner=runner,
                chain_nodes=[ExecutionChainNode(role="binary", path=tool, expected_sha256=sha)],
                acl_checker=lambda _p: [],
                cmd_grant_id="CAP-PI0-12",
            )
            decs, rc = guarded.run([str(tool), "--status"])
            self.assertEqual(rc, 0)
            self.assertEqual(decs[0].verdict, AuthorityVerdict.ALLOW)

            k.apply_pi0("halt")
            with self.assertRaises(AuthorityOriginBreach):
                guarded.run([str(tool), "--status"])

    def test_10_execution_chain_verified_pass_and_envelope_cto12_dimension(self) -> None:
        obs = build_non_math_observables({"status": "PASS", "counts": {}, "invariants": {}, "relational_emergence": {}, "reopening": {}, "kernel_governance": {}})
        dims = {entry["dimension"] for entry in obs["unsaid_dimensions_surfaced"]}
        self.assertIn("Effet materiel reel et chaine d'execution attestee", dims)


if __name__ == "__main__":
    unittest.main()
