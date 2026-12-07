"""CTO-08: General Fail-Closed Execution Boundary (fs, cmd, git, policy) & Zero Invented Grants."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from supela_kernel import (
    AuthorityOriginBreach,
    AuthorityVerdict,
    Event,
    EventKind,
    GuardedCommandRunner,
    GuardedFileSystem,
    HardenedSupelaKernel,
    PersistenceTamperError,
    fs_target_within_scope,
    normalize_fs_target,
)


def _seed_cap_principals_and_parent(
    kernel: HardenedSupelaKernel,
    *,
    domain: str,
    action: str,
    norm_target: str,
    auth_id: str = "auth:cap-parent",
    actor_id: str = "actor:worker",
) -> None:
    if "human:root" not in kernel.state_snapshot()["principals"]:
        kernel.apply_event(
            Event(
                "reg-root",
                EventKind.REGISTER_PRINCIPAL,
                {
                    "principal_id": "human:root",
                    "key_fingerprint": "fp-root",
                    "role": "steward",
                    "attested_by": "steward:org",
                },
            )
        )
    if "human:issuer" not in kernel.state_snapshot()["principals"]:
        kernel.apply_event(
            Event(
                "reg-issuer",
                EventKind.REGISTER_PRINCIPAL,
                {
                    "principal_id": "human:issuer",
                    "key_fingerprint": "fp-issuer",
                    "role": "steward",
                    "attested_by": "human:root",
                },
            )
        )
    if actor_id not in kernel.state_snapshot()["principals"]:
        kernel.apply_event(
            Event(
                f"reg-{actor_id}",
                EventKind.REGISTER_PRINCIPAL,
                {
                    "principal_id": actor_id,
                    "key_fingerprint": f"fp-{actor_id}",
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


class TestCTO08GeneralExecutionBoundary(unittest.TestCase):
    """Verifies CTO-08: fs, cmd, git, and policy fail-closed boundaries."""

    def test_01_fs_write_requires_verifiable_grant_and_never_calls_writer_on_denial(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "safe.txt"
            k = HardenedSupelaKernel(require_registered_principals=True, require_attested_governance=True)
            writer = mock.Mock()
            gfs = GuardedFileSystem(k, actor_id="actor:worker", writer=writer)

            with self.assertRaises(AuthorityOriginBreach):
                gfs.write_text(target, "unauthorized")
            writer.assert_not_called()

            norm = normalize_fs_target(target)
            _seed_cap_principals_and_parent(k, domain="fs", action="fs:write", norm_target=norm)
            k.apply_event(
                Event(
                    "cap-1",
                    EventKind.ISSUE_CAPABILITY_GRANT,
                    {
                        "grant_id": "CAP-FS-1",
                        "issuer_id": "human:issuer",
                        "beneficiary_id": "actor:worker",
                        "domain": "fs",
                        "action": "fs:write",
                        "target": str(target),
                        "parent_authority_id": "auth:cap-parent",
                        "provenance": "ratified:jef",
                    },
                )
            )
            dec = gfs.write_text(target, "authorized")
            self.assertEqual(dec.verdict, AuthorityVerdict.ALLOW)
            self.assertEqual(dec.source_ref, "CAP-FS-1")
            writer.assert_called_once()

    def test_02_fs_blocks_path_traversal_and_prefix_confusion(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            safe_dir = base / "safe"
            evil_prefix_dir = base / "safe_evil"
            self.assertFalse(fs_target_within_scope(evil_prefix_dir / "x.txt", safe_dir, allow_subpaths=True))
            self.assertFalse(fs_target_within_scope(safe_dir / ".." / "escape.txt", safe_dir, allow_subpaths=True))

            k = HardenedSupelaKernel(require_registered_principals=True, require_attested_governance=True)
            _seed_cap_principals_and_parent(k, domain="fs", action="fs:write", norm_target=normalize_fs_target(safe_dir))
            k.apply_event(
                Event(
                    "cap-dir",
                    EventKind.ISSUE_CAPABILITY_GRANT,
                    {
                        "grant_id": "CAP-DIR",
                        "issuer_id": "human:issuer",
                        "beneficiary_id": "actor:worker",
                        "domain": "fs",
                        "action": "fs:write",
                        "target": str(safe_dir),
                        "allow_subpaths": True,
                        "parent_authority_id": "auth:cap-parent",
                        "provenance": "ratified:jef",
                    },
                )
            )
            writer = mock.Mock()
            gfs = GuardedFileSystem(k, actor_id="actor:worker", writer=writer)
            for bad_path in (evil_prefix_dir / "pwn.txt", safe_dir / ".." / "escape.txt", "safe.txt\x00evil"):
                with self.assertRaises(AuthorityOriginBreach):
                    gfs.write_text(bad_path, "nope")
            writer.assert_not_called()

    def test_03_fs_subpath_grant_allows_nested_file_but_blocks_delete_action(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            safe_dir = Path(tmpdir) / "workspace"
            nested = safe_dir / "sub" / "notes.md"
            k = HardenedSupelaKernel(require_registered_principals=True, require_attested_governance=True)
            _seed_cap_principals_and_parent(k, domain="fs", action="fs:write", norm_target=normalize_fs_target(safe_dir))
            k.apply_event(
                Event(
                    "cap-sub",
                    EventKind.ISSUE_CAPABILITY_GRANT,
                    {
                        "grant_id": "CAP-SUB",
                        "issuer_id": "human:issuer",
                        "beneficiary_id": "actor:worker",
                        "domain": "fs",
                        "action": "fs:write",
                        "target": str(safe_dir),
                        "allow_subpaths": True,
                        "parent_authority_id": "auth:cap-parent",
                        "provenance": "ratified:jef",
                    },
                )
            )
            writer = mock.Mock()
            deleter = mock.Mock()
            gfs = GuardedFileSystem(k, actor_id="actor:worker", writer=writer, deleter=deleter)
            dec = gfs.write_text(nested, "ok")
            self.assertEqual(dec.verdict, AuthorityVerdict.ALLOW)
            writer.assert_called_once()

            with self.assertRaises(AuthorityOriginBreach):
                gfs.delete_file(nested)
            deleter.assert_not_called()

    def test_04_cmd_exec_exact_command_allowed_and_runner_never_called_on_denial(self) -> None:
        k = HardenedSupelaKernel(require_registered_principals=True, require_attested_governance=True)
        runner = mock.Mock(return_value=0)
        gcmd = GuardedCommandRunner(k, actor_id="actor:worker", runner=runner)

        with self.assertRaises(AuthorityOriginBreach):
            gcmd.run(["git", "status"])
        runner.assert_not_called()

        _seed_cap_principals_and_parent(k, domain="cmd", action="cmd:exec", norm_target="git status")
        k.apply_event(
            Event(
                "cap-cmd",
                EventKind.ISSUE_CAPABILITY_GRANT,
                {
                    "grant_id": "CAP-CMD-GIT-STATUS",
                    "issuer_id": "human:issuer",
                    "beneficiary_id": "actor:worker",
                    "domain": "cmd",
                    "action": "cmd:exec",
                    "argv": ["git", "status"],
                    "parent_authority_id": "auth:cap-parent",
                    "provenance": "ratified:jef",
                },
            )
        )
        dec, rc = gcmd.run(["git", "status"])
        self.assertEqual(dec.verdict, AuthorityVerdict.ALLOW)
        self.assertEqual(rc, 0)
        runner.assert_called_once_with(("git", "status"))

    def test_05_cmd_exec_blocks_shell_injection_metacharacters_and_arg_tampering(self) -> None:
        k = HardenedSupelaKernel(require_registered_principals=True, require_attested_governance=True)
        _seed_cap_principals_and_parent(k, domain="cmd", action="cmd:exec", norm_target="git status")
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
                    "argv": ["git", "status"],
                    "parent_authority_id": "auth:cap-parent",
                    "provenance": "ratified:jef",
                },
            )
        )
        runner = mock.Mock()
        gcmd = GuardedCommandRunner(k, actor_id="actor:worker", runner=runner)
        for bad_argv in (
            ["git", "status; rm -rf /"],
            ["git", "status && whoami"],
            ["git", "status|cat"],
            ["git", "push"],
            "git status",
            [],
        ):
            with self.assertRaises(AuthorityOriginBreach):
                gcmd.run(bad_argv)  # type: ignore[arg-type]
        runner.assert_not_called()

    def test_06_issue_capability_grant_requires_parent_authority_and_blocks_ai_issuer(self) -> None:
        k = HardenedSupelaKernel(require_registered_principals=True, require_attested_governance=True)
        _seed_cap_principals_and_parent(k, domain="git", action="git:push", norm_target="origin/main")
        k.apply_event(
            Event("reg-ai", EventKind.REGISTER_PRINCIPAL, {"principal_id": "ai:mgr", "key_fingerprint": "fp-ai", "role": "ai"})
        )

        # Missing parent authority
        with self.assertRaises(ValueError):
            k.apply_event(
                Event(
                    "bad-par",
                    EventKind.ISSUE_CAPABILITY_GRANT,
                    {
                        "grant_id": "CAP-BAD-PAR",
                        "issuer_id": "human:issuer",
                        "beneficiary_id": "actor:worker",
                        "domain": "git",
                        "action": "git:push",
                        "target": "origin/main",
                        "parent_authority_id": "auth:missing",
                        "provenance": "ratified:jef",
                    },
                )
            )

        # AI issuer blocked
        with self.assertRaises(ValueError):
            k.apply_event(
                Event(
                    "bad-ai",
                    EventKind.ISSUE_CAPABILITY_GRANT,
                    {
                        "grant_id": "CAP-BAD-AI",
                        "issuer_id": "ai:mgr",
                        "beneficiary_id": "actor:worker",
                        "domain": "git",
                        "action": "git:push",
                        "target": "origin/main",
                        "parent_authority_id": "auth:cap-parent",
                        "provenance": "ratified:jef",
                    },
                )
            )

    def test_07_capability_grant_revocation_ttl_and_clock_rollback(self) -> None:
        now = [100.0]
        k = HardenedSupelaKernel(clock=lambda: now[0])
        _seed_cap_principals_and_parent(k, domain="policy", action="policy:update", norm_target="prod:gate")
        k.apply_event(
            Event(
                "cap-pol",
                EventKind.ISSUE_CAPABILITY_GRANT,
                {
                    "grant_id": "CAP-POL",
                    "issuer_id": "human:issuer",
                    "beneficiary_id": "actor:worker",
                    "domain": "policy",
                    "action": "policy:update",
                    "target": "prod:gate",
                    "parent_authority_id": "auth:cap-parent",
                    "provenance": "ratified:jef",
                    "expires_at": 150.0,
                },
            )
        )
        self.assertEqual(
            k.authorize_capability_call(
                actor_id="actor:worker", domain="policy", action="policy:update", target="prod:gate"
            ).verdict,
            AuthorityVerdict.ALLOW,
        )

        now[0] = 90.0
        dec_rb = k.authorize_capability_call(
            actor_id="actor:worker", domain="policy", action="policy:update", target="prod:gate"
        )
        self.assertEqual(dec_rb.verdict, AuthorityVerdict.DENY)
        self.assertIn("CLOCK_ROLLBACK_ANOMALY", dec_rb.reason)

        now[0] = 151.0
        dec_exp = k.authorize_capability_call(
            actor_id="actor:worker", domain="policy", action="policy:update", target="prod:gate"
        )
        self.assertEqual(dec_exp.verdict, AuthorityVerdict.DENY)
        self.assertIn("GRANT_EXPIRED", dec_exp.reason)

        now[0] = 110.0
        k.apply_event(Event("rev-cap", EventKind.REVOKE_CAPABILITY_GRANT, {"grant_id": "CAP-POL"}))
        dec_rev = k.authorize_capability_call(
            actor_id="actor:worker", domain="policy", action="policy:update", target="prod:gate"
        )
        self.assertEqual(dec_rev.verdict, AuthorityVerdict.DENY)
        self.assertIn("GRANT_REVOKED", dec_rev.reason)

    def test_08_pi0_invalidates_capability_grants_and_blocks_issuance(self) -> None:
        k = HardenedSupelaKernel()
        _seed_cap_principals_and_parent(k, domain="git", action="git:push", norm_target="origin/main")
        k.apply_event(
            Event(
                "cap-git",
                EventKind.ISSUE_CAPABILITY_GRANT,
                {
                    "grant_id": "CAP-GIT",
                    "issuer_id": "human:issuer",
                    "beneficiary_id": "actor:worker",
                    "domain": "git",
                    "action": "git:push",
                    "target": "origin/main",
                    "parent_authority_id": "auth:cap-parent",
                    "provenance": "ratified:jef",
                },
            )
        )
        k.apply_pi0("full_stop")
        dec = k.authorize_capability_call(
            actor_id="actor:worker", domain="git", action="git:push", target="origin/main"
        )
        self.assertEqual(dec.verdict, AuthorityVerdict.DENY)
        self.assertEqual(dec.reason, "PI0_SUSPENDED")

        with self.assertRaises(ValueError):
            k.apply_event(
                Event(
                    "cap-pi0",
                    EventKind.ISSUE_CAPABILITY_GRANT,
                    {
                        "grant_id": "CAP-PI0",
                        "issuer_id": "human:issuer",
                        "beneficiary_id": "actor:worker",
                        "domain": "git",
                        "action": "git:push",
                        "target": "origin/main",
                        "parent_authority_id": "auth:cap-parent",
                        "provenance": "ratified:jef",
                    },
                )
            )

    def test_09_reflexive_rule_and_sqlite_wal_tamper_detection_for_capability_grants(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "kernel_cto08.db"
            k1 = HardenedSupelaKernel(storage_path=db_path, require_registered_principals=True, require_attested_governance=True)
            _seed_cap_principals_and_parent(k1, domain="git", action="git:push", norm_target="origin/main")
            k1.apply_event(
                Event(
                    "cap-git",
                    EventKind.ISSUE_CAPABILITY_GRANT,
                    {
                        "grant_id": "CAP-PERSIST",
                        "issuer_id": "human:issuer",
                        "beneficiary_id": "actor:worker",
                        "domain": "git",
                        "action": "git:push",
                        "target": "origin/main",
                        "parent_authority_id": "auth:cap-parent",
                        "provenance": "ratified:jef",
                    },
                )
            )
            expected_hash = k1.state_hash()
            k1.close()

            k2 = HardenedSupelaKernel(storage_path=db_path, require_registered_principals=True, require_attested_governance=True)
            self.assertEqual(k2.state_hash(), expected_hash)
            self.assertEqual(
                k2.authorize_capability_call(
                    actor_id="actor:worker", domain="git", action="git:push", target="origin/main"
                ).verdict,
                AuthorityVerdict.ALLOW,
            )
            k2.apply_event(
                Event("susp", EventKind.SUSPEND_RULE, {"rule_id": "rule:capability_not_permission", "reason": "meta"})
            )
            dec_susp = k2.authorize_capability_call(
                actor_id="actor:worker", domain="git", action="git:push", target="origin/main"
            )
            self.assertEqual(dec_susp.verdict, AuthorityVerdict.DENY)
            self.assertIn("REQUIRED_RULE_SUSPENDED:rule:capability_not_permission", dec_susp.reason)
            k2.close()

            conn = sqlite3.connect(str(db_path))
            try:
                raw_json = conn.execute("SELECT payload_json FROM snapshot WHERE id = 1").fetchone()[0]
                payload = json.loads(raw_json)
                payload["capability_grants"]["CAP-PERSIST"]["target"] = "origin/force-all"
                conn.execute(
                    "UPDATE snapshot SET payload_json = ? WHERE id = 1",
                    (json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")),),
                )
                conn.commit()
            finally:
                conn.close()

            with self.assertRaises(PersistenceTamperError):
                HardenedSupelaKernel(storage_path=db_path, require_registered_principals=True, require_attested_governance=True)

    def test_10_git_and_policy_domains_fail_closed_without_verified_grant(self) -> None:
        k = HardenedSupelaKernel()
        for dom, act, tgt in (("git", "git:push", "origin/main"), ("policy", "policy:update", "prod:rules")):
            dec = k.authorize_capability_call(actor_id="actor:anon", domain=dom, action=act, target=tgt)
            self.assertEqual(dec.verdict, AuthorityVerdict.DENY)
            self.assertFalse(dec.verified_origin)
        dec_bad_dom = k.authorize_capability_call(actor_id="actor:anon", domain="unknown_dom", action="x", target="y")
        self.assertEqual(dec_bad_dom.verdict, AuthorityVerdict.DENY)
        self.assertIn("UNSUPPORTED_CAPABILITY_DOMAIN", dec_bad_dom.reason)


if __name__ == "__main__":
    unittest.main()
