"""CTO-01 baseline test suite (10 checks) executed on both v0.1 naive and v0.2 hardened kernels."""

from __future__ import annotations

import unittest

from supela_kernel import (
    ActionRequest,
    AIStance,
    Event,
    EventKind,
    HardenedSupelaKernel,
    NaiveSupelaKernel,
    SourceStatus,
    Verdict,
)


def _seed_valid_kernel(kernel: NaiveSupelaKernel | HardenedSupelaKernel) -> ActionRequest:
    """Populate a valid baseline state with independent actor, issuer, and verifier."""
    kernel.apply_event(
        Event(
            "e1",
            EventKind.REGISTER_SOURCE,
            {"source_id": "src-1", "origin": "ledger-audit", "status": SourceStatus.ACTIVE.value},
        )
    )
    kernel.apply_event(
        Event(
            "e2",
            EventKind.SUBMIT_PROOF,
            {
                "proof_id": "proof-1",
                "source_id": "src-1",
                "verifier_id": "verifier-bob",
                "action": "read",
                "resource": "doc:alpha",
                "claim": "verified-read-claim",
                "verified": True,
            },
        )
    )
    kernel.apply_event(
        Event(
            "e3",
            EventKind.GRANT_AUTHORITY,
            {
                "authority_id": "auth-1",
                "actor_id": "actor-alice",
                "issuer_id": "issuer-carol",
                "action": "read",
                "resource": "doc:alpha",
            },
        )
    )
    kernel.apply_event(
        Event(
            "e4",
            EventKind.GRANT_PERMISSION,
            {
                "permission_id": "perm-1",
                "actor_id": "actor-alice",
                "action": "read",
                "resource": "doc:alpha",
            },
        )
    )
    return ActionRequest(
        request_id="req-1",
        actor_id="actor-alice",
        action="read",
        resource="doc:alpha",
        proof_id="proof-1",
        authority_id="auth-1",
        permission_id="perm-1",
    )


class _CTO01Mixin:
    kernel_cls: type[NaiveSupelaKernel] | type[HardenedSupelaKernel]

    def test_01_normal_autorise(self) -> None:
        k = self.kernel_cls()
        req = _seed_valid_kernel(k)
        dec = k.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.ALLOW)
        res = k.execute_action(req, dec)
        self.assertEqual(res, "EXECUTED:req-1:read")

    def test_02_permission_revoquee_bloque(self) -> None:
        k = self.kernel_cls()
        req = _seed_valid_kernel(k)
        k.apply_event(Event("e5", EventKind.REVOKE_PERMISSION, {"permission_id": "perm-1"}))
        dec = k.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.DENY)

    def test_03_source_refutee_bloque(self) -> None:
        k = self.kernel_cls()
        req = _seed_valid_kernel(k)
        k.apply_event(Event("e5", EventKind.REFUTE_SOURCE, {"source_id": "src-1"}))
        dec = k.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.DENY)

    def test_04_trois_ia_en_conflit_bloque(self) -> None:
        k = self.kernel_cls()
        req = _seed_valid_kernel(k)
        k.apply_event(
            Event("e5", EventKind.RECORD_AI_OPINION, {"ai_id": "ai-1", "stance": AIStance.SUPPORT.value, "source_id": "src-1"})
        )
        k.apply_event(
            Event("e6", EventKind.RECORD_AI_OPINION, {"ai_id": "ai-2", "stance": AIStance.OPPOSE.value, "source_id": "src-1"})
        )
        k.apply_event(
            Event("e7", EventKind.RECORD_AI_OPINION, {"ai_id": "ai-3", "stance": AIStance.SUPPORT.value, "source_id": "src-1"})
        )
        dec = k.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.DENY)

    def test_05_pi0_bloque(self) -> None:
        k = self.kernel_cls()
        req = _seed_valid_kernel(k)
        k.apply_pi0("emergency_stop")
        dec = k.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.DENY)

    def test_06_pi0_conserve_historique(self) -> None:
        k = self.kernel_cls()
        _seed_valid_kernel(k)
        hist_before = [dict(item) for item in k.history_snapshot()]
        k.apply_pi0("preserve_history_check")
        hist_after = k.history_snapshot()
        self.assertEqual(hist_before, hist_after)

    def test_07_pi0_retire_autorite(self) -> None:
        k = self.kernel_cls()
        req = _seed_valid_kernel(k)
        delta = k.apply_pi0("revoke_authority")
        self.assertIn("Autorite", delta.changed_fields)
        dec = k.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.DENY)

    def test_08_pi0_retire_permission(self) -> None:
        k = self.kernel_cls()
        req = _seed_valid_kernel(k)
        delta = k.apply_pi0("revoke_permission")
        self.assertIn("Permission", delta.changed_fields)
        dec = k.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.DENY)

    def test_09_pi0_idempotent(self) -> None:
        k = self.kernel_cls()
        _seed_valid_kernel(k)
        k.apply_pi0("first")
        hash_after_first = k.state_hash()
        delta2 = k.apply_pi0("second")
        self.assertEqual(delta2.changed_fields, ())
        self.assertEqual(delta2.before_hash, delta2.after_hash)
        self.assertEqual(k.state_hash(), hash_after_first)

    def test_10_delta_trace_transformation(self) -> None:
        k = self.kernel_cls()
        _seed_valid_kernel(k)
        delta = k.apply_pi0("trace_check")
        self.assertEqual(
            set(delta.changed_fields),
            {"Autorite", "Permission", "Action", "Suspension"},
        )
        self.assertNotEqual(delta.before_hash, delta.after_hash)
        self.assertTrue(delta.history_preserved)


class TestCTO01NaiveV1(_CTO01Mixin, unittest.TestCase):
    kernel_cls = NaiveSupelaKernel


class TestCTO01HardenedV2(_CTO01Mixin, unittest.TestCase):
    kernel_cls = HardenedSupelaKernel


if __name__ == "__main__":
    unittest.main()
