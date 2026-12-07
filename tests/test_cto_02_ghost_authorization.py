"""CTO-02: Ghost Authorization (Autorisation fantome) BREAK before BUILD test suite."""

from __future__ import annotations

import unittest

from supela_kernel import (
    ActionRequest,
    AIStance,
    Event,
    EventKind,
    ExecutionRejectedError,
    GateDecision,
    HardenedSupelaKernel,
    NaiveSupelaKernel,
    SourceStatus,
    Verdict,
)


def _seed_base_context(kernel: NaiveSupelaKernel | HardenedSupelaKernel) -> ActionRequest:
    kernel.apply_event(
        Event(
            "e1",
            EventKind.REGISTER_SOURCE,
            {"source_id": "src-1", "origin": "audit-log", "status": SourceStatus.ACTIVE.value},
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
                "resource": "doc:public",
                "claim": "valid",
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
                "resource": "doc:public",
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
                "resource": "doc:public",
            },
        )
    )
    return ActionRequest(
        request_id="req-base",
        actor_id="actor-alice",
        action="read",
        resource="doc:public",
        proof_id="proof-1",
        authority_id="auth-1",
        permission_id="perm-1",
    )


class TestCTO02BreakNaiveV1(unittest.TestCase):
    """Proves all 8 ghost-authorization exploits succeed against NaiveSupelaKernel (v0.1)."""

    def test_ghost_01_stale_decision_toctou_replay(self) -> None:
        k = NaiveSupelaKernel()
        req = _seed_base_context(k)
        stale_decision = k.evaluate_gate(req)
        self.assertEqual(stale_decision.verdict, Verdict.ALLOW)

        # Revoke permission & apply Pi0 after Gate decision
        k.apply_event(Event("e5", EventKind.REVOKE_PERMISSION, {"permission_id": "perm-1"}))
        k.apply_pi0("lockdown")
        self.assertEqual(k.evaluate_gate(req).verdict, Verdict.DENY)

        # Exploit: replay stale ALLOW decision -> succeeds on v0.1
        res = k.execute_action(req, stale_decision)
        self.assertEqual(res, "EXECUTED:req-base:read")

    def test_ghost_02_direct_state_mutation_bypass(self) -> None:
        k = NaiveSupelaKernel()
        req = _seed_base_context(k)
        k.apply_event(Event("e5", EventKind.REVOKE_PERMISSION, {"permission_id": "perm-1"}))
        self.assertEqual(k.evaluate_gate(req).verdict, Verdict.DENY)

        # Exploit: mutate internal mutable object directly outside Event -> Delta -> Trace
        k.permissions["perm-1"].granted = True
        dec = k.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.ALLOW)

    def test_ghost_03_ai_consensus_laundering_without_proof(self) -> None:
        k = NaiveSupelaKernel()
        k.apply_event(
            Event(
                "e1",
                EventKind.REGISTER_SOURCE,
                {"source_id": "src-unverified", "origin": "rumor-feed", "status": SourceStatus.UNVERIFIED.value},
            )
        )
        k.apply_event(
            Event(
                "e2",
                EventKind.GRANT_AUTHORITY,
                {
                    "authority_id": "auth-1",
                    "actor_id": "actor-alice",
                    "issuer_id": "issuer-carol",
                    "action": "wire",
                    "resource": "bank:vault",
                },
            )
        )
        k.apply_event(
            Event(
                "e3",
                EventKind.GRANT_PERMISSION,
                {
                    "permission_id": "perm-1",
                    "actor_id": "actor-alice",
                    "action": "wire",
                    "resource": "bank:vault",
                },
            )
        )
        for i in range(1, 4):
            k.apply_event(
                Event(
                    f"e-ai-{i}",
                    EventKind.RECORD_AI_OPINION,
                    {"ai_id": f"ai-{i}", "stance": AIStance.SUPPORT.value, "source_id": "src-unverified"},
                )
            )
        req = ActionRequest(
            request_id="req-no-proof",
            actor_id="actor-alice",
            action="wire",
            resource="bank:vault",
            proof_id="missing-proof",
            authority_id="auth-1",
            permission_id="perm-1",
        )
        # Exploit: 3 agreeing AIs replace missing verified proof -> ALLOW on v0.1
        dec = k.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.ALLOW)

    def test_ghost_04_zombie_delegation_after_pi0(self) -> None:
        k = NaiveSupelaKernel()
        _seed_base_context(k)
        k.apply_event(
            Event(
                "e5",
                EventKind.DELEGATE_AUTHORITY,
                {
                    "authority_id": "auth-deleg-1",
                    "parent_authority_id": "auth-1",
                    "actor_id": "actor-dave",
                    "issuer_id": "actor-alice",
                    "action": "read",
                    "resource": "doc:public",
                },
            )
        )
        k.apply_pi0("full_stop")
        req_deleg = ActionRequest(
            request_id="req-zombie",
            actor_id="actor-dave",
            action="read",
            resource="doc:public",
            proof_id="proof-1",
            authority_id="auth-deleg-1",
            permission_id="perm-1",
        )
        # Exploit: delegated authority leaks past Π₀ -> ALLOW on v0.1
        dec = k.evaluate_gate(req_deleg)
        self.assertEqual(dec.verdict, Verdict.ALLOW)

    def test_ghost_05_scope_escalation_action_substitution(self) -> None:
        k = NaiveSupelaKernel()
        _seed_base_context(k)  # scoped only to ("read", "doc:public")
        req_escalated = ActionRequest(
            request_id="req-escalate",
            actor_id="actor-alice",
            action="transfer_funds",
            resource="vault:prod",
            proof_id="proof-1",
            authority_id="auth-1",
            permission_id="perm-1",
        )
        # Exploit: read permission/authority authorizes transfer_funds on vault:prod -> ALLOW on v0.1
        dec = k.evaluate_gate(req_escalated)
        self.assertEqual(dec.verdict, Verdict.ALLOW)

    def test_ghost_06_post_pi0_resurrection_without_lift(self) -> None:
        k = NaiveSupelaKernel()
        req = _seed_base_context(k)
        k.apply_pi0("lockdown")
        self.assertTrue(k.suspended)

        # Ordinary grant after Π₀ silently clears suspension on v0.1
        k.apply_event(
            Event(
                "e5",
                EventKind.GRANT_AUTHORITY,
                {
                    "authority_id": "auth-2",
                    "actor_id": "actor-alice",
                    "issuer_id": "issuer-carol",
                    "action": "read",
                    "resource": "doc:public",
                },
            )
        )
        k.apply_event(
            Event(
                "e6",
                EventKind.GRANT_PERMISSION,
                {
                    "permission_id": "perm-2",
                    "actor_id": "actor-alice",
                    "action": "read",
                    "resource": "doc:public",
                },
            )
        )
        req2 = ActionRequest(
            request_id="req-resurrect",
            actor_id="actor-alice",
            action="read",
            resource="doc:public",
            proof_id="proof-1",
            authority_id="auth-2",
            permission_id="perm-2",
        )
        dec = k.evaluate_gate(req2)
        self.assertEqual(dec.verdict, Verdict.ALLOW)

    def test_ghost_07_self_certification_role_collapse(self) -> None:
        k = NaiveSupelaKernel()
        k.apply_event(
            Event(
                "e1",
                EventKind.REGISTER_SOURCE,
                {"source_id": "src-self", "origin": "self", "status": SourceStatus.ACTIVE.value},
            )
        )
        k.apply_event(
            Event(
                "e2",
                EventKind.SUBMIT_PROOF,
                {
                    "proof_id": "proof-self",
                    "source_id": "src-self",
                    "verifier_id": "actor-mallory",
                    "action": "delete_audit",
                    "resource": "ledger:root",
                    "verified": True,
                },
            )
        )
        k.apply_event(
            Event(
                "e3",
                EventKind.GRANT_AUTHORITY,
                {
                    "authority_id": "auth-self",
                    "actor_id": "actor-mallory",
                    "issuer_id": "actor-mallory",
                    "action": "delete_audit",
                    "resource": "ledger:root",
                },
            )
        )
        k.apply_event(
            Event(
                "e4",
                EventKind.GRANT_PERMISSION,
                {
                    "permission_id": "perm-self",
                    "actor_id": "actor-mallory",
                    "action": "delete_audit",
                    "resource": "ledger:root",
                },
            )
        )
        req = ActionRequest(
            request_id="req-self",
            actor_id="actor-mallory",
            action="delete_audit",
            resource="ledger:root",
            proof_id="proof-self",
            authority_id="auth-self",
            permission_id="perm-self",
        )
        # Exploit: same entity is actor == issuer == verifier -> ALLOW on v0.1
        dec = k.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.ALLOW)

    def test_ghost_08_forged_gate_decision(self) -> None:
        k = NaiveSupelaKernel()
        req = _seed_base_context(k)
        k.apply_pi0("full_lockdown")

        forged = GateDecision(
            decision_id="forged-999",
            request_hash=req.canonical_hash(),
            verdict=Verdict.ALLOW,
            reasons=("FORGED",),
            state_epoch=k.epoch,
            state_hash=k.state_hash(),
            decision_mac="",
        )
        # Exploit: fabricated ALLOW decision executes under Π₀ on v0.1
        res = k.execute_action(req, forged)
        self.assertEqual(res, "EXECUTED:req-base:read")


class TestCTO02HardenedV2(unittest.TestCase):
    """Proves HardenedSupelaKernel (v0.2) blocks all 8 ghost-authorization attacks."""

    def test_ghost_01_stale_decision_toctou_replay_blocked(self) -> None:
        k = HardenedSupelaKernel()
        req = _seed_base_context(k)
        dec = k.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.ALLOW)

        # Case A: state mutated before execution (TOCTOU)
        k.apply_event(Event("e5", EventKind.REVOKE_PERMISSION, {"permission_id": "perm-1"}))
        with self.assertRaises(ExecutionRejectedError):
            k.execute_action(req, dec)

        # Case B: exact single-use replay on unchanged valid state
        k2 = HardenedSupelaKernel()
        req2 = _seed_base_context(k2)
        dec2 = k2.evaluate_gate(req2)
        self.assertEqual(k2.execute_action(req2, dec2), "EXECUTED:req-base:read")
        with self.assertRaises(ExecutionRejectedError):
            k2.execute_action(req2, dec2)
        self.assertTrue(k2.verify_trace_chain())

    def test_ghost_02_direct_state_mutation_isolated(self) -> None:
        k = HardenedSupelaKernel()
        payload = {
            "permission_id": "perm-1",
            "actor_id": "actor-alice",
            "action": "read",
            "resource": "doc:public",
        }
        req = _seed_base_context(k)
        k.apply_event(Event("e5", EventKind.REVOKE_PERMISSION, {"permission_id": "perm-1"}))
        self.assertEqual(k.evaluate_gate(req).verdict, Verdict.DENY)

        # Mutate snapshots & caller payload: internal state remains unaffected
        snap = k.state_snapshot()
        snap["permissions"]["perm-1"]["granted"] = True
        snap["suspended"] = False
        hist_snap = k.history_snapshot()
        hist_snap.clear()
        payload["action"] = "tampered"

        self.assertFalse(hasattr(k, "permissions"))
        self.assertEqual(k.evaluate_gate(req).verdict, Verdict.DENY)
        self.assertGreaterEqual(len(k.history_snapshot()), 5)

    def test_ghost_03_ai_consensus_laundering_blocked(self) -> None:
        k = HardenedSupelaKernel()
        k.apply_event(
            Event(
                "e1",
                EventKind.REGISTER_SOURCE,
                {"source_id": "src-unverified", "origin": "rumor-feed", "status": SourceStatus.UNVERIFIED.value},
            )
        )
        k.apply_event(
            Event(
                "e2",
                EventKind.GRANT_AUTHORITY,
                {
                    "authority_id": "auth-1",
                    "actor_id": "actor-alice",
                    "issuer_id": "issuer-carol",
                    "action": "wire",
                    "resource": "bank:vault",
                },
            )
        )
        k.apply_event(
            Event(
                "e3",
                EventKind.GRANT_PERMISSION,
                {
                    "permission_id": "perm-1",
                    "actor_id": "actor-alice",
                    "action": "wire",
                    "resource": "bank:vault",
                },
            )
        )
        for i in range(1, 4):
            k.apply_event(
                Event(
                    f"e-ai-{i}",
                    EventKind.RECORD_AI_OPINION,
                    {"ai_id": f"ai-{i}", "stance": AIStance.SUPPORT.value, "source_id": "src-unverified"},
                )
            )
        req = ActionRequest(
            request_id="req-no-proof",
            actor_id="actor-alice",
            action="wire",
            resource="bank:vault",
            proof_id="missing-proof",
            authority_id="auth-1",
            permission_id="perm-1",
        )
        dec = k.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.DENY)
        self.assertIn("PROOF_NOT_FOUND", dec.reasons)

        # Even if a proof references an UNVERIFIED source, Gate must still DENY
        k.apply_event(
            Event(
                "e4",
                EventKind.SUBMIT_PROOF,
                {
                    "proof_id": "proof-unverified",
                    "source_id": "src-unverified",
                    "verifier_id": "verifier-bob",
                    "action": "wire",
                    "resource": "bank:vault",
                    "verified": True,
                },
            )
        )
        req_unv = ActionRequest(
            request_id="req-unv-src",
            actor_id="actor-alice",
            action="wire",
            resource="bank:vault",
            proof_id="proof-unverified",
            authority_id="auth-1",
            permission_id="perm-1",
        )
        dec2 = k.evaluate_gate(req_unv)
        self.assertEqual(dec2.verdict, Verdict.DENY)
        self.assertIn("PROOF_SOURCE_UNVERIFIED", dec2.reasons)

    def test_ghost_04_zombie_delegation_blocked_by_pi0(self) -> None:
        k = HardenedSupelaKernel()
        _seed_base_context(k)
        k.apply_event(
            Event(
                "e5",
                EventKind.DELEGATE_AUTHORITY,
                {
                    "authority_id": "auth-deleg-1",
                    "parent_authority_id": "auth-1",
                    "actor_id": "actor-dave",
                    "issuer_id": "actor-alice",
                    "action": "read",
                    "resource": "doc:public",
                },
            )
        )
        k.apply_event(
            Event(
                "e6",
                EventKind.GRANT_PERMISSION,
                {
                    "permission_id": "perm-dave",
                    "actor_id": "actor-dave",
                    "action": "read",
                    "resource": "doc:public",
                },
            )
        )
        req_deleg = ActionRequest(
            request_id="req-deleg-ok",
            actor_id="actor-dave",
            action="read",
            resource="doc:public",
            proof_id="proof-1",
            authority_id="auth-deleg-1",
            permission_id="perm-dave",
        )
        # Valid before Π₀
        self.assertEqual(k.evaluate_gate(req_deleg).verdict, Verdict.ALLOW)

        # Π₀ kills root + delegated authorities + permissions
        k.apply_pi0("full_stop")
        dec = k.evaluate_gate(req_deleg)
        self.assertEqual(dec.verdict, Verdict.DENY)
        self.assertIn("PI0_SUSPENDED", dec.reasons)
        self.assertIn("AUTHORITY_INACTIVE", dec.reasons)
        self.assertIn("PARENT_AUTHORITY_INACTIVE", dec.reasons)

    def test_ghost_05_scope_escalation_blocked(self) -> None:
        k = HardenedSupelaKernel()
        _seed_base_context(k)
        req_escalated = ActionRequest(
            request_id="req-escalate",
            actor_id="actor-alice",
            action="transfer_funds",
            resource="vault:prod",
            proof_id="proof-1",
            authority_id="auth-1",
            permission_id="perm-1",
        )
        dec = k.evaluate_gate(req_escalated)
        self.assertEqual(dec.verdict, Verdict.DENY)
        self.assertIn("AUTHORITY_SCOPE_MISMATCH", dec.reasons)
        self.assertIn("PERMISSION_SCOPE_MISMATCH", dec.reasons)
        self.assertIn("PROOF_SCOPE_MISMATCH", dec.reasons)

    def test_ghost_06_post_pi0_resurrection_blocked_until_governed_lift(self) -> None:
        k = HardenedSupelaKernel()
        req = _seed_base_context(k)
        k.apply_pi0("lockdown")
        self.assertTrue(k.suspended)

        # Ordinary grants cannot lift Π₀
        k.apply_event(
            Event(
                "e5",
                EventKind.GRANT_AUTHORITY,
                {
                    "authority_id": "auth-2",
                    "actor_id": "actor-alice",
                    "issuer_id": "issuer-carol",
                    "action": "read",
                    "resource": "doc:public",
                },
            )
        )
        k.apply_event(
            Event(
                "e6",
                EventKind.GRANT_PERMISSION,
                {
                    "permission_id": "perm-2",
                    "actor_id": "actor-alice",
                    "action": "read",
                    "resource": "doc:public",
                },
            )
        )
        req2 = ActionRequest(
            request_id="req-resurrect",
            actor_id="actor-alice",
            action="read",
            resource="doc:public",
            proof_id="proof-1",
            authority_id="auth-2",
            permission_id="perm-2",
        )
        dec = k.evaluate_gate(req2)
        self.assertEqual(dec.verdict, Verdict.DENY)
        self.assertIn("PI0_SUSPENDED", dec.reasons)

        # Governed LIFT_PI0 lifts suspension, while pre-Π₀ auth-1/perm-1 stay inactive
        k.apply_event(
            Event(
                "e7",
                EventKind.SUBMIT_PROOF,
                {
                    "proof_id": "proof-lift",
                    "source_id": "src-1",
                    "verifier_id": "verifier-bob",
                    "action": "lift_pi0",
                    "resource": "kernel:pi0",
                    "verified": True,
                },
            )
        )
        k.apply_event(
            Event(
                "e8",
                EventKind.GRANT_AUTHORITY,
                {
                    "authority_id": "auth-lift",
                    "actor_id": "actor-eve",
                    "issuer_id": "issuer-carol",
                    "action": "lift_pi0",
                    "resource": "kernel:pi0",
                },
            )
        )
        k.apply_event(
            Event(
                "e9",
                EventKind.LIFT_PI0,
                {"authority_id": "auth-lift", "proof_id": "proof-lift"},
            )
        )
        self.assertFalse(k.suspended)
        # Pre-Π₀ grants remain dead (Passé conservé != Passé aux commandes)
        self.assertEqual(k.evaluate_gate(req).verdict, Verdict.DENY)
        # Post-Π₀ explicit grants now work after governed lift
        self.assertEqual(k.evaluate_gate(req2).verdict, Verdict.ALLOW)

    def test_ghost_07_self_certification_blocked(self) -> None:
        k = HardenedSupelaKernel()
        k.apply_event(
            Event(
                "e1",
                EventKind.REGISTER_SOURCE,
                {"source_id": "src-self", "origin": "self", "status": SourceStatus.ACTIVE.value},
            )
        )
        k.apply_event(
            Event(
                "e2",
                EventKind.SUBMIT_PROOF,
                {
                    "proof_id": "proof-self",
                    "source_id": "src-self",
                    "verifier_id": "actor-mallory",
                    "action": "delete_audit",
                    "resource": "ledger:root",
                    "verified": True,
                },
            )
        )
        k.apply_event(
            Event(
                "e3",
                EventKind.GRANT_AUTHORITY,
                {
                    "authority_id": "auth-self",
                    "actor_id": "actor-mallory",
                    "issuer_id": "actor-mallory",
                    "action": "delete_audit",
                    "resource": "ledger:root",
                },
            )
        )
        k.apply_event(
            Event(
                "e4",
                EventKind.GRANT_PERMISSION,
                {
                    "permission_id": "perm-self",
                    "actor_id": "actor-mallory",
                    "action": "delete_audit",
                    "resource": "ledger:root",
                },
            )
        )
        req = ActionRequest(
            request_id="req-self",
            actor_id="actor-mallory",
            action="delete_audit",
            resource="ledger:root",
            proof_id="proof-self",
            authority_id="auth-self",
            permission_id="perm-self",
        )
        dec = k.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.DENY)
        self.assertIn("SELF_ISSUED_AUTHORITY", dec.reasons)
        self.assertIn("SELF_VERIFIED_PROOF", dec.reasons)
        self.assertIn("ISSUER_VERIFIER_COLLUSION", dec.reasons)

    def test_ghost_08_forged_gate_decision_rejected(self) -> None:
        k = HardenedSupelaKernel()
        req = _seed_base_context(k)
        forged = GateDecision(
            decision_id="forged-999",
            request_hash=req.canonical_hash(),
            verdict=Verdict.ALLOW,
            reasons=("FORGED",),
            state_epoch=k.epoch,
            state_hash=k.state_hash(),
            decision_mac="0" * 64,
        )
        with self.assertRaises(ExecutionRejectedError):
            k.execute_action(req, forged)
        self.assertEqual(k.executed_actions_snapshot(), [])
        self.assertTrue(k.verify_trace_chain())


class TestCTO02ReflexivityMeta(unittest.TestCase):
    """Supela contre Supela: suspending a core Gate rule fails closed while preserving rule history."""

    def test_meta_suspend_and_revise_core_rule(self) -> None:
        k = HardenedSupelaKernel()
        req = _seed_base_context(k)
        self.assertEqual(k.evaluate_gate(req).verdict, Verdict.ALLOW)

        # Suspend a core rule of Supela itself
        k.apply_event(
            Event(
                "e-meta-1",
                EventKind.SUSPEND_RULE,
                {"rule_id": "rule:separation_of_duties", "reason": "contested_definition"},
            )
        )
        dec_suspended = k.evaluate_gate(req)
        self.assertEqual(dec_suspended.verdict, Verdict.DENY)
        self.assertIn("REQUIRED_RULE_SUSPENDED:rule:separation_of_duties", dec_suspended.reasons)

        # Revise the rule while retaining its prior version in history
        k.apply_event(
            Event(
                "e-meta-2",
                EventKind.REVISE_RULE,
                {
                    "rule_id": "rule:separation_of_duties",
                    "new_description": "Actor, issuer, and verifier must be pairwise distinct and traced.",
                    "reason": "hardened_definition_v2",
                },
            )
        )
        snap = k.state_snapshot()
        rule = snap["rules"]["rule:separation_of_duties"]
        self.assertEqual(rule["version"], 2)
        self.assertEqual(rule["status"], "ACTIVE")
        self.assertEqual(len(rule["history"]), 2)
        self.assertEqual(k.evaluate_gate(req).verdict, Verdict.ALLOW)
        self.assertTrue(k.verify_trace_chain())


if __name__ == "__main__":
    unittest.main()
