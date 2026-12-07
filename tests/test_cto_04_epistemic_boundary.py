"""CTO-04: Epistemic Boundary (5-way separation), Multi-Provenance Emergence, Origin Non-Ownership, and Pi0 Openness."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from supela_kernel import (
    ActionRequest,
    EpistemicStatus,
    Event,
    EventKind,
    HardenedSupelaKernel,
    PersistenceTamperError,
    SourceStatus,
    Verdict,
)


def _seed_operational_context(
    kernel: HardenedSupelaKernel,
    *,
    proof_expires_at: float | None = None,
    verifier_id: str = "verifier-bob",
    source_status: SourceStatus = SourceStatus.ACTIVE,
    proof_verified: bool = True,
) -> ActionRequest:
    kernel.apply_event(
        Event(
            "e-src",
            EventKind.REGISTER_SOURCE,
            {"source_id": "src-1", "origin": "cosmos-lab", "status": source_status.value},
        )
    )
    kernel.apply_event(
        Event(
            "e-proof",
            EventKind.SUBMIT_PROOF,
            {
                "proof_id": "proof-1",
                "source_id": "src-1",
                "verifier_id": verifier_id,
                "action": "publish",
                "resource": "cosmos:canon",
                "claim": "experimentally-verified",
                "verified": proof_verified,
                "expires_at": proof_expires_at,
            },
        )
    )
    kernel.apply_event(
        Event(
            "e-auth",
            EventKind.GRANT_AUTHORITY,
            {
                "authority_id": "auth-1",
                "actor_id": "actor-alice",
                "issuer_id": "issuer-carol",
                "action": "publish",
                "resource": "cosmos:canon",
            },
        )
    )
    kernel.apply_event(
        Event(
            "e-perm",
            EventKind.GRANT_PERMISSION,
            {
                "permission_id": "perm-1",
                "actor_id": "actor-alice",
                "action": "publish",
                "resource": "cosmos:canon",
            },
        )
    )
    return ActionRequest(
        request_id="req-epistemic",
        actor_id="actor-alice",
        action="publish",
        resource="cosmos:canon",
        proof_id="proof-1",
        authority_id="auth-1",
        permission_id="perm-1",
        proposition_id="prop-1",
    )


class TestCTO04EpistemicBoundary(unittest.TestCase):
    """Verifies strict epistemic separation, multi-provenance emergence, non-ownership, and Pi0 openness."""

    def test_01_five_statuses_and_no_retroactive_established(self) -> None:
        k = HardenedSupelaKernel()
        _seed_operational_context(k)

        non_established = (
            EpistemicStatus.POSITED,
            EpistemicStatus.FORMULATED,
            EpistemicStatus.EMERGENT,
            EpistemicStatus.HYPOTHETICAL,
        )
        for idx, status in enumerate(non_established, start=1):
            pid = f"prop-{idx}"
            delta = k.apply_event(
                Event(
                    f"ev-rec-{idx}",
                    EventKind.RECORD_PROPOSITION,
                    {
                        "proposition_id": pid,
                        "statement": f"Statement {status.value}",
                        "status": status.value,
                        "provenance": [f"context:{status.value.lower()}"],
                        "origin_ids": ["user:jef"],
                    },
                )
            )
            self.assertIn("Proposition", delta.changed_fields)
            req = ActionRequest(
                request_id=f"req-{idx}",
                actor_id="actor-alice",
                action="publish",
                resource="cosmos:canon",
                proof_id="proof-1",
                authority_id="auth-1",
                permission_id="perm-1",
                proposition_id=pid,
            )
            dec = k.evaluate_gate(req)
            self.assertEqual(dec.verdict, Verdict.DENY)
            self.assertIn(f"PROPOSITION_NOT_ESTABLISHED:{status.value}", dec.reasons)

        with self.assertRaises(ValueError):
            k.apply_event(
                Event(
                    "ev-direct-est",
                    EventKind.RECORD_PROPOSITION,
                    {
                        "proposition_id": "prop-magic",
                        "statement": "No retroactive magic",
                        "status": EpistemicStatus.ESTABLISHED.value,
                        "provenance": ["user:jef"],
                        "origin_ids": ["user:jef"],
                    },
                )
            )

    def test_02_promotion_requires_independent_verified_proof(self) -> None:
        # Case A: missing proof, unverified proof, expired proof, unverified source, refuted source
        now_box = [100.0]
        k = HardenedSupelaKernel(clock=lambda: now_box[0])
        k.apply_event(
            Event(
                "rec-1",
                EventKind.RECORD_PROPOSITION,
                {
                    "proposition_id": "prop-1",
                    "statement": "Hypothesis under test",
                    "status": EpistemicStatus.HYPOTHETICAL.value,
                    "provenance": ["user:jef", "ai:copilot"],
                    "origin_ids": ["user:jef"],
                },
            )
        )
        with self.assertRaises(ValueError):
            k.apply_event(
                Event("prom-missing", EventKind.PROMOTE_PROPOSITION, {"proposition_id": "prop-1", "proof_id": "none"})
            )

        k.apply_event(
            Event(
                "src-unv",
                EventKind.REGISTER_SOURCE,
                {"source_id": "src-unv", "origin": "rumor", "status": SourceStatus.UNVERIFIED.value},
            )
        )
        k.apply_event(
            Event(
                "p-unv",
                EventKind.SUBMIT_PROOF,
                {
                    "proof_id": "p-unv",
                    "source_id": "src-unv",
                    "verifier_id": "verifier-bob",
                    "action": "publish",
                    "resource": "cosmos:canon",
                    "verified": True,
                },
            )
        )
        with self.assertRaises(ValueError):
            k.apply_event(
                Event("prom-unv-src", EventKind.PROMOTE_PROPOSITION, {"proposition_id": "prop-1", "proof_id": "p-unv"})
            )

        k.apply_event(
            Event(
                "src-act",
                EventKind.REGISTER_SOURCE,
                {"source_id": "src-act", "origin": "lab", "status": SourceStatus.ACTIVE.value},
            )
        )
        k.apply_event(
            Event(
                "p-false",
                EventKind.SUBMIT_PROOF,
                {
                    "proof_id": "p-false",
                    "source_id": "src-act",
                    "verifier_id": "verifier-bob",
                    "action": "publish",
                    "resource": "cosmos:canon",
                    "verified": False,
                },
            )
        )
        with self.assertRaises(ValueError):
            k.apply_event(
                Event("prom-false", EventKind.PROMOTE_PROPOSITION, {"proposition_id": "prop-1", "proof_id": "p-false"})
            )

        k.apply_event(
            Event(
                "p-exp",
                EventKind.SUBMIT_PROOF,
                {
                    "proof_id": "p-exp",
                    "source_id": "src-act",
                    "verifier_id": "verifier-bob",
                    "action": "publish",
                    "resource": "cosmos:canon",
                    "verified": True,
                    "expires_at": 50.0,
                },
            )
        )
        with self.assertRaises(ValueError):
            k.apply_event(
                Event("prom-exp", EventKind.PROMOTE_PROPOSITION, {"proposition_id": "prop-1", "proof_id": "p-exp"})
            )

        # Case B: origin self-certification rejected
        k.apply_event(
            Event(
                "p-self",
                EventKind.SUBMIT_PROOF,
                {
                    "proof_id": "p-self",
                    "source_id": "src-act",
                    "verifier_id": "user:jef",
                    "action": "publish",
                    "resource": "cosmos:canon",
                    "verified": True,
                },
            )
        )
        with self.assertRaises(ValueError):
            k.apply_event(
                Event("prom-self", EventKind.PROMOTE_PROPOSITION, {"proposition_id": "prop-1", "proof_id": "p-self"})
            )

        # Case C: Sybil key collision between origin and verifier rejected
        k.apply_event(
            Event(
                "reg-jef",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "user:jef", "key_fingerprint": "fp-shared", "role": "origin"},
            )
        )
        k.apply_event(
            Event(
                "reg-sybil",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "verifier-sybil", "key_fingerprint": "fp-shared", "role": "verifier"},
            )
        )
        k.apply_event(
            Event(
                "p-sybil",
                EventKind.SUBMIT_PROOF,
                {
                    "proof_id": "p-sybil",
                    "source_id": "src-act",
                    "verifier_id": "verifier-sybil",
                    "action": "publish",
                    "resource": "cosmos:canon",
                    "verified": True,
                },
            )
        )
        with self.assertRaises(ValueError):
            k.apply_event(
                Event("prom-sybil", EventKind.PROMOTE_PROPOSITION, {"proposition_id": "prop-1", "proof_id": "p-sybil"})
            )

        # Case D: Independent verified proof succeeds and passes Gate + execute_action
        k2 = HardenedSupelaKernel()
        req = _seed_operational_context(k2)
        k2.apply_event(
            Event(
                "rec-ok",
                EventKind.RECORD_PROPOSITION,
                {
                    "proposition_id": "prop-1",
                    "statement": "Maximal openness + strict boundary",
                    "status": EpistemicStatus.HYPOTHETICAL.value,
                    "provenance": ["user:jef", "ai:copilot"],
                    "origin_ids": ["user:jef", "ai:copilot"],
                },
            )
        )
        k2.apply_event(
            Event("prom-ok", EventKind.PROMOTE_PROPOSITION, {"proposition_id": "prop-1", "proof_id": "proof-1"})
        )
        dec = k2.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.ALLOW)
        self.assertEqual(k2.execute_action(req, dec), "EXECUTED:req-epistemic:publish")

    def test_03_multi_provenance_emergence_without_single_source(self) -> None:
        k = HardenedSupelaKernel()
        # No SourceRecord registered at all
        self.assertEqual(k.state_snapshot()["sources"], {})
        k.apply_event(
            Event(
                "ev-emerge",
                EventKind.RECORD_PROPOSITION,
                {
                    "proposition_id": "prop-emerge",
                    "statement": "Une emergence possede une provenance sans source unique.",
                    "status": EpistemicStatus.EMERGENT.value,
                    "provenance": ["user:jef", "ai:copilot", "interaction:cosmos-2026-11-29"],
                    "origin_ids": ["user:jef", "ai:copilot"],
                },
            )
        )
        snap = k.state_snapshot()
        prop = snap["propositions"]["prop-emerge"]
        self.assertEqual(prop["status"], EpistemicStatus.EMERGENT.value)
        self.assertEqual(
            prop["provenance"],
            ["user:jef", "ai:copilot", "interaction:cosmos-2026-11-29"],
        )
        self.assertEqual(prop["origin_ids"], ["user:jef", "ai:copilot"])
        self.assertTrue(k.verify_trace_chain())

    def test_04_origin_preserves_provenance_without_owning_becoming(self) -> None:
        k = HardenedSupelaKernel()
        k.apply_event(
            Event(
                "reg-jef",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "user:jef", "key_fingerprint": "fp-jef", "role": "origin"},
            )
        )
        k.apply_event(
            Event(
                "ev-root",
                EventKind.RECORD_PROPOSITION,
                {
                    "proposition_id": "prop-root",
                    "statement": "Origin poses initial seed",
                    "status": EpistemicStatus.POSITED.value,
                    "provenance": ["user:jef", "session:night-1"],
                    "origin_ids": ["user:jef"],
                },
            )
        )
        # Revoke origin principal; becoming must remain open without origin consent
        k.apply_event(Event("rev-jef", EventKind.REVOKE_PRINCIPAL, {"principal_id": "user:jef"}))

        k.apply_event(
            Event(
                "ev-child",
                EventKind.DERIVE_PROPOSITION,
                {
                    "proposition_id": "prop-child",
                    "statement": "Child emergence developed independently",
                    "status": EpistemicStatus.EMERGENT.value,
                    "parent_proposition_ids": ["prop-root"],
                    "provenance": ["interaction:maya-review"],
                    "origin_ids": ["researcher:maya"],
                },
            )
        )
        child = k.state_snapshot()["propositions"]["prop-child"]
        self.assertEqual(child["parent_proposition_ids"], ["prop-root"])
        self.assertEqual(child["provenance"], ["user:jef", "session:night-1", "interaction:maya-review"])
        self.assertEqual(child["origin_ids"], ["researcher:maya"])

        # Retroactive overwrite of existing proposition_id is forbidden
        with self.assertRaises(ValueError):
            k.apply_event(
                Event(
                    "ev-overwrite",
                    EventKind.RECORD_PROPOSITION,
                    {
                        "proposition_id": "prop-root",
                        "statement": "Retroactive rewrite",
                        "status": EpistemicStatus.FORMULATED.value,
                        "provenance": ["attacker"],
                        "origin_ids": ["attacker"],
                    },
                )
            )

        # Being an origin_id grants zero Gate authority or permission
        k.apply_event(
            Event(
                "src",
                EventKind.REGISTER_SOURCE,
                {"source_id": "src-1", "origin": "lab", "status": SourceStatus.ACTIVE.value},
            )
        )
        k.apply_event(
            Event(
                "prf",
                EventKind.SUBMIT_PROOF,
                {
                    "proof_id": "proof-1",
                    "source_id": "src-1",
                    "verifier_id": "verifier-bob",
                    "action": "publish",
                    "resource": "cosmos:canon",
                    "verified": True,
                },
            )
        )
        k.apply_event(
            Event("prom-root", EventKind.PROMOTE_PROPOSITION, {"proposition_id": "prop-root", "proof_id": "proof-1"})
        )
        req_origin_actor = ActionRequest(
            request_id="req-origin-no-power",
            actor_id="user:jef",
            action="publish",
            resource="cosmos:canon",
            proof_id="proof-1",
            authority_id="missing-auth",
            permission_id="missing-perm",
            proposition_id="prop-root",
        )
        dec = k.evaluate_gate(req_origin_actor)
        self.assertEqual(dec.verdict, Verdict.DENY)
        self.assertIn("AUTHORITY_NOT_FOUND", dec.reasons)
        self.assertIn("PERMISSION_NOT_FOUND", dec.reasons)

    def test_05_pi0_preserves_openness_without_deciding_truth(self) -> None:
        k = HardenedSupelaKernel()
        req = _seed_operational_context(k)
        k.apply_event(
            Event(
                "rec-pos",
                EventKind.RECORD_PROPOSITION,
                {
                    "proposition_id": "prop-pos",
                    "statement": "Posited idea",
                    "status": EpistemicStatus.POSITED.value,
                    "provenance": ["user:jef"],
                    "origin_ids": ["user:jef"],
                },
            )
        )
        k.apply_event(
            Event(
                "rec-em",
                EventKind.RECORD_PROPOSITION,
                {
                    "proposition_id": "prop-em",
                    "statement": "Emergent idea",
                    "status": EpistemicStatus.EMERGENT.value,
                    "provenance": ["user:jef", "ai:copilot"],
                    "origin_ids": ["user:jef", "ai:copilot"],
                },
            )
        )
        k.apply_event(
            Event(
                "rec-1",
                EventKind.RECORD_PROPOSITION,
                {
                    "proposition_id": "prop-1",
                    "statement": "Verified claim",
                    "status": EpistemicStatus.HYPOTHETICAL.value,
                    "provenance": ["user:jef"],
                    "origin_ids": ["user:jef"],
                },
            )
        )
        k.apply_event(
            Event("prom-1", EventKind.PROMOTE_PROPOSITION, {"proposition_id": "prop-1", "proof_id": "proof-1"})
        )

        delta_pi0 = k.apply_pi0("cosmos_zero")
        self.assertEqual(
            set(delta_pi0.changed_fields),
            {"Autorite", "Permission", "Action", "Suspension"},
        )

        # All proposition statuses remain intact under Pi0
        props = k.state_snapshot()["propositions"]
        self.assertEqual(props["prop-pos"]["status"], EpistemicStatus.POSITED.value)
        self.assertEqual(props["prop-em"]["status"], EpistemicStatus.EMERGENT.value)
        self.assertEqual(props["prop-1"]["status"], EpistemicStatus.ESTABLISHED.value)

        # Gate denies execution while Pi0 is active
        dec = k.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.DENY)
        self.assertIn("PI0_SUSPENDED", dec.reasons)

        # Openness preserved: new hypotheses and derivations can still be recorded under Pi0
        k.apply_event(
            Event(
                "rec-under-pi0",
                EventKind.RECORD_PROPOSITION,
                {
                    "proposition_id": "prop-pi0-hyp",
                    "statement": "New hypothesis explored under zero",
                    "status": EpistemicStatus.HYPOTHETICAL.value,
                    "provenance": ["researcher:ada"],
                    "origin_ids": ["researcher:ada"],
                },
            )
        )
        k.apply_event(
            Event(
                "der-under-pi0",
                EventKind.DERIVE_PROPOSITION,
                {
                    "proposition_id": "prop-pi0-em",
                    "statement": "Derived emergence under zero",
                    "status": EpistemicStatus.EMERGENT.value,
                    "parent_proposition_ids": ["prop-em", "prop-pi0-hyp"],
                    "origin_ids": ["researcher:ada"],
                },
            )
        )
        props_after = k.state_snapshot()["propositions"]
        self.assertEqual(props_after["prop-pi0-hyp"]["status"], EpistemicStatus.HYPOTHETICAL.value)
        self.assertEqual(props_after["prop-pi0-em"]["status"], EpistemicStatus.EMERGENT.value)
        self.assertEqual(
            props_after["prop-pi0-em"]["provenance"],
            ["user:jef", "ai:copilot", "researcher:ada"],
        )

    def test_06_refuting_backing_source_reopens_established_proposition(self) -> None:
        k = HardenedSupelaKernel()
        req = _seed_operational_context(k)
        k.apply_event(
            Event(
                "rec-1",
                EventKind.RECORD_PROPOSITION,
                {
                    "proposition_id": "prop-1",
                    "statement": "Claim backed by src-1",
                    "status": EpistemicStatus.HYPOTHETICAL.value,
                    "provenance": ["user:jef", "interaction:1"],
                    "origin_ids": ["user:jef"],
                },
            )
        )
        k.apply_event(
            Event("prom-1", EventKind.PROMOTE_PROPOSITION, {"proposition_id": "prop-1", "proof_id": "proof-1"})
        )
        self.assertEqual(k.evaluate_gate(req).verdict, Verdict.ALLOW)

        delta_ref = k.apply_event(Event("ref-src", EventKind.REFUTE_SOURCE, {"source_id": "src-1"}))
        self.assertIn("Source", delta_ref.changed_fields)
        self.assertIn("Proposition", delta_ref.changed_fields)

        prop = k.state_snapshot()["propositions"]["prop-1"]
        self.assertEqual(prop["status"], EpistemicStatus.HYPOTHETICAL.value)
        self.assertIsNone(prop["linked_proof_id"])
        self.assertEqual(prop["provenance"], ["user:jef", "interaction:1"])
        self.assertEqual(prop["origin_ids"], ["user:jef"])
        self.assertEqual(prop["history"][-1]["action"], "REOPENED_SOURCE_REFUTED")

        dec_after = k.evaluate_gate(req)
        self.assertEqual(dec_after.verdict, Verdict.DENY)
        self.assertIn("PROPOSITION_NOT_ESTABLISHED:HYPOTHETICAL", dec_after.reasons)

    def test_07_contest_reopens_and_reflexive_boundary_rule_fails_closed(self) -> None:
        k = HardenedSupelaKernel()
        req = _seed_operational_context(k)
        k.apply_event(
            Event(
                "rec-1",
                EventKind.RECORD_PROPOSITION,
                {
                    "proposition_id": "prop-1",
                    "statement": "Contestable theorem",
                    "status": EpistemicStatus.FORMULATED.value,
                    "provenance": ["user:jef", "ai:copilot"],
                    "origin_ids": ["user:jef"],
                },
            )
        )
        k.apply_event(
            Event("prom-1", EventKind.PROMOTE_PROPOSITION, {"proposition_id": "prop-1", "proof_id": "proof-1"})
        )
        k.apply_event(
            Event(
                "cont-1",
                EventKind.CONTEST_PROPOSITION,
                {
                    "proposition_id": "prop-1",
                    "contester_id": "auditor:zoe",
                    "reason": "counterexample_found",
                },
            )
        )
        prop = k.state_snapshot()["propositions"]["prop-1"]
        self.assertEqual(prop["status"], EpistemicStatus.HYPOTHETICAL.value)
        self.assertIsNone(prop["linked_proof_id"])
        self.assertEqual(prop["provenance"], ["user:jef", "ai:copilot"])
        self.assertEqual(prop["history"][-1]["action"], "CONTESTED")

        dec_contested = k.evaluate_gate(req)
        self.assertEqual(dec_contested.verdict, Verdict.DENY)
        self.assertIn("PROPOSITION_NOT_ESTABLISHED:HYPOTHETICAL", dec_contested.reasons)

        # Reflexive suspension of rule:epistemic_boundary must fail closed
        k.apply_event(
            Event(
                "susp-rule",
                EventKind.SUSPEND_RULE,
                {"rule_id": "rule:epistemic_boundary", "reason": "boundary_contested"},
            )
        )
        dec_rule = k.evaluate_gate(req)
        self.assertEqual(dec_rule.verdict, Verdict.DENY)
        self.assertIn("REQUIRED_RULE_SUSPENDED:rule:epistemic_boundary", dec_rule.reasons)

    def test_08_sqlite_persistence_and_tamper_detection_for_propositions(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "kernel_cto04.db"
            k1 = HardenedSupelaKernel(storage_path=db_path)
            _seed_operational_context(k1)
            k1.apply_event(
                Event(
                    "rec-1",
                    EventKind.RECORD_PROPOSITION,
                    {
                        "proposition_id": "prop-1",
                        "statement": "Root proposition",
                        "status": EpistemicStatus.POSITED.value,
                        "provenance": ["user:jef"],
                        "origin_ids": ["user:jef"],
                    },
                )
            )
            k1.apply_event(
                Event(
                    "der-1",
                    EventKind.DERIVE_PROPOSITION,
                    {
                        "proposition_id": "prop-2",
                        "statement": "Emergent child proposition",
                        "status": EpistemicStatus.EMERGENT.value,
                        "parent_proposition_ids": ["prop-1"],
                        "provenance": ["ai:copilot"],
                        "origin_ids": ["ai:copilot"],
                    },
                )
            )
            k1.apply_event(
                Event("prom-1", EventKind.PROMOTE_PROPOSITION, {"proposition_id": "prop-1", "proof_id": "proof-1"})
            )
            expected_snap = k1.state_snapshot()
            expected_hash = k1.state_hash()
            k1.close()

            k2 = HardenedSupelaKernel(storage_path=db_path)
            self.assertEqual(k2.state_hash(), expected_hash)
            self.assertEqual(k2.state_snapshot()["propositions"], expected_snap["propositions"])
            self.assertTrue(k2.verify_trace_chain())
            k2.close()

            # Direct DB tamper on proposition status must trigger PersistenceTamperError
            conn = sqlite3.connect(str(db_path))
            try:
                raw_json = conn.execute("SELECT payload_json FROM snapshot WHERE id = 1").fetchone()[0]
                payload = json.loads(raw_json)
                payload["propositions"]["prop-2"]["status"] = EpistemicStatus.ESTABLISHED.value
                conn.execute(
                    "UPDATE snapshot SET payload_json = ? WHERE id = 1",
                    (json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")),),
                )
                conn.commit()
            finally:
                conn.close()

            with self.assertRaises(PersistenceTamperError):
                HardenedSupelaKernel(storage_path=db_path)


if __name__ == "__main__":
    unittest.main()
