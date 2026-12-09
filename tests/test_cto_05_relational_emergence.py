"""CTO-05: Refutable Relational Emergence without Individual Diminution or Silent Inheritance."""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

from supela_kernel import (
    ActionRequest,
    EmergenceStatus,
    EpistemicStatus,
    Event,
    EventKind,
    HardenedSupelaKernel,
    PersistenceTamperError,
    SourceStatus,
    Verdict,
    evaluate_possibility_difference,
    sync_epistemic_engine_to_kernel,
)

# Import real SupelaEngine from sibling scratch project for end-to-end case verification.
# This repository does not vendor that checkout; the bridge test is skipped only when the directory is absent.
_WINDOWS_BOOT_DIR = Path(__file__).resolve().parents[2] / "supela_windows_boot"
_SIBLING_BOOT_PRESENT = _WINDOWS_BOOT_DIR.is_dir()
if _SIBLING_BOOT_PRESENT and str(_WINDOWS_BOOT_DIR) not in sys.path:
    sys.path.insert(0, str(_WINDOWS_BOOT_DIR))

if _SIBLING_BOOT_PRESENT:
    from supela.engine import SupelaEngine  # type: ignore  # noqa: E402
    from supela.models import ChannelReliability, SensorDescriptor  # type: ignore  # noqa: E402
else:
    SupelaEngine = None  # type: ignore[assignment]
    ChannelReliability = None  # type: ignore[assignment]
    SensorDescriptor = None  # type: ignore[assignment]


def _seed_base_gate_context(
    kernel: HardenedSupelaKernel,
    *,
    actor_id: str = "actor-alice",
    issuer_id: str = "issuer-carol",
    verifier_id: str = "verifier-bob",
    action: str = "publish_emergence",
    resource: str = "cosmos:relation",
) -> None:
    kernel.apply_event(
        Event(
            f"src-{verifier_id}",
            EventKind.REGISTER_SOURCE,
            {"source_id": "src-1", "origin": "cosmos-lab", "status": SourceStatus.ACTIVE.value},
        )
    )
    kernel.apply_event(
        Event(
            f"prf-{verifier_id}",
            EventKind.SUBMIT_PROOF,
            {
                "proof_id": "proof-1",
                "source_id": "src-1",
                "verifier_id": verifier_id,
                "action": action,
                "resource": resource,
                "claim": "independent-relational-verification",
                "verified": True,
            },
        )
    )
    kernel.apply_event(
        Event(
            f"auth-{actor_id}",
            EventKind.GRANT_AUTHORITY,
            {
                "authority_id": "auth-1",
                "actor_id": actor_id,
                "issuer_id": issuer_id,
                "action": action,
                "resource": resource,
            },
        )
    )
    kernel.apply_event(
        Event(
            f"perm-{actor_id}",
            EventKind.GRANT_PERMISSION,
            {
                "permission_id": "perm-1",
                "actor_id": actor_id,
                "action": action,
                "resource": resource,
            },
        )
    )


class TestCTO05RelationalEmergence(unittest.TestCase):
    """Verifies CTO-05: refutable relational emergence P(A,B,R|C) \\ (P(A|C) U P(B|C)) != empty."""

    def test_01_positive_refutable_witness_under_identical_conditions(self) -> None:
        k = HardenedSupelaKernel()
        cond = {"window_ms": 500, "mode": "baseline", "nested": {"z": 1, "a": 2}}
        cond_reordered = {"nested": {"a": 2, "z": 1}, "mode": "baseline", "window_ms": 500}

        k.apply_event(
            Event(
                "reg-rel",
                EventKind.REGISTER_RELATION,
                {
                    "relation_id": "rel:jef-ai",
                    "entity_a": "user:jef",
                    "entity_b": "ai:copilot",
                    "relation_type": "co_construction",
                    "description": "Le troisieme observable sans diminution des origines",
                },
            )
        )
        delta = k.apply_event(
            Event(
                "test-rel",
                EventKind.TEST_RELATIONAL_EMERGENCE,
                {
                    "relation_id": "rel:jef-ai",
                    "conditions_a": cond,
                    "conditions_b": cond,
                    "conditions_relation": cond_reordered,
                    "possibilities_a": ["a:hypothese_1"],
                    "possibilities_b": ["b:structure_1"],
                    "possibilities_relation": ["a:hypothese_1", "b:structure_1", "e:critere_refutable"],
                    "proposition_id": "prop:emergence-1",
                    "statement": "Critere refutable produit par la relation sous memes conditions C",
                },
            )
        )
        self.assertIn("Relation", delta.changed_fields)
        self.assertIn("Proposition", delta.changed_fields)

        snap = k.state_snapshot()
        rel = snap["relations"]["rel:jef-ai"]
        self.assertEqual(rel["status"], EmergenceStatus.WITNESSED.value)
        self.assertEqual(rel["emergent_witnesses"], ["e:critere_refutable"])
        self.assertEqual(rel["linked_proposition_id"], "prop:emergence-1")

        # Emergent witness creates at most an EMERGENT proposition, never directly ESTABLISHED
        prop = snap["propositions"]["prop:emergence-1"]
        self.assertEqual(prop["status"], EpistemicStatus.EMERGENT.value)
        self.assertEqual(prop["origin_ids"], ["user:jef", "ai:copilot"])
        self.assertTrue(k.verify_trace_chain())

    def test_02_negative_refutable_case_empty_difference_denied_at_gate(self) -> None:
        k = HardenedSupelaKernel()
        _seed_base_gate_context(k)
        cond = {"window_ms": 200}

        k.apply_event(
            Event(
                "reg-rel",
                EventKind.REGISTER_RELATION,
                {"relation_id": "rel:additive", "entity_a": "entity:A", "entity_b": "entity:B"},
            )
        )
        k.apply_event(
            Event(
                "test-rel-empty",
                EventKind.TEST_RELATIONAL_EMERGENCE,
                {
                    "relation_id": "rel:additive",
                    "conditions_a": cond,
                    "conditions_b": cond,
                    "conditions_relation": cond,
                    "possibilities_a": ["p1", "p2"],
                    "possibilities_b": ["p3"],
                    "possibilities_relation": ["p1", "p2", "p3"],
                },
            )
        )
        rel = k.state_snapshot()["relations"]["rel:additive"]
        self.assertEqual(rel["status"], EmergenceStatus.NOT_ESTABLISHED.value)
        self.assertEqual(rel["emergent_witnesses"], [])

        req = ActionRequest(
            request_id="req-neg",
            actor_id="actor-alice",
            action="publish_emergence",
            resource="cosmos:relation",
            proof_id="proof-1",
            authority_id="auth-1",
            permission_id="perm-1",
            relation_id="rel:additive",
        )
        dec = k.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.DENY)
        self.assertIn("RELATION_EMERGENCE_NOT_WITNESSED:NOT_ESTABLISHED", dec.reasons)
        self.assertIn("RELATION_NO_EMERGENT_WITNESS", dec.reasons)

    def test_03_mismatched_conditions_rejected(self) -> None:
        with self.assertRaises(ValueError):
            evaluate_possibility_difference(
                conditions_a={"temp": 20},
                conditions_b={"temp": 20},
                conditions_relation={"temp": 25},
                possibilities_a=["a"],
                possibilities_b=["b"],
                possibilities_relation=["a", "b", "c"],
            )

        k = HardenedSupelaKernel()
        k.apply_event(
            Event(
                "reg-rel",
                EventKind.REGISTER_RELATION,
                {"relation_id": "rel:1", "entity_a": "entity:A", "entity_b": "entity:B"},
            )
        )
        with self.assertRaises(ValueError):
            k.apply_event(
                Event(
                    "test-mismatch",
                    EventKind.TEST_RELATIONAL_EMERGENCE,
                    {
                        "relation_id": "rel:1",
                        "conditions_a": {"budget": 10},
                        "conditions_b": {"budget": 20},
                        "conditions_relation": {"budget": 10},
                        "possibilities_a": ["a"],
                        "possibilities_b": ["b"],
                        "possibilities_relation": ["c"],
                    },
                )
            )
        self.assertEqual(
            k.state_snapshot()["relations"]["rel:1"]["status"],
            EmergenceStatus.CANDIDATE.value,
        )

    def test_04_relation_not_identity_and_sybil_pair_rejected(self) -> None:
        k = HardenedSupelaKernel()
        with self.assertRaises(ValueError):
            k.apply_event(
                Event(
                    "reg-self",
                    EventKind.REGISTER_RELATION,
                    {"relation_id": "rel:self", "entity_a": "entity:A", "entity_b": "entity:A"},
                )
            )

        k.apply_event(
            Event(
                "p-a",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "entity:A", "key_fingerprint": "fp-same", "role": "part"},
            )
        )
        k.apply_event(
            Event(
                "p-b",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "entity:B", "key_fingerprint": "fp-same", "role": "part"},
            )
        )
        with self.assertRaises(ValueError):
            k.apply_event(
                Event(
                    "reg-sybil",
                    EventKind.REGISTER_RELATION,
                    {"relation_id": "rel:sybil", "entity_a": "entity:A", "entity_b": "entity:B"},
                )
            )

    def test_05_autonomy_non_diminution_and_zero_silent_inheritance(self) -> None:
        k = HardenedSupelaKernel()
        for pid, fp in (("entity:A", "fp-A"), ("entity:B", "fp-B"), ("issuer-carol", "fp-C"), ("verifier-bob", "fp-V")):
            k.apply_event(
                Event(
                    f"reg-{pid}",
                    EventKind.REGISTER_PRINCIPAL,
                    {"principal_id": pid, "key_fingerprint": fp, "role": "agent"},
                )
            )
        _seed_base_gate_context(k, actor_id="entity:A")

        # Register and witness R(entity:A, entity:B)
        k.apply_event(
            Event(
                "reg-rel",
                EventKind.REGISTER_RELATION,
                {"relation_id": "rel:AB", "entity_a": "entity:A", "entity_b": "entity:B"},
            )
        )
        cond = {"env": "prod"}
        k.apply_event(
            Event(
                "test-rel",
                EventKind.TEST_RELATIONAL_EMERGENCE,
                {
                    "relation_id": "rel:AB",
                    "conditions_a": cond,
                    "conditions_b": cond,
                    "conditions_relation": cond,
                    "possibilities_a": ["a1"],
                    "possibilities_b": ["b1"],
                    "possibilities_relation": ["a1", "b1", "emergent:w"],
                },
            )
        )

        # Neither A nor B is diminished or deactivated
        snap = k.state_snapshot()
        self.assertTrue(snap["principals"]["entity:A"]["active"])
        self.assertTrue(snap["principals"]["entity:B"]["active"])
        self.assertTrue(snap["authorities"]["auth-1"]["active"])
        self.assertTrue(snap["permissions"]["perm-1"]["granted"])

        # A keeps its own operational capability (without needing R)
        req_a = ActionRequest(
            request_id="req-a-solo",
            actor_id="entity:A",
            action="publish_emergence",
            resource="cosmos:relation",
            proof_id="proof-1",
            authority_id="auth-1",
            permission_id="perm-1",
        )
        self.assertEqual(k.evaluate_gate(req_a).verdict, Verdict.ALLOW)

        # Zero silent inheritance: B cannot use A's authority/permission via R(A, B)
        req_b_steal = ActionRequest(
            request_id="req-b-inherit",
            actor_id="entity:B",
            action="publish_emergence",
            resource="cosmos:relation",
            proof_id="proof-1",
            authority_id="auth-1",
            permission_id="perm-1",
            relation_id="rel:AB",
        )
        dec_b = k.evaluate_gate(req_b_steal)
        self.assertEqual(dec_b.verdict, Verdict.DENY)
        self.assertIn("AUTHORITY_ACTOR_MISMATCH", dec_b.reasons)
        self.assertIn("PERMISSION_ACTOR_MISMATCH", dec_b.reasons)

        # Relation itself has no implicit authority or permission
        req_rel_actor = ActionRequest(
            request_id="req-rel-actor",
            actor_id="rel:AB",
            action="publish_emergence",
            resource="cosmos:relation",
            proof_id="proof-1",
            authority_id="missing-auth",
            permission_id="missing-perm",
            relation_id="rel:AB",
        )
        dec_rel = k.evaluate_gate(req_rel_actor)
        self.assertEqual(dec_rel.verdict, Verdict.DENY)
        self.assertIn("AUTHORITY_NOT_FOUND", dec_rel.reasons)
        self.assertIn("PERMISSION_NOT_FOUND", dec_rel.reasons)

    def test_06_epistemic_boundary_and_independent_verifier_required(self) -> None:
        k = HardenedSupelaKernel()
        for pid, fp in (
            ("actor-alice", "fp-alice"),
            ("issuer-carol", "fp-carol"),
            ("entity:A", "fp-A"),
            ("entity:B", "fp-B"),
            ("verifier-sybil-b", "fp-B"),
            ("verifier-bob", "fp-bob"),
        ):
            k.apply_event(
                Event(
                    f"reg-{pid}",
                    EventKind.REGISTER_PRINCIPAL,
                    {"principal_id": pid, "key_fingerprint": fp, "role": "participant"},
                )
            )
        _seed_base_gate_context(k, verifier_id="entity:A")
        k.apply_event(
            Event(
                "reg-rel",
                EventKind.REGISTER_RELATION,
                {"relation_id": "rel:AB", "entity_a": "entity:A", "entity_b": "entity:B"},
            )
        )
        cond = {"run": 1}
        k.apply_event(
            Event(
                "test-rel",
                EventKind.TEST_RELATIONAL_EMERGENCE,
                {
                    "relation_id": "rel:AB",
                    "conditions_a": cond,
                    "conditions_b": cond,
                    "conditions_relation": cond,
                    "possibilities_a": ["a"],
                    "possibilities_b": ["b"],
                    "possibilities_relation": ["a", "b", "em:1"],
                    "proposition_id": "prop:rel-ab",
                },
            )
        )

        # Member entity:A cannot self-certify emergence
        req_member_verifier = ActionRequest(
            request_id="req-member-ver",
            actor_id="actor-alice",
            action="publish_emergence",
            resource="cosmos:relation",
            proof_id="proof-1",
            authority_id="auth-1",
            permission_id="perm-1",
            relation_id="rel:AB",
        )
        dec_self = k.evaluate_gate(req_member_verifier)
        self.assertEqual(dec_self.verdict, Verdict.DENY)
        self.assertIn("RELATION_SELF_CERTIFIED_BY_MEMBER", dec_self.reasons)

        # Sybil verifier sharing entity:B key fingerprint also blocked
        k.apply_event(
            Event(
                "prf-sybil",
                EventKind.SUBMIT_PROOF,
                {
                    "proof_id": "proof-sybil",
                    "source_id": "src-1",
                    "verifier_id": "verifier-sybil-b",
                    "action": "publish_emergence",
                    "resource": "cosmos:relation",
                    "verified": True,
                },
            )
        )
        req_sybil_ver = ActionRequest(
            request_id="req-sybil-ver",
            actor_id="actor-alice",
            action="publish_emergence",
            resource="cosmos:relation",
            proof_id="proof-sybil",
            authority_id="auth-1",
            permission_id="perm-1",
            relation_id="rel:AB",
        )
        dec_sybil = k.evaluate_gate(req_sybil_ver)
        self.assertEqual(dec_sybil.verdict, Verdict.DENY)
        self.assertIn("RELATION_MEMBER_VERIFIER_SYBIL", dec_sybil.reasons)

        # Independent verifier succeeds for both proposition promotion and Gate execution
        k.apply_event(
            Event(
                "prf-ok",
                EventKind.SUBMIT_PROOF,
                {
                    "proof_id": "proof-ok",
                    "source_id": "src-1",
                    "verifier_id": "verifier-bob",
                    "action": "publish_emergence",
                    "resource": "cosmos:relation",
                    "verified": True,
                },
            )
        )
        k.apply_event(
            Event(
                "prom-rel",
                EventKind.PROMOTE_PROPOSITION,
                {"proposition_id": "prop:rel-ab", "proof_id": "proof-ok"},
            )
        )
        req_ok = ActionRequest(
            request_id="req-ok",
            actor_id="actor-alice",
            action="publish_emergence",
            resource="cosmos:relation",
            proof_id="proof-ok",
            authority_id="auth-1",
            permission_id="perm-1",
            proposition_id="prop:rel-ab",
            relation_id="rel:AB",
        )
        dec_ok = k.evaluate_gate(req_ok)
        self.assertEqual(dec_ok.verdict, Verdict.ALLOW)
        self.assertEqual(k.execute_action(req_ok, dec_ok), "EXECUTED:req-ok:publish_emergence")

    def test_07_reproducibility_refutation_and_contest_reopen_proposition(self) -> None:
        k = HardenedSupelaKernel()
        _seed_base_gate_context(k)
        cond = {"seed": 42}
        k.apply_event(
            Event(
                "reg-rel",
                EventKind.REGISTER_RELATION,
                {"relation_id": "rel:rep", "entity_a": "entity:A", "entity_b": "entity:B"},
            )
        )
        k.apply_event(
            Event(
                "test-1",
                EventKind.TEST_RELATIONAL_EMERGENCE,
                {
                    "relation_id": "rel:rep",
                    "conditions_a": cond,
                    "conditions_b": cond,
                    "conditions_relation": cond,
                    "possibilities_a": ["a1"],
                    "possibilities_b": ["b1"],
                    "possibilities_relation": ["a1", "b1", "em:x"],
                    "proposition_id": "prop:rep",
                },
            )
        )
        k.apply_event(
            Event("prom-1", EventKind.PROMOTE_PROPOSITION, {"proposition_id": "prop:rep", "proof_id": "proof-1"})
        )
        req = ActionRequest(
            request_id="req-rep",
            actor_id="actor-alice",
            action="publish_emergence",
            resource="cosmos:relation",
            proof_id="proof-1",
            authority_id="auth-1",
            permission_id="perm-1",
            proposition_id="prop:rep",
            relation_id="rel:rep",
        )
        self.assertEqual(k.evaluate_gate(req).verdict, Verdict.ALLOW)

        # Re-test under identical C where A or B independently reproduces em:x -> NOT_ESTABLISHED & prop reopened
        k.apply_event(
            Event(
                "test-2",
                EventKind.TEST_RELATIONAL_EMERGENCE,
                {
                    "relation_id": "rel:rep",
                    "conditions_a": cond,
                    "conditions_b": cond,
                    "conditions_relation": cond,
                    "possibilities_a": ["a1", "em:x"],
                    "possibilities_b": ["b1"],
                    "possibilities_relation": ["a1", "b1", "em:x"],
                },
            )
        )
        snap = k.state_snapshot()
        self.assertEqual(snap["relations"]["rel:rep"]["status"], EmergenceStatus.NOT_ESTABLISHED.value)
        self.assertEqual(snap["propositions"]["prop:rep"]["status"], EpistemicStatus.HYPOTHETICAL.value)
        self.assertIsNone(snap["propositions"]["prop:rep"]["linked_proof_id"])
        self.assertEqual(
            snap["propositions"]["prop:rep"]["history"][-1]["action"],
            "REOPENED_EMERGENCE_NOT_ESTABLISHED",
        )
        self.assertEqual(k.evaluate_gate(req).verdict, Verdict.DENY)

        # Re-witness, re-promote, then CONTEST_RELATION -> REFUTED & reopened
        k.apply_event(
            Event(
                "test-3",
                EventKind.TEST_RELATIONAL_EMERGENCE,
                {
                    "relation_id": "rel:rep",
                    "conditions_a": cond,
                    "conditions_b": cond,
                    "conditions_relation": cond,
                    "possibilities_a": ["a1"],
                    "possibilities_b": ["b1"],
                    "possibilities_relation": ["a1", "b1", "em:y"],
                },
            )
        )
        k.apply_event(
            Event("prom-2", EventKind.PROMOTE_PROPOSITION, {"proposition_id": "prop:rep", "proof_id": "proof-1"})
        )
        k.apply_event(
            Event(
                "contest-rel",
                EventKind.CONTEST_RELATION,
                {"relation_id": "rel:rep", "contester_id": "auditor:zoe", "reason": "artifact_leak"},
            )
        )
        snap2 = k.state_snapshot()
        self.assertEqual(snap2["relations"]["rel:rep"]["status"], EmergenceStatus.REFUTED.value)
        self.assertEqual(snap2["relations"]["rel:rep"]["emergent_witnesses"], [])
        self.assertEqual(snap2["propositions"]["prop:rep"]["status"], EpistemicStatus.HYPOTHETICAL.value)
        self.assertEqual(
            snap2["propositions"]["prop:rep"]["history"][-1]["action"],
            "REOPENED_RELATION_CONTESTED",
        )
        self.assertEqual(k.evaluate_gate(req).verdict, Verdict.DENY)

    def test_08_pi0_preserves_relational_openness_and_reflexive_rule_fails_closed(self) -> None:
        k = HardenedSupelaKernel()
        _seed_base_gate_context(k)
        delta_pi0 = k.apply_pi0("relational_zero")
        self.assertEqual(
            set(delta_pi0.changed_fields),
            {"Autorite", "Permission", "Action", "Suspension"},
        )

        # Under Pi0, relation registration and refutable testing remain open
        k.apply_event(
            Event(
                "reg-under-pi0",
                EventKind.REGISTER_RELATION,
                {"relation_id": "rel:pi0", "entity_a": "entity:A", "entity_b": "entity:B"},
            )
        )
        cond = {"phase": "pi0"}
        k.apply_event(
            Event(
                "test-under-pi0",
                EventKind.TEST_RELATIONAL_EMERGENCE,
                {
                    "relation_id": "rel:pi0",
                    "conditions_a": cond,
                    "conditions_b": cond,
                    "conditions_relation": cond,
                    "possibilities_a": ["a"],
                    "possibilities_b": ["b"],
                    "possibilities_relation": ["a", "b", "e:under-pi0"],
                },
            )
        )
        self.assertEqual(
            k.state_snapshot()["relations"]["rel:pi0"]["status"],
            EmergenceStatus.WITNESSED.value,
        )

        # Suspending rule:relational_emergence fails Gate closed even on an unlinked request
        k2 = HardenedSupelaKernel()
        _seed_base_gate_context(k2)
        k2.apply_event(
            Event(
                "susp-rel-rule",
                EventKind.SUSPEND_RULE,
                {"rule_id": "rule:relational_emergence", "reason": "meta_contest"},
            )
        )
        req = ActionRequest(
            request_id="req-rule",
            actor_id="actor-alice",
            action="publish_emergence",
            resource="cosmos:relation",
            proof_id="proof-1",
            authority_id="auth-1",
            permission_id="perm-1",
        )
        dec = k2.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.DENY)
        self.assertIn("REQUIRED_RULE_SUSPENDED:rule:relational_emergence", dec.reasons)

    def test_09_sqlite_persistence_and_tamper_detection_for_relations(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "kernel_cto05.db"
            k1 = HardenedSupelaKernel(storage_path=db_path)
            k1.apply_event(
                Event(
                    "reg-rel",
                    EventKind.REGISTER_RELATION,
                    {"relation_id": "rel:persist", "entity_a": "entity:A", "entity_b": "entity:B"},
                )
            )
            cond = {"cycle": 7}
            k1.apply_event(
                Event(
                    "test-rel",
                    EventKind.TEST_RELATIONAL_EMERGENCE,
                    {
                        "relation_id": "rel:persist",
                        "conditions_a": cond,
                        "conditions_b": cond,
                        "conditions_relation": cond,
                        "possibilities_a": ["a"],
                        "possibilities_b": ["b"],
                        "possibilities_relation": ["a", "b", "em:persisted"],
                        "proposition_id": "prop:persist",
                    },
                )
            )
            expected_hash = k1.state_hash()
            expected_relations = k1.state_snapshot()["relations"]
            k1.close()

            k2 = HardenedSupelaKernel(storage_path=db_path)
            self.assertEqual(k2.state_hash(), expected_hash)
            self.assertEqual(k2.state_snapshot()["relations"], expected_relations)
            self.assertTrue(k2.verify_trace_chain())
            k2.close()

            # Direct DB tampering of relations must trigger PersistenceTamperError
            conn = sqlite3.connect(str(db_path))
            try:
                raw_json = conn.execute("SELECT payload_json FROM snapshot WHERE id = 1").fetchone()[0]
                payload = json.loads(raw_json)
                payload["relations"]["rel:persist"]["emergent_witnesses"].append("forged:witness")
                conn.execute(
                    "UPDATE snapshot SET payload_json = ? WHERE id = 1",
                    (json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")),),
                )
                conn.commit()
            finally:
                conn.close()

            with self.assertRaises(PersistenceTamperError):
                HardenedSupelaKernel(storage_path=db_path)

    def test_10_concrete_supela_engine_cross_channel_emergence_bridge(self) -> None:
        if SupelaEngine is None or SensorDescriptor is None or ChannelReliability is None:
            self.skipTest("Sibling repository supela_windows_boot is not present; SupelaEngine bridge is not executed.")
        engine = SupelaEngine()
        for sid, domain in (("sensor_clock", "timing"), ("sensor_mem", "memory")):
            engine.register_sensor(
                SensorDescriptor(
                    sensor_id=sid,
                    domain=domain,
                    available=True,
                    reliability=ChannelReliability.CALIBRATED,
                    calibration_verified=True,
                    coverage_verified=True,
                )
            )
        raw_clock = engine.ingest_observation("sensor_clock", {"tick": 100}, "win:clock", obs_id="obs-c")
        raw_mem = engine.ingest_observation("sensor_mem", {"pages": 32}, "win:mem", obs_id="obs-m")

        cond = {"window_ms": 500, "host_mode": "boot"}
        rel_res = engine.evaluate_relational_emergence(
            relation_id="rel:clock_mem_drift",
            sensor_a_id="sensor_clock",
            sensor_b_id="sensor_mem",
            conditions_a=cond,
            conditions_b=cond,
            conditions_relation=cond,
            observe_a_fn=lambda _c: ["clock:monotonic_ok"],
            observe_b_fn=lambda _c: ["mem:allocation_ok"],
            observe_relation_fn=lambda _c: [
                "clock:monotonic_ok",
                "mem:allocation_ok",
                "delta:cross_channel_drift",
            ],
        )
        self.assertTrue(rel_res.emergence_established)

        kernel = HardenedSupelaKernel()
        _seed_base_gate_context(kernel, verifier_id="verifier-independent")
        sync1 = sync_epistemic_engine_to_kernel(
            engine,
            kernel,
            verifier_id="verifier-independent",
            action="publish_emergence",
            resource="cosmos:relation",
        )
        self.assertEqual(sync1["relations_synced"], 1)
        self.assertEqual(sync1["relations_contested"], 0)

        req = ActionRequest(
            request_id="req-bridge-rel",
            actor_id="actor-alice",
            action="publish_emergence",
            resource="cosmos:relation",
            proof_id="proof-1",
            authority_id="auth-1",
            permission_id="perm-1",
            relation_id="rel:clock_mem_drift",
        )
        dec1 = kernel.evaluate_gate(req)
        self.assertEqual(dec1.verdict, Verdict.ALLOW)
        self.assertEqual(kernel.execute_action(req, dec1), "EXECUTED:req-bridge-rel:publish_emergence")

        # Discredit sensor_clock -> raw O == O remains intact, bridge contests relation -> Gate DENY
        engine.revise_sensor_reliability(
            "sensor_clock",
            ChannelReliability.DISCREDITED,
            "Clock jitter compromised",
        )
        self.assertTrue(raw_clock.verify_integrity())
        self.assertTrue(raw_mem.verify_integrity())

        sync2 = sync_epistemic_engine_to_kernel(
            engine,
            kernel,
            verifier_id="verifier-independent",
            action="publish_emergence",
            resource="cosmos:relation",
        )
        self.assertEqual(sync2["relations_contested"], 1)
        dec2 = kernel.evaluate_gate(req)
        self.assertEqual(dec2.verdict, Verdict.DENY)
        self.assertIn("RELATION_EMERGENCE_NOT_WITNESSED:REFUTED", dec2.reasons)


if __name__ == "__main__":
    unittest.main()
