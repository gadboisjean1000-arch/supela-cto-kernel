"""CTO-16: Formal EaaS Engine (4 relations, weighted AND/OR clauses, Tarjan cycles, kernel-verified anchors, double reset)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from pack_envelope import (
    SCHEMA_PATH,
    build_mathematical_observables,
    build_non_math_observables,
    seal_envelope_dict,
    validate_envelope_against_schema,
)
from supela_kernel import (
    DEFAULT_UNPROVEN_ASSUMPTIONS,
    EaaSEngine,
    EaaSNodeKind,
    EaaSStatus,
    Event,
    EventKind,
    ExternalAnchor,
    FundamentalRightInviolableError,
    GovernanceLayer,
    HardenedSupelaKernel,
    SourceStatus,
    run_eaas_self_demo,
)


def _setup_kernel_for_anchor(
    *,
    issuer_role: str = "human_steward",
    verifier_role: str = "human_verifier",
    source_status: SourceStatus = SourceStatus.ACTIVE,
    proof_verified: bool = True,
) -> HardenedSupelaKernel:
    k = HardenedSupelaKernel(require_registered_principals=True)
    for pid, fp, role in (
        ("issuer-human", "fp-issuer-01", issuer_role),
        ("verifier-human", "fp-verifier-02", verifier_role),
        ("actor-human", "fp-actor-03", "human_actor"),
    ):
        k.apply_event(
            Event(
                f"reg-{pid}",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": pid, "key_fingerprint": fp, "role": role},
            )
        )
    k.apply_event(
        Event(
            "src-ext",
            EventKind.REGISTER_SOURCE,
            {"source_id": "src-ext", "origin": "external-lab", "status": source_status.value},
        )
    )
    k.apply_event(
        Event(
            "prf-ext",
            EventKind.SUBMIT_PROOF,
            {
                "proof_id": "prf-ext",
                "source_id": "src-ext",
                "verifier_id": "verifier-human",
                "action": "anchor_cycle",
                "resource": "cycle:AB",
                "claim": "independent-external-verification",
                "verified": proof_verified,
            },
        )
    )
    k.apply_event(
        Event(
            "auth-ext",
            EventKind.GRANT_AUTHORITY,
            {
                "authority_id": "auth-ext",
                "actor_id": "actor-human",
                "issuer_id": "issuer-human",
                "action": "anchor_cycle",
                "resource": "cycle:AB",
            },
        )
    )
    return k


class TestCTO16EaaSEngine(unittest.TestCase):
    """Verify all CTO-16 EaaS invariants and kernel integrations."""

    def test_01_epistemic_reset_and_alternative_path_survival(self) -> None:
        eng = EaaSEngine()
        eng.register_node("A", provenance=("lab:a",))
        eng.register_node("B", provenance=("lab:b",))
        eng.register_node("C", provenance=("lab:c",))
        eng.add_justification("A", "Z", clause_id="A_ET_B", weight=0.6, threshold=1.0, require_all=True)
        eng.add_justification("B", "Z", clause_id="A_ET_B", weight=0.4, threshold=1.0, require_all=True)
        eng.add_alternative_path("C", "Z", clause_id="C_ALT", weight=1.0, threshold=1.0)

        self.assertEqual(eng.get_node("Z").effective_status, EaaSStatus.ESTABLISHED)

        res_a = eng.epistemic_reset("A", "A withdrawn")
        self.assertEqual(res_a["new_status"], EaaSStatus.UNKNOWN.value)
        self.assertTrue(eng.get_node("A").structurally_available)
        self.assertFalse(eng.get_node("A").usable_as_proof)
        self.assertEqual(eng.get_node("Z").effective_status, EaaSStatus.ESTABLISHED)

        eng.epistemic_reset("C", "C also withdrawn")
        self.assertEqual(eng.get_node("Z").effective_status, EaaSStatus.UNKNOWN)
        self.assertFalse(eng.get_node("Z").usable_as_proof)
        self.assertGreaterEqual(len(eng.history_snapshot()), 5)

    def test_02_structural_reset_vs_epistemic_reset_separation(self) -> None:
        eng = EaaSEngine()
        eng.register_node("R", provenance=("infra:r",))
        eng.register_node("A", provenance=("proof:a",))
        eng.add_dependency("R", "Z")
        eng.add_justification("A", "Z", clause_id="CL_A", weight=1.0, threshold=0.5)

        self.assertEqual(eng.get_node("Z").effective_status, EaaSStatus.ESTABLISHED)
        self.assertTrue(eng.get_node("Z").structurally_available)

        res = eng.structural_reset("R", "R offline")
        self.assertEqual(res["reset_type"], "structural")
        self.assertFalse(eng.get_node("R").structurally_available)
        self.assertFalse(eng.get_node("Z").structurally_available)
        self.assertEqual(eng.get_node("Z").effective_status, EaaSStatus.STRUCTURALLY_UNAVAILABLE)
        self.assertFalse(eng.get_node("Z").usable_as_proof)
        # Proof A remains epistemically intact independently of R
        self.assertEqual(eng.get_node("A").effective_status, EaaSStatus.ESTABLISHED)

        eng.restore_structural("R", "R online")
        self.assertEqual(eng.get_node("Z").effective_status, EaaSStatus.ESTABLISHED)
        self.assertTrue(eng.get_node("Z").usable_as_proof)

    def test_03_invalidation_requires_active_established_invalidator(self) -> None:
        eng = EaaSEngine()
        eng.register_node("A", provenance=("src:a",))
        eng.register_node("X", declared_status=EaaSStatus.UNKNOWN, provenance=("counter:x",))
        eng.add_justification("A", "Z", clause_id="CL_A", weight=1.0, threshold=0.5)
        eng.add_invalidation("X", "Z")

        # X is UNKNOWN -> does not contradict Z
        self.assertEqual(eng.get_node("Z").effective_status, EaaSStatus.ESTABLISHED)

        # Activate X -> Z turns CONTRADICTORY and loses proof usability without erasure
        eng.set_declared_status("X", EaaSStatus.ESTABLISHED, reason="counterproof_confirmed")
        self.assertEqual(eng.get_node("Z").effective_status, EaaSStatus.CONTRADICTORY)
        self.assertFalse(eng.get_node("Z").usable_as_proof)
        self.assertTrue(eng.get_node("Z").structurally_available)

    def test_04_weighted_clauses_threshold_and_require_all_modes(self) -> None:
        # Mode 1: weighted threshold without require_all
        eng1 = EaaSEngine()
        eng1.register_node("A")
        eng1.register_node("B")
        eng1.add_justification("A", "Z", clause_id="AB", weight=0.6, threshold=0.7, require_all=False)
        eng1.add_justification("B", "Z", clause_id="AB", weight=0.4, threshold=0.7, require_all=False)
        self.assertEqual(eng1.get_node("Z").effective_status, EaaSStatus.ESTABLISHED)
        eng1.epistemic_reset("A", "drop A leaving 0.4 < 0.7")
        self.assertEqual(eng1.get_node("Z").effective_status, EaaSStatus.UNKNOWN)

        # Mode 2: require_all=True fails if any member is missing even when sum >= threshold
        eng2 = EaaSEngine()
        eng2.register_node("A")
        eng2.register_node("B")
        eng2.add_justification("A", "Z", clause_id="AB_STRICT", weight=0.8, threshold=0.7, require_all=True)
        eng2.add_justification("B", "Z", clause_id="AB_STRICT", weight=0.2, threshold=0.7, require_all=True)
        self.assertEqual(eng2.get_node("Z").effective_status, EaaSStatus.ESTABLISHED)
        eng2.epistemic_reset("B", "drop minor member")
        self.assertEqual(eng2.get_node("Z").effective_status, EaaSStatus.UNKNOWN)

    def test_05_tarjan_unanchored_cycle_cannot_self_validate(self) -> None:
        eng = EaaSEngine()
        eng.register_node("C", kind=EaaSNodeKind.DERIVED)
        eng.register_node("D", kind=EaaSNodeKind.DERIVED)
        eng.add_justification("C", "D", clause_id="C_TO_D", weight=1.0, threshold=0.7)
        eng.add_justification("D", "C", clause_id="D_TO_C", weight=1.0, threshold=0.7)

        self.assertEqual(eng.get_node("C").effective_status, EaaSStatus.UNKNOWN)
        self.assertEqual(eng.get_node("D").effective_status, EaaSStatus.UNKNOWN)
        self.assertFalse(eng.get_node("C").usable_as_proof)
        self.assertFalse(eng.get_node("D").usable_as_proof)

        cycles = [c for c in eng.analyze_cycles() if c.is_cyclic]
        self.assertEqual(len(cycles), 1)
        self.assertEqual(cycles[0].nodes, ("C", "D"))
        self.assertFalse(cycles[0].anchored)
        self.assertEqual(cycles[0].color_code, "red")

    def test_06_anchored_cycle_declarative_vs_unanchored_cycle(self) -> None:
        eng = EaaSEngine()
        eng.add_justification("A", "B", clause_id="AB", weight=1.0, threshold=0.7)
        eng.add_justification("B", "A", clause_id="BA", weight=1.0, threshold=0.7)
        eng.add_justification("B", "Z", clause_id="BZ", weight=1.0, threshold=0.7)
        eng.add_justification("C", "D", clause_id="CD", weight=1.0, threshold=0.7)
        eng.add_justification("D", "C", clause_id="DC", weight=1.0, threshold=0.7)

        eng.add_external_anchor(
            ExternalAnchor(
                anchor_id="EXT-1",
                target_id="A",
                status=EaaSStatus.ESTABLISHED,
                weight=1.0,
                provenance="preuve-externe-demo",
                scope="cycle A-B",
                verified=True,
            )
        )
        self.assertEqual(eng.get_node("A").effective_status, EaaSStatus.ESTABLISHED)
        self.assertEqual(eng.get_node("B").effective_status, EaaSStatus.ESTABLISHED)
        self.assertEqual(eng.get_node("Z").effective_status, EaaSStatus.ESTABLISHED)
        self.assertEqual(eng.get_node("C").effective_status, EaaSStatus.UNKNOWN)
        self.assertEqual(eng.get_node("D").effective_status, EaaSStatus.UNKNOWN)

        cycles = {c.nodes: c for c in eng.analyze_cycles() if c.is_cyclic}
        self.assertEqual(cycles[("A", "B")].color_code, "green")
        self.assertEqual(cycles[("A", "B")].effective_authority_bound, 1.0)
        self.assertEqual(cycles[("C", "D")].color_code, "red")

    def test_07_genealogical_path_independence_false_and_true(self) -> None:
        eng = EaaSEngine()
        eng.register_node("P")
        eng.add_justification("P", "A", clause_id="PA", weight=1.0, threshold=0.5)
        eng.add_justification("P", "B", clause_id="PB", weight=1.0, threshold=0.5)
        eng.add_justification("A", "Z", clause_id="VIA_A", weight=1.0, threshold=0.5)
        eng.add_justification("B", "Z", clause_id="VIA_B", weight=1.0, threshold=0.5)

        rep_false = eng.check_path_independence("VIA_A", "VIA_B")
        self.assertFalse(rep_false.independent)
        self.assertEqual(rep_false.shared_lineage, ("P",))

        eng.register_node("C")
        eng.register_node("D")
        eng.add_justification("C", "W", clause_id="VIA_C", weight=1.0, threshold=0.5)
        eng.add_justification("D", "W", clause_id="VIA_D", weight=1.0, threshold=0.5)
        rep_true = eng.check_path_independence("VIA_C", "VIA_D")
        self.assertTrue(rep_true.independent)
        self.assertEqual(rep_true.shared_lineage, ())

    def test_08_kernel_verified_anchor_lock_rejects_unverified_ai_refuted_and_in_cycle(self) -> None:
        # 1. Bare verified=True without kernel records fails when kernel is bound
        k1 = _setup_kernel_for_anchor()
        eng1 = EaaSEngine(kernel=k1)
        eng1.add_justification("A", "B", clause_id="AB", weight=1.0, threshold=0.7)
        eng1.add_justification("B", "A", clause_id="BA", weight=1.0, threshold=0.7)
        eng1.add_external_anchor(
            ExternalAnchor(
                anchor_id="EXT-BARE",
                target_id="A",
                weight=1.0,
                provenance="bare-claim",
                verified=True,
            )
        )
        self.assertEqual(eng1.get_node("A").effective_status, EaaSStatus.UNKNOWN)
        cyc1 = [c for c in eng1.analyze_cycles() if c.is_cyclic][0]
        self.assertFalse(cyc1.anchored)
        self.assertEqual(cyc1.anchor_results[0].verification_mode, "KERNEL_VERIFIED_STRICT")

        # 2. AI principal as verifier is rejected by CTO-06, and revoked verifier is rejected by EaaS
        with self.assertRaises(ValueError):
            _setup_kernel_for_anchor(verifier_role="ai")

        k_rev = _setup_kernel_for_anchor()
        k_rev.apply_event(Event("rev-ver", EventKind.REVOKE_PRINCIPAL, {"principal_id": "verifier-human"}))
        eng_ai = EaaSEngine(kernel=k_rev)
        eng_ai.add_justification("A", "B", clause_id="AB", weight=1.0, threshold=0.7)
        eng_ai.add_justification("B", "A", clause_id="BA", weight=1.0, threshold=0.7)
        eng_ai.add_external_anchor(
            ExternalAnchor(
                anchor_id="EXT-REVOKED",
                target_id="A",
                weight=1.0,
                provenance="revoked-verifier",
                verified=True,
                source_id="src-ext",
                proof_id="prf-ext",
                authority_id="auth-ext",
            )
        )
        self.assertEqual(eng_ai.get_node("A").effective_status, EaaSStatus.UNKNOWN)
        cyc_ai = [c for c in eng_ai.analyze_cycles() if c.is_cyclic][0]
        self.assertIn("ANCHOR_AI_OR_INACTIVE_PRINCIPAL_FORBIDDEN", cyc_ai.anchor_results[0].reasons)

        # 3. Anchor whose origin_lineage intersects cycle fails independence
        eng_lin = EaaSEngine(kernel=k1)
        eng_lin.add_justification("A", "B", clause_id="AB", weight=1.0, threshold=0.7)
        eng_lin.add_justification("B", "A", clause_id="BA", weight=1.0, threshold=0.7)
        eng_lin.add_external_anchor(
            ExternalAnchor(
                anchor_id="EXT-CIRCULAR",
                target_id="A",
                weight=1.0,
                provenance="circular-origin",
                verified=True,
                source_id="src-ext",
                proof_id="prf-ext",
                authority_id="auth-ext",
                origin_lineage=("B",),
            )
        )
        cyc_lin = [c for c in eng_lin.analyze_cycles() if c.is_cyclic][0]
        self.assertFalse(cyc_lin.anchored)
        self.assertIn("ANCHOR_NOT_INDEPENDENT_OF_CYCLE", cyc_lin.anchor_results[0].reasons)

        # 4. Valid anchor unlocked -> then REFUTE_SOURCE and Pi0 drop cycle back to UNKNOWN
        eng_dyn = EaaSEngine(kernel=k1)
        eng_dyn.add_justification("A", "B", clause_id="AB", weight=1.0, threshold=0.7)
        eng_dyn.add_justification("B", "A", clause_id="BA", weight=1.0, threshold=0.7)
        eng_dyn.add_external_anchor(
            ExternalAnchor(
                anchor_id="EXT-VALID",
                target_id="A",
                weight=1.0,
                provenance="kernel-verified",
                verified=True,
                source_id="src-ext",
                proof_id="prf-ext",
                authority_id="auth-ext",
            )
        )
        self.assertEqual(eng_dyn.get_node("A").effective_status, EaaSStatus.ESTABLISHED)
        k1.apply_pi0("emergency_stop")
        eng_dyn.recalculate(reason="after_pi0")
        self.assertEqual(eng_dyn.get_node("A").effective_status, EaaSStatus.UNKNOWN)

        k2 = _setup_kernel_for_anchor()
        eng_ref = EaaSEngine(kernel=k2)
        eng_ref.add_justification("A", "B", clause_id="AB", weight=1.0, threshold=0.7)
        eng_ref.add_justification("B", "A", clause_id="BA", weight=1.0, threshold=0.7)
        eng_ref.add_external_anchor(
            ExternalAnchor(
                anchor_id="EXT-VALID-2",
                target_id="A",
                weight=1.0,
                provenance="kernel-verified",
                verified=True,
                source_id="src-ext",
                proof_id="prf-ext",
                authority_id="auth-ext",
            )
        )
        self.assertEqual(eng_ref.get_node("A").effective_status, EaaSStatus.ESTABLISHED)
        k2.apply_event(Event("ref-ext", EventKind.REFUTE_SOURCE, {"source_id": "src-ext"}))
        eng_ref.recalculate(reason="after_source_refuted")
        self.assertEqual(eng_ref.get_node("A").effective_status, EaaSStatus.UNKNOWN)

    def test_09_kernel_verified_anchor_lock_accepts_valid_independent_anchor(self) -> None:
        k = _setup_kernel_for_anchor()
        eng = EaaSEngine(kernel=k)
        eng.add_justification("A", "B", clause_id="AB", weight=1.0, threshold=0.7)
        eng.add_justification("B", "A", clause_id="BA", weight=1.0, threshold=0.7)
        eng.add_external_anchor(
            ExternalAnchor(
                anchor_id="EXT-STRICT-1",
                target_id="A",
                weight=0.95,
                provenance="external-sovereign-lab",
                scope="cycle A-B",
                verified=True,
                source_id="src-ext",
                proof_id="prf-ext",
                authority_id="auth-ext",
                origin_lineage=("external:nist-trace",),
            )
        )
        self.assertEqual(eng.get_node("A").effective_status, EaaSStatus.ESTABLISHED)
        self.assertEqual(eng.get_node("B").effective_status, EaaSStatus.ESTABLISHED)
        cyc = [c for c in eng.analyze_cycles() if c.is_cyclic][0]
        self.assertTrue(cyc.anchored)
        self.assertEqual(cyc.color_code, "green")
        self.assertEqual(cyc.anchor_results[0].verification_mode, "KERNEL_VERIFIED_STRICT")

    def test_10_fundamental_rights_supremacy_and_plural_jurisdictions(self) -> None:
        eng = EaaSEngine()
        eng.register_node("dignity:human", is_fundamental_right=True, jurisdiction="plural:universal")
        eng.register_node("op:endpoint_alpha", jurisdiction="qc:ca", layer=GovernanceLayer.OPERATIONAL_PERMISSIONS)
        eng.register_node("op:endpoint_beta", jurisdiction="eu:fr", layer=GovernanceLayer.OPERATIONAL_PERMISSIONS)

        rev = eng.revoke_operational_permission("perm-alpha", "op:endpoint_alpha", "policy_rotation")
        self.assertIn("dignity:human", rev["fundamental_rights_intact"])
        self.assertEqual(eng.get_node("dignity:human").effective_status, EaaSStatus.ESTABLISHED)
        self.assertEqual(eng.get_node("op:endpoint_alpha").jurisdiction, "qc:ca")
        self.assertEqual(eng.get_node("op:endpoint_beta").jurisdiction, "eu:fr")

        with self.assertRaises(FundamentalRightInviolableError):
            eng.revoke_operational_permission("perm-bad", "dignity:human", "forbidden")
        with self.assertRaises(FundamentalRightInviolableError):
            eng.epistemic_reset("dignity:human", "forbidden")
        with self.assertRaises(FundamentalRightInviolableError):
            eng.structural_reset("dignity:human", "forbidden")

    def test_11_4d_history_hash_chain_integrity_and_audit_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir)
            rep = run_eaas_self_demo(out_dir)
            self.assertTrue(rep["history_chain_valid"])
            self.assertGreaterEqual(len(rep["honest_limits"]), 3)
            self.assertTrue((out_dir / "eaas_audit.json").is_file())
            self.assertTrue((out_dir / "eaas_audit.md").is_file())
            md_text = (out_dir / "eaas_audit.md").read_text(encoding="utf-8")
            self.assertIn("Rapport d'audit EaaS (CTO-16)", md_text)
            self.assertIn("Limites honnêtes", md_text)

    def test_12_envelope_cto16_dimension(self) -> None:
        obs = build_non_math_observables(
            {"status": "PASS", "counts": {}, "invariants": {}, "relational_emergence": {}, "reopening": {}, "kernel_governance": {}}
        )
        dims = {entry["dimension"] for entry in obs["unsaid_dimensions_surfaced"]}
        self.assertIn("Moteur formel EaaS (4 relations, cycles Tarjan, ancrages verifies, double Reset)", dims)

        payload = {
            "schema_version": "supela-proof-envelope/v1",
            "generated_utc": "2026-12-07T11:15:00+00:00",
            "kernel_version": "1.13.0",
            "overall_status": "PASS",
            "manifests": {
                "kernel_manifest_id": "SUPELA-CTO-KERNEL-v1.13.0",
                "kernel_bundle_sha256": "1" * 64,
                "kernel_verified_files": 51,
                "boot_manifest_id": "SUPELA-WINDOWS-BOOT-v0.13.0",
                "boot_bundle_sha256": "2" * 64,
                "boot_verified_files": 14,
            },
            "raw_command_evidence": [
                {
                    "name": "sample",
                    "command": "python -I seal_manifest.py --verify",
                    "cwd": str(SCHEMA_PATH.parent),
                    "exit_code": 0,
                    "stdout_sha256": "3" * 64,
                    "stderr_sha256": "4" * 64,
                    "stdout_lines": 1,
                    "ts": 1.0,
                }
            ],
            "mathematical_information_observables": build_mathematical_observables(),
            "supela_non_math_observables": obs,
            "unproven_assumptions": list(DEFAULT_UNPROVEN_ASSUMPTIONS),
        }
        sealed = seal_envelope_dict(payload)
        self.assertEqual(validate_envelope_against_schema(sealed), [])


if __name__ == "__main__":
    unittest.main()
