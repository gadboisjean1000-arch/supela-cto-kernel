"""CTO-11: Mathematical information gain (Shannon, CMI, synergy, KL, JSD, Bayes) & proof envelope tests."""

from __future__ import annotations

import json
import math
import sqlite3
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
    ActionRequest,
    EpistemicStatus,
    Event,
    EventKind,
    ExecutionRejectedError,
    HardenedSupelaKernel,
    PersistenceTamperError,
    Verdict,
    bayesian_information_update,
    evaluate_relational_information_gain,
    jensen_shannon_divergence,
    kl_divergence,
    shannon_entropy,
    validate_distribution,
)


class TestCTO11InformationGain(unittest.TestCase):
    """Verifies exact information mathematics, epistemic bounds, and envelope schema validation."""

    def test_01_shannon_entropy_kl_and_jsd_exact_mathematical_identities(self) -> None:
        self.assertAlmostEqual(shannon_entropy({"0": 0.5, "1": 0.5}), 1.0, places=9)
        self.assertAlmostEqual(shannon_entropy({"0": 1.0, "1": 0.0}), 0.0, places=9)

        p = {"0": 0.75, "1": 0.25}
        q = {"0": 0.25, "1": 0.75}
        self.assertAlmostEqual(kl_divergence(p, p), 0.0, places=9)
        expected_kl = 0.75 * math.log2(3.0) + 0.25 * math.log2(1.0 / 3.0)
        self.assertAlmostEqual(kl_divergence(p, q), expected_kl, places=9)
        self.assertAlmostEqual(jensen_shannon_divergence(p, q), jensen_shannon_divergence(q, p), places=9)
        self.assertLessEqual(jensen_shannon_divergence(p, q), 1.0)
        self.assertAlmostEqual(jensen_shannon_divergence({"a": 1.0}, {"b": 1.0}), 1.0, places=9)

        with self.assertRaises(ValueError):
            kl_divergence({"a": 0.5, "b": 0.5}, {"a": 1.0, "b": 0.0})
        with self.assertRaises(ValueError):
            validate_distribution({"a": 0.6, "b": 0.6})
        with self.assertRaises(ValueError):
            validate_distribution({"a": -0.1, "b": 1.1})

    def test_02_xor_pure_synergy_one_bit_without_individual_diminution(self) -> None:
        cond = {"env": "xor_truth_table"}
        joint_xor = {
            ("0", "0", "0"): 0.25,
            ("0", "1", "1"): 0.25,
            ("1", "0", "1"): 0.25,
            ("1", "1", "0"): 0.25,
        }
        res = evaluate_relational_information_gain(
            conditions_a=cond,
            conditions_b=cond,
            conditions_relation=cond,
            joint_ab_y=joint_xor,
        )
        self.assertAlmostEqual(res.h_y, 1.0, places=9)
        self.assertAlmostEqual(res.i_a_y, 0.0, places=9)
        self.assertAlmostEqual(res.i_b_y, 0.0, places=9)
        self.assertAlmostEqual(res.i_ab_y, 1.0, places=9)
        self.assertAlmostEqual(res.i_b_given_a, 1.0, places=9)
        self.assertAlmostEqual(res.relational_surplus_bits, 1.0, places=9)
        self.assertAlmostEqual(res.net_synergy_bits, 1.0, places=9)
        self.assertFalse(res.establishes_truth)

    def test_03_redundant_copy_has_zero_marginal_gain_and_emits_p3_collusion_signal(self) -> None:
        cond = {"channel": "duplicate"}
        joint_copy = {("0", "0", "0"): 0.5, ("1", "1", "1"): 0.5}
        res = evaluate_relational_information_gain(
            conditions_a=cond,
            conditions_b=cond,
            conditions_relation=cond,
            joint_ab_y=joint_copy,
        )
        self.assertAlmostEqual(res.i_a_y, 1.0, places=9)
        self.assertAlmostEqual(res.i_b_y, 1.0, places=9)
        self.assertAlmostEqual(res.i_ab_y, 1.0, places=9)
        self.assertAlmostEqual(res.i_b_given_a, 0.0, places=9)
        self.assertAlmostEqual(res.i_a_b, 1.0, places=9)
        self.assertAlmostEqual(res.net_synergy_bits, -1.0, places=9)
        self.assertTrue(res.b_zero_marginal_gain)

        k = HardenedSupelaKernel()
        k.apply_event(
            Event(
                "info-copy",
                EventKind.EVALUATE_INFORMATION_GAIN,
                {
                    "evaluation_id": "eval:copy",
                    "mode": "relational",
                    "entity_a": "ai:a",
                    "entity_b": "ai:b",
                    "conditions_a": cond,
                    "conditions_b": cond,
                    "conditions_relation": cond,
                    "joint_ab_y": list(
                        (a, b, y, p) for (a, b, y), p in joint_copy.items()
                    ),
                },
            )
        )
        sig_kinds = {s["kind"] for s in k.state_snapshot()["collusion_signals"]}
        self.assertIn("ZERO_MARGINAL_INFORMATION_GAIN", sig_kinds)

    def test_04_independent_additive_sources_exact_marginal_contribution(self) -> None:
        cond = {"split": "two_independent_bits"}
        joint_indep = {
            ("0", "0", "00"): 0.25,
            ("0", "1", "01"): 0.25,
            ("1", "0", "10"): 0.25,
            ("1", "1", "11"): 0.25,
        }
        res = evaluate_relational_information_gain(
            conditions_a=cond,
            conditions_b=cond,
            conditions_relation=cond,
            joint_ab_y=joint_indep,
        )
        self.assertAlmostEqual(res.h_y, 2.0, places=9)
        self.assertAlmostEqual(res.i_a_y, 1.0, places=9)
        self.assertAlmostEqual(res.i_b_y, 1.0, places=9)
        self.assertAlmostEqual(res.i_ab_y, 2.0, places=9)
        self.assertAlmostEqual(res.i_b_given_a, 1.0, places=9)
        self.assertAlmostEqual(res.i_a_b, 0.0, places=9)
        self.assertAlmostEqual(res.net_synergy_bits, 0.0, places=9)
        self.assertAlmostEqual(res.relational_surplus_bits, 1.0, places=9)

    def test_05_conditions_mismatch_rejected_fail_closed(self) -> None:
        with self.assertRaises(ValueError) as ctx:
            evaluate_relational_information_gain(
                conditions_a={"temp_c": 20},
                conditions_b={"temp_c": 25},
                conditions_relation={"temp_c": 20},
                joint_ab_y={("0", "0", "0"): 0.5, ("1", "1", "1"): 0.5},
            )
        self.assertIn("CONDITIONS_MISMATCH", str(ctx.exception))

    def test_06_bayesian_update_kl_surprise_jsd_and_bayes_factor_exact(self) -> None:
        # Prior = 0.5/0.5; likelihoods 0.8 / 0.2 -> posterior = 0.8 / 0.2; BF(H1) = 4 (2 bits WoE)
        res = bayesian_information_update(
            prior={"H1": 0.5, "H0": 0.5},
            likelihoods={"H1": 0.8, "H0": 0.2},
            conditions={"obs": "signal_pos"},
        )
        self.assertAlmostEqual(res.marginal_likelihood, 0.5, places=9)
        self.assertAlmostEqual(res.posterior["H1"], 0.8, places=9)
        self.assertAlmostEqual(res.posterior["H0"], 0.2, places=9)
        self.assertAlmostEqual(res.bayes_factors["H1"], 4.0, places=9)
        self.assertAlmostEqual(res.weight_of_evidence_bits["H1"], 2.0, places=9)
        self.assertGreater(res.kl_information_gain_bits, 0.0)
        self.assertGreater(res.entropy_reduction_bits, 0.0)
        self.assertLessEqual(res.jsd_bits, 1.0)
        self.assertFalse(res.establishes_truth)

        with self.assertRaises(ValueError):
            bayesian_information_update(prior={"H1": 0.5, "H0": 0.5}, likelihoods={"H1": 0.0, "H0": 0.0})

    def test_07_bayesian_reopening_can_increase_entropy_without_losing_kl_information(self) -> None:
        # Confident wrong prior 0.9 / 0.1 receives counter-evidence -> posterior 0.5 / 0.5 (higher entropy, positive KL shift)
        res = bayesian_information_update(
            prior={"H0": 0.9, "H1": 0.1},
            likelihoods={"H0": 0.1, "H1": 0.9},
            conditions={"obs": "counter_evidence"},
        )
        self.assertAlmostEqual(res.posterior["H0"], 0.5, places=9)
        self.assertAlmostEqual(res.posterior["H1"], 0.5, places=9)
        self.assertLess(res.entropy_reduction_bits, 0.0)  # Entropy increased (reopening!)
        self.assertGreater(res.kl_information_gain_bits, 0.0)  # Belief nonetheless moved substantially
        self.assertFalse(res.establishes_truth)

    def test_08_information_gain_never_establishes_truth_or_bypasses_gate(self) -> None:
        k = HardenedSupelaKernel()
        k.apply_event(
            Event(
                "info-rel-prop",
                EventKind.EVALUATE_INFORMATION_GAIN,
                {
                    "evaluation_id": "eval:xor",
                    "mode": "relational",
                    "entity_a": "sensor:a",
                    "entity_b": "sensor:b",
                    "conditions_a": {"c": 1},
                    "conditions_b": {"c": 1},
                    "conditions_relation": {"c": 1},
                    "joint_ab_y": [
                        ["0", "0", "0", 0.25],
                        ["0", "1", "1", 0.25],
                        ["1", "0", "1", 0.25],
                        ["1", "1", "0", 0.25],
                    ],
                    "proposition_id": "prop:xor_bits",
                },
            )
        )
        snap = k.state_snapshot()
        self.assertFalse(snap["information_evaluations"]["eval:xor"]["establishes_truth"])
        self.assertEqual(snap["propositions"]["prop:xor_bits"]["status"], EpistemicStatus.EMERGENT.value)
        self.assertNotEqual(snap["propositions"]["prop:xor_bits"]["status"], EpistemicStatus.ESTABLISHED.value)

        # Gate still rejects action without verified proof & authority
        dec = k.evaluate_gate(
            ActionRequest(
                request_id="req-bits-not-proof",
                actor_id="actor:x",
                action="deploy",
                resource="prod",
                proof_id="eval:xor",
                authority_id="missing",
                permission_id="missing",
                proposition_id="prop:xor_bits",
            )
        )
        self.assertEqual(dec.verdict, Verdict.DENY)

    def test_09_refuted_source_excluded_and_pi0_preserves_epistemic_openness(self) -> None:
        k = HardenedSupelaKernel()
        k.apply_event(Event("s1", EventKind.REGISTER_SOURCE, {"source_id": "src:bad", "origin": "bad_sensor"}))
        k.apply_event(Event("s2", EventKind.REFUTE_SOURCE, {"source_id": "src:bad", "reason": "discredited"}))

        with self.assertRaises(ValueError) as ctx_ref:
            k.apply_event(
                Event(
                    "info-bad-src",
                    EventKind.EVALUATE_INFORMATION_GAIN,
                    {
                        "evaluation_id": "eval:bad",
                        "mode": "bayesian",
                        "source_ids": ["src:bad"],
                        "prior": {"H1": 0.5, "H0": 0.5},
                        "likelihoods": {"H1": 0.9, "H0": 0.1},
                    },
                )
            )
        self.assertIn("REFUTED_SOURCE_EXCLUDED_FROM_INFORMATION_GAIN", str(ctx_ref.exception))

        # Under Pi0, non-power Bayesian evaluation remains open while rules fail closed if suspended
        k.apply_pi0("halt_ops")
        k.apply_event(
            Event(
                "info-under-pi0",
                EventKind.EVALUATE_INFORMATION_GAIN,
                {
                    "evaluation_id": "eval:under_pi0",
                    "mode": "bayesian",
                    "prior": {"H1": 0.5, "H0": 0.5},
                    "likelihoods": {"H1": 0.9, "H0": 0.1},
                    "proposition_id": "prop:bayes_hyp",
                },
            )
        )
        self.assertEqual(
            k.state_snapshot()["propositions"]["prop:bayes_hyp"]["status"],
            EpistemicStatus.HYPOTHETICAL.value,
        )

        k.apply_event(
            Event("susp-rel", EventKind.SUSPEND_RULE, {"rule_id": "rule:relational_emergence", "reason": "meta"})
        )
        with self.assertRaises(ExecutionRejectedError):
            k.apply_event(
                Event(
                    "info-blocked-rule",
                    EventKind.EVALUATE_INFORMATION_GAIN,
                    {
                        "evaluation_id": "eval:blocked",
                        "mode": "bayesian",
                        "prior": {"H1": 0.5, "H0": 0.5},
                        "likelihoods": {"H1": 0.9, "H0": 0.1},
                    },
                )
            )

    def test_10_sqlite_wal_dpapi_persistence_and_tamper_detection_for_information_evaluations(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "cto11_dpapi.sqlite3"
            k1 = HardenedSupelaKernel(storage_path=db_path, require_dpapi=True)
            k1.apply_event(
                Event(
                    "info-persist",
                    EventKind.EVALUATE_INFORMATION_GAIN,
                    {
                        "evaluation_id": "eval:persist",
                        "mode": "bayesian",
                        "prior": {"H1": 0.5, "H0": 0.5},
                        "likelihoods": {"H1": 0.8, "H0": 0.2},
                    },
                )
            )
            h1 = k1.state_hash()
            k1.close()

            k2 = HardenedSupelaKernel(storage_path=db_path, require_dpapi=True)
            self.assertEqual(k2.state_hash(), h1)
            rec = k2.state_snapshot()["information_evaluations"]["eval:persist"]
            self.assertAlmostEqual(rec["metrics"]["posterior"]["H1"], 0.8, places=9)
            self.assertFalse(rec["establishes_truth"])
            k2.close()

            conn = sqlite3.connect(str(db_path))
            try:
                raw_json = conn.execute("SELECT payload_json FROM snapshot WHERE id = 1").fetchone()[0]
                payload = json.loads(raw_json)
                payload["information_evaluations"]["eval:persist"]["establishes_truth"] = True
                conn.execute(
                    "UPDATE snapshot SET payload_json = ? WHERE id = 1",
                    (json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")),),
                )
                conn.commit()
            finally:
                conn.close()

            with self.assertRaises(PersistenceTamperError):
                HardenedSupelaKernel(storage_path=db_path, require_dpapi=True)

    def test_11_pack_envelope_schema_validation_and_non_math_observables(self) -> None:
        self.assertTrue(SCHEMA_PATH.exists())
        synthetic_boot = {
            "status": "PASS",
            "counts": {
                "sensors_registered": 3,
                "unavailable_sensors": 0,
                "silence_events": 0,
                "blind_spot_signals": 0,
            },
            "invariants": {"sensor_map_not_claimed_complete": True},
            "relational_emergence": {
                "rel:windows_boot_uptime_memory": {
                    "emergence_established": True,
                    "emergent_witnesses": ["boot_profile:runtime_nominal_mem"],
                    "conditions_sha256": "a" * 64,
                }
            },
            "reopening": {"policy": "Conclusions et normes restent ouvertes a revision.", "cycle_logical_time": 1},
            "kernel_governance": {
                "manifest_ok": True,
                "boot_manifest_ok": True,
                "dpapi_strict": True,
                "trace_valid": True,
                "gate_verdict": "ALLOW",
                "collusion_signals_forwarded": 0,
            },
        }
        payload = {
            "schema_version": "supela-proof-envelope/v1",
            "generated_utc": "2026-11-30T15:15:00+00:00",
            "kernel_version": "1.8.0",
            "overall_status": "PASS",
            "manifests": {
                "kernel_manifest_id": "SUPELA-CTO-KERNEL-v1.8.0",
                "kernel_bundle_sha256": "1" * 64,
                "kernel_verified_files": 35,
                "boot_manifest_id": "SUPELA-WINDOWS-BOOT-v0.8",
                "boot_bundle_sha256": "2" * 64,
                "boot_verified_files": 12,
            },
            "raw_command_evidence": [
                {
                    "name": "sample_check",
                    "command": "python seal_manifest.py --verify",
                    "cwd": str(SCHEMA_PATH.parent),
                    "exit_code": 0,
                    "stdout_sha256": "3" * 64,
                    "stderr_sha256": "4" * 64,
                    "stdout_lines": 1,
                    "ts": 1.0,
                }
            ],
            "mathematical_information_observables": build_mathematical_observables(),
            "supela_non_math_observables": build_non_math_observables(synthetic_boot),
        }
        sealed = seal_envelope_dict(payload)
        self.assertEqual(validate_envelope_against_schema(sealed), [])

        tampered = dict(sealed)
        tampered["overall_status"] = "FAIL"
        self.assertTrue(len(validate_envelope_against_schema(tampered)) > 0)


if __name__ == "__main__":
    unittest.main()
