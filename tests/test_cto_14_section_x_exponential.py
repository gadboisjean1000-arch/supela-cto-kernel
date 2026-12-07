"""CTO-14: BREAK avant BUILD tests for Section X (Merkle-DAG, O(log n) consistency, Goldilocks STARK/FRI, Mesh Witnesses, RFC 3161 DER)."""

from __future__ import annotations

import ast
import hashlib
import json
import math
import subprocess
import sys
import tempfile
import time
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
    GOLDILOCKS_P,
    DagNode,
    EquivocationFraudProof,
    MerkleDAG,
    MeshWitnessNetwork,
    MeshWitnessNode,
    batch_inv,
    build_merkle_consistency_proof,
    build_rfc3161_tstinfo_der,
    compute_merkle_root,
    generate_p256_keypair,
    generate_stark_fri_proof,
    intt,
    merkle_leaf_hash,
    ntt,
    primitive_root_of_unity,
    run_section_x_demo,
    verify_constant_size_checkpoint,
    verify_merkle_consistency_proof,
    verify_rfc3161_tstinfo_der,
    verify_stark_fri_proof,
)
from verify_sovereign_bundle import verify_section_x_bundle

_CTO_ROOT = Path(__file__).resolve().parents[1]


class TestCTO14SectionXExponential(unittest.TestCase):
    """CTO-14 Section X verification suite."""

    def test_01_merkle_dag_valid_and_detects_tamper_dangling_and_cycle(self) -> None:
        dag = MerkleDAG()
        n0 = dag.add_node("MANIFEST_REF", (), {"version": "1.11.0"})
        n1 = dag.add_node("WORM_ACT", (n0.cid,), {"seq": 0})
        n2 = dag.add_node("STARK_PROOF", (n0.cid, n1.cid), {"queries": 24})
        rep = dag.verify()
        self.assertTrue(rep.ok, rep.reasons)
        self.assertEqual(rep.node_count, 3)
        self.assertEqual(rep.heads, (n2.cid,))

        # Dangling parent blocked fail-closed
        with self.assertRaises(ValueError):
            dag.add_node("ORPHAN", ("f" * 64,), {"x": 1})

        # Tampered payload CID mismatch
        raw = dag.to_dict()
        raw["nodes"][0]["payload"]["version"] = "9.9.9"
        tampered_dag = MerkleDAG.from_dict(raw)
        rep_t = tampered_dag.verify()
        self.assertFalse(rep_t.ok)
        self.assertTrue(any("DAG_CID_MISMATCH" in r for r in rep_t.reasons))

        # Synthetic cycle detected
        cyc_dag = MerkleDAG()
        cyc_dag._nodes["a" * 64] = DagNode("X", ("b" * 64,), {}, "a" * 64)
        cyc_dag._nodes["b" * 64] = DagNode("X", ("a" * 64,), {}, "b" * 64)
        rep_c = cyc_dag.verify()
        self.assertFalse(rep_c.ok)
        self.assertTrue(any("DAG_CYCLE_DETECTED" in r for r in rep_c.reasons))

    def test_02_rfc6962_consistency_proof_log_n_across_sizes(self) -> None:
        leaves = [merkle_leaf_hash(hashlib.sha256(f"leaf:{i}".encode()).digest()) for i in range(16)]
        for n in range(1, 17):
            root_n = compute_merkle_root(leaves[:n])
            max_bound = 2 * math.ceil(math.log2(max(2, n))) + 1
            for m in range(1, n + 1):
                root_m = compute_merkle_root(leaves[:m])
                proof = build_merkle_consistency_proof(leaves[:n], m)
                self.assertLessEqual(len(proof), max_bound)
                self.assertTrue(
                    verify_merkle_consistency_proof(m, n, root_m, root_n, proof),
                    f"Failed consistency m={m}, n={n}, proof_len={len(proof)}",
                )
                # Tampered root must fail
                bad_root = ("0" if root_n[0] != "0" else "1") + root_n[1:]
                self.assertFalse(verify_merkle_consistency_proof(m, n, root_m, bad_root, proof))

        # Large check n=128 from m=16 -> O(log n)
        leaves_128 = [merkle_leaf_hash(hashlib.sha256(f"big:{i}".encode()).digest()) for i in range(128)]
        root_16 = compute_merkle_root(leaves_128[:16])
        root_128 = compute_merkle_root(leaves_128)
        proof_16_128 = build_merkle_consistency_proof(leaves_128, 16)
        self.assertLessEqual(len(proof_16_128), 8)
        self.assertTrue(verify_merkle_consistency_proof(16, 128, root_16, root_128, proof_16_128))

    def test_03_goldilocks_ntt_intt_roundtrip_and_roots(self) -> None:
        n = 32
        omega = primitive_root_of_unity(n)
        self.assertEqual(pow(omega, n, GOLDILOCKS_P), 1)
        self.assertNotEqual(pow(omega, n // 2, GOLDILOCKS_P), 1)
        poly = [(i * 123456789 + 42) % GOLDILOCKS_P for i in range(n)]
        evals = ntt(poly, omega)
        recovered = intt(evals, omega)
        self.assertEqual(recovered, poly)

        invs = batch_inv(poly)
        for v, iv in zip(poly, invs):
            self.assertEqual((v * iv) % GOLDILOCKS_P, 1)
        with self.assertRaises(ZeroDivisionError):
            batch_inv([1, 0, 3])

    def test_04_stark_fri_valid_proof_and_performance(self) -> None:
        anchor = hashlib.sha256(b"supela-worm-root-cto14").hexdigest()
        t0 = time.perf_counter()
        proof = generate_stark_fri_proof(anchor, trace_len=16, blowup=8, num_queries=24)
        prove_s = time.perf_counter() - t0
        self.assertLess(prove_s, 2.0)

        t1 = time.perf_counter()
        ok = verify_stark_fri_proof(proof, expected_anchor_digest_hex=anchor)
        verify_s = time.perf_counter() - t1
        self.assertTrue(ok)
        self.assertLess(verify_s, 1.0)

        sp = proof["soundness_parameters"]
        self.assertFalse(sp["trusted_setup_required"])
        self.assertEqual(sp["conjectured_query_soundness_bits"], 48)
        self.assertIn("Goldilocks-64", sp["field"])

    def test_05_stark_fri_break_tampered_trace_final_state_and_fri_layer(self) -> None:
        anchor = hashlib.sha256(b"supela-stark-break").hexdigest()
        proof = generate_stark_fri_proof(anchor, trace_len=16, blowup=8, num_queries=24)
        self.assertTrue(verify_stark_fri_proof(proof, expected_anchor_digest_hex=anchor))

        # 1. Wrong anchor
        wrong_anchor = ("a" if anchor[0] != "a" else "b") + anchor[1:]
        self.assertFalse(verify_stark_fri_proof(proof, expected_anchor_digest_hex=wrong_anchor))

        # 2. Tamper final_state
        p_fs = json.loads(json.dumps(proof))
        p_fs["final_state"] = (int(p_fs["final_state"]) + 1) % GOLDILOCKS_P
        self.assertFalse(verify_stark_fri_proof(p_fs, expected_anchor_digest_hex=anchor))

        # 3. Tamper single query trace opening
        p_tr = json.loads(json.dumps(proof))
        p_tr["queries"][0]["t_cur"] = (int(p_tr["queries"][0]["t_cur"]) + 1) % GOLDILOCKS_P
        self.assertFalse(verify_stark_fri_proof(p_tr, expected_anchor_digest_hex=anchor))

        # 4. Tamper FRI folding value
        p_fri = json.loads(json.dumps(proof))
        p_fri["queries"][0]["fri_rounds"][0]["v0"] = (int(p_fri["queries"][0]["fri_rounds"][0]["v0"]) + 1) % GOLDILOCKS_P
        self.assertFalse(verify_stark_fri_proof(p_fri, expected_anchor_digest_hex=anchor))

        # 5. Tamper final_constant
        p_fc = json.loads(json.dumps(proof))
        p_fc["final_constant"] = (int(p_fc["final_constant"]) + 1) % GOLDILOCKS_P
        self.assertFalse(verify_stark_fri_proof(p_fc, expected_anchor_digest_hex=anchor))

    def test_06_mesh_witness_quorum_and_split_view_equivocation_fraud_proof(self) -> None:
        root_key = generate_p256_keypair()
        leaves = [merkle_leaf_hash(hashlib.sha256(f"m:{i}".encode()).digest()) for i in range(6)]
        root3 = compute_merkle_root(leaves[:3])
        root6 = compute_merkle_root(leaves)
        cons_3_6 = build_merkle_consistency_proof(leaves, 3)

        witnesses = [MeshWitnessNode(node_id=f"w-{i}", keypair=generate_p256_keypair()) for i in range(4)]
        mesh = MeshWitnessNetwork(witnesses, threshold=3, root_key_fingerprint=root_key.key_fingerprint())
        stark = generate_stark_fri_proof(root3, trace_len=8, blowup=8, num_queries=8)

        cp3 = mesh.build_o1_checkpoint(
            tree_size=3, merkle_root=root3, dag_head_cid="a" * 64, stark_proof=stark, root_key=root_key
        )
        ok3, reasons3 = verify_constant_size_checkpoint(cp3)
        self.assertTrue(ok3, reasons3)

        # Advance cleanly to 6 with O(log n) consistency proof
        stark6 = generate_stark_fri_proof(root6, trace_len=8, blowup=8, num_queries=8)
        cp6 = mesh.build_o1_checkpoint(
            tree_size=6,
            merkle_root=root6,
            dag_head_cid="b" * 64,
            stark_proof=stark6,
            root_key=root_key,
            consistency_proof=cons_3_6,
        )
        ok6, reasons6 = verify_constant_size_checkpoint(cp6)
        self.assertTrue(ok6, reasons6)

        # Split-view equivocation at tree_size=6 triggers EquivocationFraudProof
        fork_leaves = list(leaves)
        fork_leaves[1] = merkle_leaf_hash(hashlib.sha256(b"forked-leaf").digest())
        fork_root6 = compute_merkle_root(fork_leaves)
        ok_obs, fraud = witnesses[0].observe_and_cosign(
            tree_size=6, merkle_root=fork_root6, dag_head_cid="c" * 64, checkpoint_digest="d" * 64
        )
        self.assertFalse(ok_obs)
        self.assertIsInstance(fraud, EquivocationFraudProof)
        self.assertIn("SPLIT_VIEW_EQUIVOCATION_DETECTED", fraud.reason)

        # Attempt to build conflicting checkpoint fails closed
        with self.assertRaises(PermissionError):
            mesh.build_o1_checkpoint(
                tree_size=6, merkle_root=fork_root6, dag_head_cid="c" * 64, stark_proof=stark6, root_key=root_key
            )

    def test_07_mesh_rejects_sybil_and_self_certification_by_root(self) -> None:
        root_key = generate_p256_keypair()
        shared_key = generate_p256_keypair()
        w1 = MeshWitnessNode(node_id="w1", keypair=shared_key)
        w2 = MeshWitnessNode(node_id="w2", keypair=shared_key)
        with self.assertRaises(PermissionError) as ctx_syb:
            MeshWitnessNetwork([w1, w2], threshold=2, root_key_fingerprint=root_key.key_fingerprint())
        self.assertIn("SYBIL_WITNESS_KEY_REUSE", str(ctx_syb.exception))

        # Root key attempting to self-certify as mesh witness is forbidden (CTO-06/CTO-10)
        w_root = MeshWitnessNode(node_id="w-root", keypair=root_key)
        w_ok = MeshWitnessNode(node_id="w-ok", keypair=generate_p256_keypair())
        with self.assertRaises(PermissionError) as ctx_self:
            MeshWitnessNetwork([w_root, w_ok], threshold=2, root_key_fingerprint=root_key.key_fingerprint())
        self.assertIn("SELF_CERTIFICATION_FORBIDDEN", str(ctx_self.exception))

    def test_08_constant_size_o1_checkpoint_invariant_between_n8_and_n256(self) -> None:
        root_key = generate_p256_keypair()
        leaves_8 = [merkle_leaf_hash(hashlib.sha256(f"c8:{i}".encode()).digest()) for i in range(8)]
        leaves_256 = [merkle_leaf_hash(hashlib.sha256(f"c256:{i}".encode()).digest()) for i in range(256)]
        root_8 = compute_merkle_root(leaves_8)
        root_256 = compute_merkle_root(leaves_256)

        stark_8 = generate_stark_fri_proof(root_8, trace_len=8, blowup=8, num_queries=8)
        stark_256 = generate_stark_fri_proof(root_256, trace_len=8, blowup=8, num_queries=8)

        mesh_8 = MeshWitnessNetwork(
            [MeshWitnessNode(node_id=f"w-{i}", keypair=generate_p256_keypair()) for i in range(3)],
            threshold=3,
            root_key_fingerprint=root_key.key_fingerprint(),
        )
        mesh_256 = MeshWitnessNetwork(
            [MeshWitnessNode(node_id=f"w-{i}", keypair=generate_p256_keypair()) for i in range(3)],
            threshold=3,
            root_key_fingerprint=root_key.key_fingerprint(),
        )
        cp8 = mesh_8.build_o1_checkpoint(
            tree_size=8, merkle_root=root_8, dag_head_cid="a" * 64, stark_proof=stark_8, root_key=root_key
        )
        cp256 = mesh_256.build_o1_checkpoint(
            tree_size=256, merkle_root=root_256, dag_head_cid="b" * 64, stark_proof=stark_256, root_key=root_key
        )
        self.assertTrue(verify_constant_size_checkpoint(cp8)[0])
        self.assertTrue(verify_constant_size_checkpoint(cp256)[0])

        sz8 = len(json.dumps(cp8, sort_keys=True, separators=(",", ":")))
        sz256 = len(json.dumps(cp256, sort_keys=True, separators=(",", ":")))
        # O(1) size regardless of 32x history growth (only digit count of tree_size differs: 1 vs 3 chars)
        self.assertLessEqual(abs(sz256 - sz8), 10)

        tampered = json.loads(json.dumps(cp256))
        tampered["tree_size"] = 257
        self.assertFalse(verify_constant_size_checkpoint(tampered)[0])

    def test_09_rfc3161_asn1_der_tstinfo_verifier_valid_and_tampered(self) -> None:
        digest = hashlib.sha256(b"rfc3161-target").hexdigest()
        der = build_rfc3161_tstinfo_der(message_sha256_hex=digest, serial_number=4242, gen_time_utc="20261201140500Z")
        ok, info = verify_rfc3161_tstinfo_der(der, expected_sha256_hex=digest)
        self.assertTrue(ok, info)
        self.assertEqual(info["serial_number"], 4242)
        self.assertEqual(info["gen_time_utc"], "20261201140500Z")

        wrong_digest = ("0" if digest[0] != "0" else "1") + digest[1:]
        ok_bad, info_bad = verify_rfc3161_tstinfo_der(der, expected_sha256_hex=wrong_digest)
        self.assertFalse(ok_bad)
        self.assertEqual(info_bad["error"], "RFC3161_IMPRINT_MISMATCH")

        ok_trunc, _ = verify_rfc3161_tstinfo_der(der[:-5], expected_sha256_hex=digest)
        self.assertFalse(ok_trunc)

    def test_10_section_x_end_to_end_demo_and_honest_topology_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bundle = run_section_x_demo(tmp)
            cp = bundle["o1_checkpoint"]
            self.assertEqual(cp["mesh_topology_scope"], "LOCAL_MULTI_NODE_VERIFIED")
            self.assertTrue(cp["self_certification_forbidden"])
            self.assertTrue(cp["zero_vendor_dependency"])

            ok, summary = verify_section_x_bundle(tmp / "section_x_bundle.json")
            self.assertTrue(ok, summary)

            # Subprocess CLI verification via python -I
            proc = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(_CTO_ROOT / "verify_sovereign_bundle.py"),
                    "--section-x-bundle",
                    str(tmp / "section_x_bundle.json"),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_11_standalone_verifier_zero_import_still_clean_and_verifies_section_x(self) -> None:
        verifier_src = (_CTO_ROOT / "verify_sovereign_bundle.py").read_text(encoding="utf-8")
        tree = ast.parse(verifier_src)
        imported: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.append(node.module)
        self.assertFalse(any("supela_kernel" in mod for mod in imported), f"Forbidden internal import: {imported}")

    def test_12_envelope_cto14_section_x_dimension(self) -> None:
        obs = build_non_math_observables(
            {"status": "PASS", "counts": {}, "invariants": {}, "relational_emergence": {}, "reopening": {}, "kernel_governance": {}}
        )
        dims = {entry["dimension"] for entry in obs["unsaid_dimensions_surfaced"]}
        self.assertIn("Section X Exponentielle reelle (Merkle-DAG, STARK/FRI, O(log n) & O(1) Mesh)", dims)

        payload = {
            "schema_version": "supela-proof-envelope/v1",
            "generated_utc": "2026-12-01T09:05:00+00:00",
            "kernel_version": "1.11.0",
            "overall_status": "PASS",
            "manifests": {
                "kernel_manifest_id": "SUPELA-CTO-KERNEL-v1.11.0",
                "kernel_bundle_sha256": "1" * 64,
                "kernel_verified_files": 45,
                "boot_manifest_id": "SUPELA-WINDOWS-BOOT-v0.11.0",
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
