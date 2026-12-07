"""CTO-15: BREAK avant BUILD tests for F_{p^2} >=100-bit STARK/FRI and fail-closed CTO-07 RFC 3161 TSA client."""

from __future__ import annotations

import ast
import hashlib
import json
import tempfile
import time
import unittest
import urllib.parse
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
    FP2_ONE,
    FP2_ZERO,
    GOLDILOCKS_P,
    AuthorityOriginBreach,
    Event,
    EventKind,
    HardenedSupelaKernel,
    MerkleDAG,
    MeshWitnessNetwork,
    MeshWitnessNode,
    build_merkle_consistency_proof,
    build_mock_rfc3161_response_der,
    build_rfc3161_timestamp_req_der,
    compute_merkle_root,
    fp2_batch_inv,
    fp2_inv,
    fp2_mul,
    generate_p256_keypair,
    generate_stark_fri_fp2_proof,
    merkle_leaf_hash,
    parse_and_verify_rfc3161_response_der,
    request_rfc3161_timestamp,
    run_section_x_demo,
    start_local_mock_tsa_server,
    verify_stark_fri_fp2_proof,
)
from verify_sovereign_bundle import verify_section_x_bundle

_CTO_ROOT = Path(__file__).resolve().parents[1]


def _setup_tsa_kernel(tsa_url: str, *, grant_url: str | None = None) -> HardenedSupelaKernel:
    k = HardenedSupelaKernel(require_dpapi=False)
    now_ts = time.time()
    parsed = urllib.parse.urlsplit(grant_url or tsa_url)
    base_resource = f"{parsed.scheme}://{parsed.hostname}:{parsed.port}"
    k.apply_event(
        Event(
            "EV-1",
            EventKind.REGISTER_PRINCIPAL,
            {"principal_id": "human:root", "role": "steward", "key_fingerprint": "fp-root", "attested_by": "steward:org"},
        )
    )
    k.apply_event(
        Event(
            "EV-2",
            EventKind.REGISTER_PRINCIPAL,
            {"principal_id": "human:issuer", "role": "steward", "key_fingerprint": "fp-issuer", "attested_by": "human:root"},
        )
    )
    k.apply_event(
        Event(
            "EV-3",
            EventKind.REGISTER_PRINCIPAL,
            {"principal_id": "actor:tsa", "role": "netprobe", "key_fingerprint": "fp-tsa", "attested_by": "human:root"},
        )
    )
    k.apply_event(
        Event(
            "EV-4",
            EventKind.GRANT_AUTHORITY,
            {
                "authority_id": "AUTH-TSA",
                "actor_id": "human:issuer",
                "issuer_id": "human:root",
                "action": "http:POST",
                "resource": base_resource,
            },
        )
    )
    k.apply_event(
        Event(
            "EV-5",
            EventKind.ISSUE_GRANT,
            {
                "grant_id": "GRANT-TSA",
                "parent_authority_id": "AUTH-TSA",
                "issuer_id": "human:issuer",
                "beneficiary_id": "actor:tsa",
                "action": "http:POST",
                "scheme": parsed.scheme,
                "host": parsed.hostname,
                "port": parsed.port,
                "provenance": "ratified:tsa_test",
                "expires_at": now_ts + 300.0,
            },
        )
    )
    return k


class TestCTO15Fp2StarkAndRFC3161(unittest.TestCase):
    """CTO-15 verification suite (F_{p^2} >=100-bit STARK/FRI + RFC 3161 Network TSA client)."""

    def test_01_fp2_field_arithmetic_and_batch_inv(self) -> None:
        # 7 is a non-residue in Goldilocks F_p -> u^2 = 7 irreducible
        self.assertEqual(pow(7, (GOLDILOCKS_P - 1) // 2, GOLDILOCKS_P), GOLDILOCKS_P - 1)
        u = (0, 1)
        self.assertEqual(fp2_mul(u, u), (7, 0))
        elems = [((i + 1) * 987654321 % GOLDILOCKS_P, (i + 3) * 1234567 % GOLDILOCKS_P) for i in range(16)]
        for a in elems:
            self.assertEqual(fp2_mul(a, fp2_inv(a)), FP2_ONE)
        invs = fp2_batch_inv(elems)
        for a, ia in zip(elems, invs):
            self.assertEqual(fp2_mul(a, ia), FP2_ONE)
        with self.assertRaises(ZeroDivisionError):
            fp2_inv(FP2_ZERO)
        with self.assertRaises(ZeroDivisionError):
            fp2_batch_inv([FP2_ONE, FP2_ZERO])

    def test_02_stark_fri_fp2_100bit_soundness_valid_and_fast(self) -> None:
        anchor = hashlib.sha256(b"cto15-fp2-anchor").hexdigest()
        t0 = time.perf_counter()
        proof = generate_stark_fri_fp2_proof(anchor, trace_len=16, blowup=8, num_queries=52, pow_bits=12)
        prove_s = time.perf_counter() - t0
        self.assertLess(prove_s, 2.5)

        t1 = time.perf_counter()
        ok = verify_stark_fri_fp2_proof(proof, expected_anchor_digest_hex=anchor, min_soundness_bits=100)
        verify_s = time.perf_counter() - t1
        self.assertTrue(ok)
        self.assertLess(verify_s, 1.5)

        sp = proof["soundness_parameters"]
        self.assertEqual(sp["challenge_field_bits"], 128)
        self.assertEqual(sp["conjectured_query_soundness_bits"], 104)
        self.assertEqual(sp["pow_grinding_bits"], 12)
        self.assertEqual(sp["conjectured_total_soundness_bits"], 116)
        self.assertEqual(sp["proven_johnson_bound_bits"], 64)
        self.assertFalse(sp["trusted_setup_required"])

    def test_03_stark_fri_fp2_break_tamper_pow_trace_fri_and_constant(self) -> None:
        anchor = hashlib.sha256(b"cto15-fp2-break").hexdigest()
        proof = generate_stark_fri_fp2_proof(anchor, trace_len=16, blowup=8, num_queries=52, pow_bits=12)
        self.assertTrue(verify_stark_fri_fp2_proof(proof, expected_anchor_digest_hex=anchor, min_soundness_bits=100))

        # Insufficient min_soundness_bits requirement rejected
        self.assertFalse(verify_stark_fri_fp2_proof(proof, expected_anchor_digest_hex=anchor, min_soundness_bits=128))

        # Tamper PoW nonce
        p_pow = json.loads(json.dumps(proof))
        p_pow["pow_nonce"] = int(p_pow["pow_nonce"]) + 1
        self.assertFalse(verify_stark_fri_fp2_proof(p_pow, expected_anchor_digest_hex=anchor))

        # Tamper final_state
        p_fs = json.loads(json.dumps(proof))
        p_fs["final_state"] = (int(p_fs["final_state"]) + 1) % GOLDILOCKS_P
        self.assertFalse(verify_stark_fri_fp2_proof(p_fs, expected_anchor_digest_hex=anchor))

        # Tamper trace opening
        p_tr = json.loads(json.dumps(proof))
        p_tr["queries"][0]["t_cur"] = (int(p_tr["queries"][0]["t_cur"]) + 1) % GOLDILOCKS_P
        self.assertFalse(verify_stark_fri_fp2_proof(p_tr, expected_anchor_digest_hex=anchor))

        # Tamper F_{p^2} FRI layer opening
        p_fri = json.loads(json.dumps(proof))
        p_fri["queries"][0]["fri_rounds"][0]["v0"][1] = (
            int(p_fri["queries"][0]["fri_rounds"][0]["v0"][1]) + 1
        ) % GOLDILOCKS_P
        self.assertFalse(verify_stark_fri_fp2_proof(p_fri, expected_anchor_digest_hex=anchor))

        # Tamper final_constant
        p_fc = json.loads(json.dumps(proof))
        p_fc["final_constant"][0] = (int(p_fc["final_constant"][0]) + 1) % GOLDILOCKS_P
        self.assertFalse(verify_stark_fri_fp2_proof(p_fc, expected_anchor_digest_hex=anchor))

    def test_04_standalone_verifier_zero_import_verifies_fp2_section_x_bundle(self) -> None:
        verifier_src = (_CTO_ROOT / "verify_sovereign_bundle.py").read_text(encoding="utf-8")
        tree = ast.parse(verifier_src)
        imported = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.extend(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.append(node.module)
        self.assertFalse(any("supela_kernel" in m for m in imported))

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bundle = run_section_x_demo(tmp)
            self.assertEqual(bundle["stark_proof"]["schema"], "SUPELA:STARK_FRI_FP2:v2")
            self.assertGreaterEqual(bundle["stark_proof"]["soundness_parameters"]["conjectured_total_soundness_bits"], 100)
            ok, summary = verify_section_x_bundle(tmp / "section_x_bundle.json")
            self.assertTrue(ok, summary)

            # Tamper F_{p^2} final_constant inside bundle -> standalone zero-import verifier rejects
            bundle_path = tmp / "section_x_bundle.json"
            tampered = json.loads(bundle_path.read_text(encoding="utf-8"))
            tampered["stark_proof"]["final_constant"][0] += 1
            bundle_path.write_text(json.dumps(tampered), encoding="utf-8")
            ok_bad, res_bad = verify_section_x_bundle(bundle_path)
            self.assertFalse(ok_bad)
            self.assertIn("STARK_FRI_FP2_PROOF_INVALID", res_bad["errors"])

    def test_05_rfc3161_req_and_resp_der_roundtrip_with_nonce(self) -> None:
        digest = hashlib.sha256(b"rfc3161-der-roundtrip").hexdigest()
        req_der, nonce = build_rfc3161_timestamp_req_der(digest, nonce=987654321)
        self.assertTrue(req_der.startswith(b"\x30"))
        resp_der = build_mock_rfc3161_response_der(
            message_sha256_hex=digest, nonce=nonce, serial_number=3161, gen_time_utc="20261201143000Z"
        )
        ok, info = parse_and_verify_rfc3161_response_der(
            resp_der, expected_sha256_hex=digest, expected_nonce=nonce
        )
        self.assertTrue(ok, info)
        self.assertEqual(info["serial_number"], 3161)
        self.assertEqual(info["nonce"], nonce)
        self.assertFalse(info["cms_signature_verified"])

    def test_06_rfc3161_break_bad_status_nonce_mismatch_and_imprint_tamper(self) -> None:
        digest = hashlib.sha256(b"rfc3161-break").hexdigest()
        # pki_status = 2 (rejection)
        rej_der = build_mock_rfc3161_response_der(message_sha256_hex=digest, pki_status=2)
        ok_rej, info_rej = parse_and_verify_rfc3161_response_der(rej_der, expected_sha256_hex=digest)
        self.assertFalse(ok_rej)
        self.assertIn("RFC3161_TSA_STATUS_REJECTED:2", info_rej["error"])

        # Nonce mismatch
        ok_der = build_mock_rfc3161_response_der(message_sha256_hex=digest, nonce=111)
        ok_n, info_n = parse_and_verify_rfc3161_response_der(ok_der, expected_sha256_hex=digest, expected_nonce=222)
        self.assertFalse(ok_n)
        self.assertEqual(info_n["error"], "RFC3161_NONCE_MISMATCH")

        # Imprint mismatch
        other_digest = ("a" if digest[0] != "a" else "b") + digest[1:]
        ok_i, info_i = parse_and_verify_rfc3161_response_der(ok_der, expected_sha256_hex=other_digest, expected_nonce=111)
        self.assertFalse(ok_i)
        self.assertEqual(info_i["error"], "RFC3161_IMPRINT_MISMATCH")

        # Truncated DER
        ok_t, _ = parse_and_verify_rfc3161_response_der(ok_der[:-10], expected_sha256_hex=digest)
        self.assertFalse(ok_t)

    def test_07_rfc3161_client_blocks_without_cto07_grant(self) -> None:
        server, tsa_url, stats = start_local_mock_tsa_server(mode="ok")
        k = HardenedSupelaKernel(require_dpapi=False)
        try:
            digest = hashlib.sha256(b"no-grant").hexdigest()
            with self.assertRaises(AuthorityOriginBreach):
                request_rfc3161_timestamp(
                    kernel=k, actor_id="actor:tsa", grant_id=None, tsa_url=tsa_url, target_sha256_hex=digest
                )
            self.assertEqual(stats["requests"], 0)
        finally:
            server.shutdown()
            server.server_close()
            k.close()

    def test_08_rfc3161_client_blocks_ssrf_302_redirect(self) -> None:
        server, tsa_url, stats = start_local_mock_tsa_server(mode="redirect")
        k = _setup_tsa_kernel(tsa_url)
        try:
            digest = hashlib.sha256(b"ssrf-redirect").hexdigest()
            with self.assertRaises(AuthorityOriginBreach) as ctx:
                request_rfc3161_timestamp(
                    kernel=k, actor_id="actor:tsa", grant_id="GRANT-TSA", tsa_url=tsa_url, target_sha256_hex=digest
                )
            self.assertIn("RFC3161_REDIRECT_FORBIDDEN", str(ctx.exception))
            self.assertEqual(stats["requests"], 1)
        finally:
            server.shutdown()
            server.server_close()
            k.close()

    def test_09_rfc3161_client_blocks_under_pi0_suspension(self) -> None:
        server, tsa_url, stats = start_local_mock_tsa_server(mode="ok")
        k = _setup_tsa_kernel(tsa_url)
        try:
            k.apply_pi0("freeze_before_network")
            digest = hashlib.sha256(b"pi0-frozen").hexdigest()
            with self.assertRaises(AuthorityOriginBreach):
                request_rfc3161_timestamp(
                    kernel=k, actor_id="actor:tsa", grant_id="GRANT-TSA", tsa_url=tsa_url, target_sha256_hex=digest
                )
            self.assertEqual(stats["requests"], 0)
        finally:
            server.shutdown()
            server.server_close()
            k.close()

    def test_10_rfc3161_client_live_loopback_end_to_end_and_honest_cms_flag(self) -> None:
        server, tsa_url, stats = start_local_mock_tsa_server(mode="ok")
        k = _setup_tsa_kernel(tsa_url)
        try:
            digest = hashlib.sha256(b"live-loopback").hexdigest()
            receipt = request_rfc3161_timestamp(
                kernel=k,
                actor_id="actor:tsa",
                grant_id="GRANT-TSA",
                tsa_url=tsa_url,
                target_sha256_hex=digest,
                nonce=777123,
            )
            self.assertEqual(stats["requests"], 1)
            self.assertEqual(receipt.pki_status, 0)
            self.assertEqual(receipt.imprint_hex, digest)
            self.assertEqual(receipt.nonce, 777123)
            self.assertFalse(receipt.cms_signature_verified)
            self.assertIn("OFFLINE_UNCHECKED", receipt.verification_scope)
        finally:
            server.shutdown()
            server.server_close()
            k.close()

    def test_11_rfc3161_loopback_rejects_server_replay_nonce_and_tampered_imprint(self) -> None:
        for bad_mode in ("bad_nonce", "bad_imprint", "reject"):
            server, tsa_url, _ = start_local_mock_tsa_server(mode=bad_mode)
            k = _setup_tsa_kernel(tsa_url)
            try:
                digest = hashlib.sha256(f"bad:{bad_mode}".encode()).hexdigest()
                with self.assertRaises(ValueError):
                    request_rfc3161_timestamp(
                        kernel=k,
                        actor_id="actor:tsa",
                        grant_id="GRANT-TSA",
                        tsa_url=tsa_url,
                        target_sha256_hex=digest,
                    )
            finally:
                server.shutdown()
                server.server_close()
                k.close()

    def test_12_envelope_cto15_dimension(self) -> None:
        obs = build_non_math_observables(
            {"status": "PASS", "counts": {}, "invariants": {}, "relational_emergence": {}, "reopening": {}, "kernel_governance": {}}
        )
        dims = {entry["dimension"] for entry in obs["unsaid_dimensions_surfaced"]}
        self.assertIn("Extension F_{p^2} >=100 bits STARK/FRI et client TSA RFC 3161 CTO-07", dims)

        payload = {
            "schema_version": "supela-proof-envelope/v1",
            "generated_utc": "2026-12-01T09:20:00+00:00",
            "kernel_version": "1.12.0",
            "overall_status": "PASS",
            "manifests": {
                "kernel_manifest_id": "SUPELA-CTO-KERNEL-v1.12.0",
                "kernel_bundle_sha256": "1" * 64,
                "kernel_verified_files": 48,
                "boot_manifest_id": "SUPELA-WINDOWS-BOOT-v0.12.0",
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
