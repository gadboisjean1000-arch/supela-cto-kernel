"""CTO-13: BREAK avant BUILD tests for SGF-01 Sections 7 & 8, ECDSA P-256 PKI, Merkle WORM, and 6 non-dits."""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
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
    P256_N,
    CommandEvidence,
    Event,
    EventKind,
    ExecutionChainNode,
    HardenedSupelaKernel,
    ProbeResult,
    SGF01SwarmCoordinator,
    SwarmAgentIdentity,
    append_worm_act,
    compute_merkle_root,
    generate_p256_keypair,
    initialize_worm_genesis,
    issue_ephemeral_certificate,
    issue_external_witness_anchor,
    issue_root_certificate,
    issue_runtime_certificate,
    issue_signed_crl,
    merkle_leaf_hash,
    probe_asymmetry_guards,
    probe_corpus_manifest,
    probe_delta_command,
    probe_integrity_worm,
    public_key_sec1_from_pem,
    sign_canonical_json,
    verify_append_only_consistency,
    verify_canonical_json,
    verify_certificate_chain,
    verify_digest,
    verify_external_timestamp_anchor,
    verify_merkle_inclusion_proof,
    verify_worm_registry,
)
from verify_sovereign_bundle import verify_bundle_dir

_CTO_ROOT = Path(__file__).resolve().parents[1]


class _ScriptedClockNs:
    """Deterministic monotonic clock for injected settle-time measurement."""

    def __init__(self, ticks_ns: list[int]) -> None:
        self._ticks_ns = list(ticks_ns)
        self._i = 0

    def __call__(self) -> int:
        value = self._ticks_ns[min(self._i, len(self._ticks_ns) - 1)]
        self._i += 1
        return value


def _make_pki_and_agents(now_ts: float):
    root_key = generate_p256_keypair()
    runtime_key = generate_p256_keypair()
    root_cert = issue_root_certificate(
        cert_id="CERT-ROOT-TEST",
        subject_id="human:arbiter",
        subject_role="human_sovereign",
        root_key=root_key,
        not_before_ts=now_ts - 120.0,
        not_after_ts=now_ts + 86400.0,
    )
    runtime_cert = issue_runtime_certificate(
        root_cert=root_cert,
        root_key=root_key,
        cert_id="CERT-RUNTIME-TEST",
        subject_id="runtime:session0",
        subject_role="runtime_guard",
        runtime_key=runtime_key,
        not_before_ts=now_ts - 120.0,
        not_after_ts=now_ts + 43200.0,
    )
    crl = issue_signed_crl(
        root_cert=root_cert,
        root_key=root_key,
        crl_version=1,
        issued_at_ts=now_ts,
    )
    agents: list[SwarmAgentIdentity] = []
    for ag_id, scope in (
        ("supela-agent-corpus", "A12"),
        ("supela-agent-delta", "T5"),
        ("supela-agent-asym", "T6"),
        ("supela-agent-integ", "WORM_CHAIN"),
    ):
        ak = generate_p256_keypair()
        ac = issue_ephemeral_certificate(
            runtime_cert=runtime_cert,
            runtime_key=runtime_key,
            cert_id=f"CERT-EPH-{scope}",
            subject_id=ag_id,
            subject_role="ai_evaluator",
            ephemeral_key=ak,
            not_before_ts=now_ts - 30.0,
            not_after_ts=now_ts + 600.0,
            allowed_scopes=(scope,),
        )
        agents.append(SwarmAgentIdentity(agent_id=ag_id, scope=scope, role="ai_evaluator", cert=ac, keypair=ak))
    return root_key, root_cert, runtime_key, runtime_cert, crl, agents


def _pass_probe(scope: str, tmp_dir: Path) -> ProbeResult:
    if scope == "A12":
        return ProbeResult("A12", "PASS", {"files_verified": 12, "orphans_or_extra": 0})
    if scope == "T5":
        ev = CommandEvidence("python -I -m unittest", 0, "a" * 64, "b" * 64, 1.0, str(tmp_dir))
        return ProbeResult("T5", "PASS", {"tests_passed": 5, "tests_total": 5}, command_evidence=ev)
    if scope == "T6":
        return ProbeResult("T6", "PASS", {"verified_chain_nodes": 2, "distinct_agent_keys": 4})
    return ProbeResult("WORM_CHAIN", "PASS", {"acts_count": 1})


class TestCTO13SGF01SwarmAndPKI(unittest.TestCase):
    """CTO-13 verification suite enforcing SGF-01 fail-closed Swarm, ECDSA P-256 PKI, and 6 non-dits."""

    def test_01_ecdsa_p256_rfc6979_deterministic_pem_and_low_s(self) -> None:
        kp = generate_p256_keypair()
        payload = {"act": "SGA-20261201-0001", "verdict": "CONFORME", "n": 42}
        t0 = time.perf_counter_ns()
        sig1 = sign_canonical_json(kp, payload)
        sign_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        sig2 = sign_canonical_json(kp, payload)
        self.assertEqual(sig1, sig2)  # RFC 6979 deterministic
        self.assertLess(sign_ms, 100.0)

        pem = kp.public_key_pem()
        sec1_from_pem = public_key_sec1_from_pem(pem)
        self.assertEqual(sec1_from_pem, kp.public_key_sec1_hex())

        t1 = time.perf_counter_ns()
        self.assertTrue(verify_canonical_json(sec1_from_pem, payload, sig1))
        verify_ms = (time.perf_counter_ns() - t1) / 1_000_000.0
        self.assertLess(verify_ms, 100.0)

        tampered = dict(payload, n=43)
        self.assertFalse(verify_canonical_json(sec1_from_pem, tampered, sig1))

        # High-S malleability rejection (BIP-62 low-S enforcement)
        raw = base64.b64decode(sig1)
        r_bytes = raw[:32]
        s_val = int.from_bytes(raw[32:], "big")
        high_s = P256_N - s_val
        malleated_sig = base64.b64encode(r_bytes + high_s.to_bytes(32, "big")).decode("ascii")
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).digest()
        self.assertFalse(verify_digest(sec1_from_pem, digest, malleated_sig))

    def test_02_pki_three_tier_chain_and_signed_crl_anti_rollback(self) -> None:
        now_ts = time.time()
        root_key, root_cert, _rk, runtime_cert, crl, agents = _make_pki_and_agents(now_ts)
        leaf = agents[0].cert

        ok, reasons = verify_certificate_chain(
            leaf, runtime_cert, root_cert, now_ts=now_ts, crl=crl, min_crl_version=1, required_scope="A12"
        )
        self.assertTrue(ok, reasons)

        # Expired ephemeral rejected
        ok_exp, reasons_exp = verify_certificate_chain(
            leaf, runtime_cert, root_cert, now_ts=now_ts + 700.0, crl=crl, min_crl_version=1, required_scope="A12"
        )
        self.assertFalse(ok_exp)
        self.assertIn("EPHEMERAL_EXPIRED_OR_NOT_YET_VALID", reasons_exp)

        # Revoked runtime cert rejected via Root-signed CRL v2
        crl_v2 = issue_signed_crl(
            root_cert=root_cert,
            root_key=root_key,
            crl_version=2,
            issued_at_ts=now_ts,
            revoked_cert_ids=[runtime_cert.cert_id],
        )
        ok_rev, reasons_rev = verify_certificate_chain(
            leaf, runtime_cert, root_cert, now_ts=now_ts, crl=crl_v2, min_crl_version=2, required_scope="A12"
        )
        self.assertFalse(ok_rev)
        self.assertTrue(any(r.startswith("CERT_REVOKED:RUNTIME") for r in reasons_rev))

        # CRL rollback (presenting old CRL v1 when min_crl_version=2) rejected
        ok_rb, reasons_rb = verify_certificate_chain(
            leaf, runtime_cert, root_cert, now_ts=now_ts, crl=crl, min_crl_version=2, required_scope="A12"
        )
        self.assertFalse(ok_rb)
        self.assertIn("CRL_ROLLBACK_DETECTED", reasons_rb)

        # AI forbidden as Root or Runtime
        with self.assertRaises(ValueError):
            issue_root_certificate(
                cert_id="CERT-AI-ROOT",
                subject_id="ai:evil",
                subject_role="ai",
                root_key=generate_p256_keypair(),
                not_before_ts=now_ts - 10,
                not_after_ts=now_ts + 100,
            )

    def test_03_missing_manifest_or_script_fails_closed_no_fallback(self) -> None:
        now_ts = time.time()
        root_key, root_cert, runtime_key, runtime_cert, crl, agents = _make_pki_and_agents(now_ts)
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            reg_path = tmp / "registry" / "supela-registry.jsonl"
            att_path = tmp / "supela-multiai-attestation.json"
            initialize_worm_genesis(
                reg_path,
                root_cert=root_cert,
                root_key=root_key,
                timestamp_utc=datetime.fromtimestamp(now_ts - 2.0, tz=timezone.utc).isoformat(),
            )
            kernel = HardenedSupelaKernel(require_dpapi=False)
            try:
                coord = SGF01SwarmCoordinator(
                    kernel=kernel, root_cert=root_cert, runtime_cert=runtime_cert, runtime_key=runtime_key, crl=crl
                )
                res = coord.run_quorum_evaluation(
                    trigger="EV-FS",
                    agent_identities=agents,
                    corpus_probe=lambda: probe_corpus_manifest(tmp / "NONEXISTENT_MANIFEST.json", tmp),
                    delta_probe=lambda: probe_delta_command([str(tmp / "missing_exe.exe")], tmp),
                    asymmetry_probe=lambda: _pass_probe("T6", tmp),
                    integrity_probe=lambda: probe_integrity_worm(reg_path),
                    registry_path=reg_path,
                    attestation_output_path=att_path,
                    now_ts=now_ts,
                )
                self.assertEqual(res.verdict, "ECHEC")
                self.assertEqual(res.consensus, "CONSENSUS_REJECTED")
                self.assertFalse((tmp / "supela-gold.json").exists())
                self.assertFalse(att_path.exists())
                # Non-dit #1: FAILURE_AUDIT recorded in WORM
                self.assertIsNotNone(res.failure_worm_act)
                self.assertEqual(res.failure_worm_act.record_kind, "FAILURE_AUDIT")
                rep = verify_worm_registry(reg_path, expected_min_acts=2)
                self.assertTrue(rep.ok, rep.reasons)
                self.assertEqual(rep.acts_count, 2)
            finally:
                kernel.close()

    def test_04_worm_single_byte_historical_payload_tamper_detected(self) -> None:
        now_ts = time.time()
        root_key, root_cert, runtime_key, runtime_cert, _crl, _agents = _make_pki_and_agents(now_ts)
        with tempfile.TemporaryDirectory() as tmpdir:
            reg = Path(tmpdir) / "supela-registry.jsonl"
            initialize_worm_genesis(
                reg, root_cert=root_cert, root_key=root_key,
                timestamp_utc=datetime.fromtimestamp(now_ts - 5.0, tz=timezone.utc).isoformat(),
            )
            append_worm_act(
                reg,
                record_kind="SOVEREIGN_SEAL",
                payload={"note": "original-payload-ok"},
                signer_cert=root_cert,
                signer_key=root_key,
                timestamp_utc=datetime.fromtimestamp(now_ts - 2.0, tz=timezone.utc).isoformat(),
            )
            self.assertTrue(verify_worm_registry(reg).ok)

            # Tamper 1 byte in historical payload without altering previous_act_hash links
            lines = reg.read_text(encoding="utf-8").splitlines()
            lines[1] = lines[1].replace("original-payload-ok", "original-payload-KO")
            reg.write_text("\n".join(lines) + "\n", encoding="utf-8")

            rep = probe_integrity_worm(reg)
            self.assertEqual(rep.verdict, "FAIL")
            self.assertTrue(any("WORM_PAYLOAD_HASH_TAMPERED" in r for r in rep.reasons))

    def test_05_worm_sequence_gap_and_silent_omission_detected(self) -> None:
        now_ts = time.time()
        root_key, root_cert, runtime_key, runtime_cert, _crl, _agents = _make_pki_and_agents(now_ts)
        with tempfile.TemporaryDirectory() as tmpdir:
            reg = Path(tmpdir) / "supela-registry.jsonl"
            initialize_worm_genesis(
                reg, root_cert=root_cert, root_key=root_key,
                timestamp_utc=datetime.fromtimestamp(now_ts - 10.0, tz=timezone.utc).isoformat(),
            )
            append_worm_act(
                reg,
                record_kind="FAILURE_AUDIT",
                payload={"verdict": "ECHEC"},
                signer_cert=runtime_cert,
                signer_key=runtime_key,
                timestamp_utc=datetime.fromtimestamp(now_ts - 5.0, tz=timezone.utc).isoformat(),
                act_id_prefix="SGF-FAIL",
            )
            append_worm_act(
                reg,
                record_kind="SOVEREIGN_SEAL",
                payload={"verdict": "CONFORME"},
                signer_cert=root_cert,
                signer_key=root_key,
                timestamp_utc=datetime.fromtimestamp(now_ts - 1.0, tz=timezone.utc).isoformat(),
            )
            lines = reg.read_text(encoding="utf-8").splitlines()
            # Delete the middle FAILURE_AUDIT entry (silent omission attempt)
            reg.write_text(lines[0] + "\n" + lines[2] + "\n", encoding="utf-8")
            rep = verify_worm_registry(reg)
            self.assertFalse(rep.ok)
            self.assertTrue(any("SEQUENCE_GAP_DETECTED" in r for r in rep.reasons))

    def test_06_worm_merkle_inclusion_and_append_only_consistency(self) -> None:
        leaves = [merkle_leaf_hash(hashlib.sha256(f"act:{i}".encode()).digest()) for i in range(5)]
        root5 = compute_merkle_root(leaves)
        for idx in range(5):
            from supela_kernel import build_merkle_inclusion_proof

            proof = build_merkle_inclusion_proof(leaves, idx)
            self.assertTrue(verify_merkle_inclusion_proof(leaves[idx], idx, 5, proof, root5))
            self.assertFalse(verify_merkle_inclusion_proof(leaves[(idx + 1) % 5], idx, 5, proof, root5))

        old3 = leaves[:3]
        root3 = compute_merkle_root(old3)
        ok, reasons = verify_append_only_consistency(old3, leaves, root3, root5)
        self.assertTrue(ok, reasons)

        # Split-view / rewritten history at index 1 detected
        forked = list(leaves)
        forked[1] = merkle_leaf_hash(hashlib.sha256(b"rewritten-act:1").digest())
        fork_root = compute_merkle_root(forked)
        ok_fork, fork_reasons = verify_append_only_consistency(old3, forked, root3, fork_root)
        self.assertFalse(ok_fork)
        self.assertIn("HISTORY_FORK_AT_INDEX:1", fork_reasons)

    def test_07_worm_timestamp_regression_and_external_witness_anchor(self) -> None:
        now_ts = time.time()
        root_key, root_cert, _rk, _rc, _crl, _agents = _make_pki_and_agents(now_ts)
        with tempfile.TemporaryDirectory() as tmpdir:
            reg = Path(tmpdir) / "supela-registry.jsonl"
            initialize_worm_genesis(
                reg, root_cert=root_cert, root_key=root_key,
                timestamp_utc=datetime.fromtimestamp(now_ts, tz=timezone.utc).isoformat(),
            )
            with self.assertRaises(ValueError):
                append_worm_act(
                    reg,
                    record_kind="SOVEREIGN_SEAL",
                    payload={"x": 1},
                    signer_cert=root_cert,
                    signer_key=root_key,
                    timestamp_utc=datetime.fromtimestamp(now_ts - 60.0, tz=timezone.utc).isoformat(),
                )

        # Honest LOCAL_UNANCHORED vs independent External Witness
        digest = "a" * 64
        witness_key = generate_p256_keypair()
        anchor = issue_external_witness_anchor(
            target_digest=digest,
            witness_id="witness:tsa-independent",
            witness_key=witness_key,
            forbidden_fingerprints=[root_key.key_fingerprint()],
            anchored_utc=datetime.fromtimestamp(now_ts, tz=timezone.utc).isoformat(),
        )
        ok_w, st_w = verify_external_timestamp_anchor(
            anchor, expected_target_digest=digest, forbidden_fingerprints=[root_key.key_fingerprint()]
        )
        self.assertTrue(ok_w)
        self.assertEqual(st_w, "EXTERNAL_WITNESS_VERIFIED")

        # Root posing as external witness is rejected (Non-dit #4)
        with self.assertRaises(ValueError):
            issue_external_witness_anchor(
                target_digest=digest,
                witness_id="witness:self",
                witness_key=root_key,
                forbidden_fingerprints=[root_key.key_fingerprint()],
            )

    def test_08_vacuous_pass_zero_files_or_zero_tests_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            empty_manifest = tmp / "MANIFEST_EMPTY.json"
            empty_manifest.write_text(json.dumps({"files": {}, "bundle_sha256": "0" * 64}), encoding="utf-8")
            res_c = probe_corpus_manifest(empty_manifest, tmp, min_files=1)
            self.assertEqual(res_c.verdict, "FAIL")
            self.assertTrue(any("VACUOUS_PASS_FORBIDDEN" in r for r in res_c.reasons))

            res_d = probe_delta_command([sys.executable, "-c", "print('Ran 0 tests')"], tmp, min_tests_passed=1)
            self.assertEqual(res_d.verdict, "FAIL")
            self.assertTrue(any("VACUOUS_PASS_FORBIDDEN" in r for r in res_d.reasons))

    def test_09_sybil_duplicate_agent_key_and_circular_ev_ia_rejected(self) -> None:
        now_ts = time.time()
        root_key, root_cert, runtime_key, runtime_cert, crl, agents = _make_pki_and_agents(now_ts)
        # Clone agent 0 key onto agent 1
        dup_cert = issue_ephemeral_certificate(
            runtime_cert=runtime_cert,
            runtime_key=runtime_key,
            cert_id="CERT-EPH-T5-DUP",
            subject_id="supela-agent-delta",
            subject_role="ai_evaluator",
            ephemeral_key=agents[0].keypair,
            not_before_ts=now_ts - 30.0,
            not_after_ts=now_ts + 600.0,
            allowed_scopes=("T5",),
        )
        sybil_agents = [
            agents[0],
            SwarmAgentIdentity("supela-agent-delta", "T5", "ai_evaluator", dup_cert, agents[0].keypair),
            agents[2],
            agents[3],
        ]
        kernel = HardenedSupelaKernel(require_dpapi=False)
        try:
            py = Path(sys.executable).resolve()
            py_sha = hashlib.sha256(py.read_bytes()).hexdigest()
            res_asym = probe_asymmetry_guards(
                kernel=kernel,
                chain_nodes=(ExecutionChainNode("interpreter", py, expected_sha256=py_sha),),
                agent_identities=sybil_agents,
                root_cert=root_cert,
                runtime_cert=runtime_cert,
                now_ts=now_ts,
                crl=crl,
                acl_checker=lambda _p: [],
            )
            self.assertEqual(res_asym.verdict, "FAIL")
            self.assertTrue(any("SYBIL_DUPLICATE_AGENT_KEY" in r for r in res_asym.reasons))

            with tempfile.TemporaryDirectory() as tmpdir:
                tmp = Path(tmpdir)
                coord = SGF01SwarmCoordinator(
                    kernel=kernel, root_cert=root_cert, runtime_cert=runtime_cert, runtime_key=runtime_key, crl=crl
                )
                res_ev = coord.run_quorum_evaluation(
                    trigger="EV-IA",
                    agent_identities=agents,
                    corpus_probe=lambda: _pass_probe("A12", tmp),
                    delta_probe=lambda: _pass_probe("T5", tmp),
                    asymmetry_probe=lambda: _pass_probe("T6", tmp),
                    integrity_probe=lambda: _pass_probe("WORM_CHAIN", tmp),
                    registry_path=tmp / "registry" / "supela-registry.jsonl",
                    attestation_output_path=tmp / "att.json",
                    now_ts=now_ts,
                )
                self.assertEqual(res_ev.verdict, "ECHEC")
                self.assertTrue(any("INVALID_OR_CIRCULAR_TRIGGER:EV-IA" in r for r in res_ev.reasons))
        finally:
            kernel.close()

    def test_10_ai_forbidden_from_sovereign_gold_seal_and_pi0_blocks_seal(self) -> None:
        now_ts = time.time()
        root_key, root_cert, runtime_key, runtime_cert, crl, agents = _make_pki_and_agents(now_ts)
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            reg_path = tmp / "registry" / "supela-registry.jsonl"
            att_path = tmp / "supela-multiai-attestation.json"
            initialize_worm_genesis(
                reg_path, root_cert=root_cert, root_key=root_key,
                timestamp_utc=datetime.fromtimestamp(now_ts - 5.0, tz=timezone.utc).isoformat(),
            )
            kernel = HardenedSupelaKernel(require_dpapi=False)
            try:
                coord = SGF01SwarmCoordinator(
                    kernel=kernel, root_cert=root_cert, runtime_cert=runtime_cert, runtime_key=runtime_key, crl=crl
                )
                res_q = coord.run_quorum_evaluation(
                    trigger="EV-CI",
                    agent_identities=agents,
                    corpus_probe=lambda: _pass_probe("A12", tmp),
                    delta_probe=lambda: _pass_probe("T5", tmp),
                    asymmetry_probe=lambda: _pass_probe("T6", tmp),
                    integrity_probe=lambda: probe_integrity_worm(reg_path),
                    registry_path=reg_path,
                    attestation_output_path=att_path,
                    now_ts=now_ts,
                )
                self.assertEqual(res_q.verdict, "CONFORME")
                self.assertEqual(res_q.consensus, "QUORUM_CONVERGENT_PENDING_SOVEREIGN_SEAL")
                self.assertFalse(res_q.attestation["sovereign_truth_established"])

                # AI arbiter (role='ai' or AI-tainted key) blocked by CTO-06
                with self.assertRaises(PermissionError):
                    coord.seal_sovereign_gold(
                        attestation_path=att_path,
                        registry_path=reg_path,
                        output_dir=tmp,
                        arbiter_id="ai:rogue",
                        arbiter_role="ai",
                        arbiter_cert=root_cert,
                        arbiter_key=root_key,
                        now_ts=now_ts,
                    )

                # Active Pi0 blocks sovereign gold sealing even with valid human Root (Non-dit #3)
                kernel.apply_pi0("freeze")
                with self.assertRaises(PermissionError) as ctx:
                    coord.seal_sovereign_gold(
                        attestation_path=att_path,
                        registry_path=reg_path,
                        output_dir=tmp,
                        arbiter_id="human:arbiter",
                        arbiter_role="human_sovereign",
                        arbiter_cert=root_cert,
                        arbiter_key=root_key,
                        now_ts=now_ts,
                    )
                self.assertIn("PI0_SUSPENSION_ACTIVE", str(ctx.exception))
            finally:
                kernel.close()

    def test_11_end_to_end_quorum_gold_seal_and_standalone_offline_verifier(self) -> None:
        now_ts = time.time()
        root_key, root_cert, runtime_key, runtime_cert, crl, agents = _make_pki_and_agents(now_ts)
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            reg_path = tmp / "registry" / "supela-registry.jsonl"
            att_path = tmp / "supela-multiai-attestation.json"
            initialize_worm_genesis(
                reg_path, root_cert=root_cert, root_key=root_key,
                timestamp_utc=datetime.fromtimestamp(now_ts - 5.0, tz=timezone.utc).isoformat(),
            )
            kernel = HardenedSupelaKernel(require_dpapi=False)
            try:
                py = Path(sys.executable).resolve()
                py_sha = hashlib.sha256(py.read_bytes()).hexdigest()
                coord = SGF01SwarmCoordinator(
                    kernel=kernel, root_cert=root_cert, runtime_cert=runtime_cert, runtime_key=runtime_key, crl=crl
                )
                res_q = coord.run_quorum_evaluation(
                    trigger="EV-GIT",
                    agent_identities=agents,
                    corpus_probe=lambda: _pass_probe("A12", tmp),
                    delta_probe=lambda: _pass_probe("T5", tmp),
                    asymmetry_probe=lambda: probe_asymmetry_guards(
                        kernel=kernel,
                        chain_nodes=(ExecutionChainNode("interpreter", py, expected_sha256=py_sha),),
                        agent_identities=agents,
                        root_cert=root_cert,
                        runtime_cert=runtime_cert,
                        now_ts=now_ts,
                        crl=crl,
                        acl_checker=lambda _p: [],
                    ),
                    integrity_probe=lambda: probe_integrity_worm(reg_path),
                    registry_path=reg_path,
                    attestation_output_path=att_path,
                    now_ts=now_ts,
                )
                self.assertEqual(res_q.verdict, "CONFORME")
                res_s = coord.seal_sovereign_gold(
                    attestation_path=att_path,
                    registry_path=reg_path,
                    output_dir=tmp,
                    arbiter_id="human:arbiter",
                    arbiter_role="human_sovereign",
                    arbiter_cert=root_cert,
                    arbiter_key=root_key,
                    now_ts=now_ts,
                    # Scripted monotonic clock: settle-time math is verified
                    # deterministically; no wall-clock timing can flake.
                    perf_counter_ns=_ScriptedClockNs(
                        [1_000_000_000, 1_008_500_000]
                    ),
                )
                self.assertEqual(res_s.verdict, "CONFORME")
                self.assertEqual(res_s.consensus, "SOVEREIGN_GOLD_SEALED")
                self.assertEqual(res_s.post_worm_settle_ms, 8.5)

                ok_v, summary = verify_bundle_dir(tmp, min_crl_version=1)
                self.assertTrue(ok_v, summary)
                self.assertEqual(summary["timestamp_anchor_status"], "LOCAL_UNANCHORED")
                self.assertFalse(summary["opposable_time_proven"])

                # Subprocess CLI verification via python -I
                proc = subprocess.run(
                    [sys.executable, "-I", str(_CTO_ROOT / "verify_sovereign_bundle.py"), "--bundle-dir", str(tmp)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

                # Non-dit #6: clearing unproven_assumptions breaks verification
                gold_path = tmp / "supela-gold.json"
                gold_obj = json.loads(gold_path.read_text(encoding="utf-8"))
                gold_obj["unproven_assumptions"] = []
                gold_path.write_text(json.dumps(gold_obj, indent=2), encoding="utf-8")
                ok_bad, errs_bad = verify_bundle_dir(tmp)
                self.assertFalse(ok_bad)
                self.assertIn("UNPROVEN_ASSUMPTIONS_MISSING_OR_EMPTY", errs_bad["errors"])
            finally:
                kernel.close()

    def test_12_standalone_verifier_zero_supela_kernel_imports_ast(self) -> None:
        verifier_src = (_CTO_ROOT / "verify_sovereign_bundle.py").read_text(encoding="utf-8")
        tree = ast.parse(verifier_src)
        imported: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.append(node.module)
        self.assertFalse(any("supela_kernel" in mod for mod in imported), f"Forbidden internal import: {imported}")

    def test_13_envelope_cto13_unsaid_dimensions_and_unproven_assumptions(self) -> None:
        obs = build_non_math_observables(
            {"status": "PASS", "counts": {}, "invariants": {}, "relational_emergence": {}, "reopening": {}, "kernel_governance": {}}
        )
        dims = {entry["dimension"] for entry in obs["unsaid_dimensions_surfaced"]}
        self.assertIn("PKI souveraine 3 niveaux, WORM Merkle et anti-omission SGF-01", dims)
        self.assertIn("Clause d'honnetete residuelle et ancrage temporel externe", dims)

        payload = {
            "schema_version": "supela-proof-envelope/v1",
            "generated_utc": "2026-12-01T08:50:00+00:00",
            "kernel_version": "1.10.0",
            "overall_status": "PASS",
            "manifests": {
                "kernel_manifest_id": "SUPELA-CTO-KERNEL-v1.10.0",
                "kernel_bundle_sha256": "1" * 64,
                "kernel_verified_files": 42,
                "boot_manifest_id": "SUPELA-WINDOWS-BOOT-v0.10.0",
                "boot_bundle_sha256": "2" * 64,
                "boot_verified_files": 13,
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
