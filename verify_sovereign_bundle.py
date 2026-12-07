"""Standalone zero-import offline auditor for Supela SGF-01 Sovereign Gold bundles.

IMPORTANT INVARIANT (Non-dit #2):
This module MUST remain 100% independent of `supela_kernel` (stdlib only).
An external auditor can copy this single file and verify an entire Supela bundle offline.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

# NIST P-256 / secp256r1 curve parameters
_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_A = _P - 3
_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_HALF_N = _N // 2
_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")
_GENESIS_PREV = "0" * 64
_HEX = frozenset("0123456789abcdef")
_VALID_TRIGGERS = frozenset(("EV-FS", "EV-GIT", "EV-CI", "EV-AUDIT"))


def _canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _is_sha256_hex(val: Any) -> bool:
    return isinstance(val, str) and len(val) == 64 and all(ch in _HEX for ch in val)


def _is_on_curve(x: int, y: int) -> bool:
    if not (0 <= x < _P and 0 <= y < _P):
        return False
    return (y * y - (x * x * x + _A * x + _B)) % _P == 0


def _j_double(pt: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = pt
    if z1 == 0 or y1 == 0:
        return (0, 1, 0)
    z1_sq = (z1 * z1) % _P
    y1_sq = (y1 * y1) % _P
    s = (4 * x1 * y1_sq) % _P
    m = (3 * (x1 - z1_sq) * (x1 + z1_sq)) % _P
    x3 = (m * m - 2 * s) % _P
    y3 = (m * (s - x3) - 8 * y1_sq * y1_sq) % _P
    z3 = (2 * y1 * z1) % _P
    return (x3, y3, z3)


def _j_add(p1: tuple[int, int, int], p2: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1_sq = (z1 * z1) % _P
    z2_sq = (z2 * z2) % _P
    u1 = (x1 * z2_sq) % _P
    u2 = (x2 * z1_sq) % _P
    s1 = (y1 * z2 * z2_sq) % _P
    s2 = (y2 * z1 * z1_sq) % _P
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _j_double(p1)
    h = (u2 - u1) % _P
    r = (s2 - s1) % _P
    h_sq = (h * h) % _P
    h_cu = (h * h_sq) % _P
    v = (u1 * h_sq) % _P
    x3 = (r * r - h_cu - 2 * v) % _P
    y3 = (r * (v - x3) - s1 * h_cu) % _P
    z3 = (h * z1 * z2) % _P
    return (x3, y3, z3)


def _j_to_affine(pt: tuple[int, int, int]) -> tuple[int, int] | None:
    x, y, z = pt
    if z == 0:
        return None
    z_inv = pow(z, -1, _P)
    z_inv2 = (z_inv * z_inv) % _P
    z_inv3 = (z_inv2 * z_inv) % _P
    return ((x * z_inv2) % _P, (y * z_inv3) % _P)


def _scalar_mul(k: int, affine_pt: tuple[int, int]) -> tuple[int, int] | None:
    k = k % _N
    if k == 0:
        return None
    acc = (0, 1, 0)
    addend = (affine_pt[0], affine_pt[1], 1)
    while k:
        if k & 1:
            acc = _j_add(acc, addend)
        addend = _j_double(addend)
        k >>= 1
    return _j_to_affine(acc)


def _parse_sec1_hex(pub_hex: str) -> tuple[int, int]:
    norm = pub_hex.strip().lower()
    if len(norm) != 130 or not norm.startswith("04"):
        raise ValueError("Invalid uncompressed SEC1 P-256 key.")
    raw = bytes.fromhex(norm)
    x = int.from_bytes(raw[1:33], "big")
    y = int.from_bytes(raw[33:65], "big")
    if not _is_on_curve(x, y):
        raise ValueError("Point not on NIST P-256.")
    return x, y


def _sec1_from_pem(pem_text: str) -> str:
    lines = [ln.strip() for ln in pem_text.strip().splitlines() if ln.strip() and not ln.strip().startswith("-----")]
    if not lines:
        raise ValueError("Empty PEM.")
    der = base64.b64decode("".join(lines).encode("ascii"), validate=True)
    if len(der) != 91 or not der.startswith(_SPKI_PREFIX):
        raise ValueError("Invalid P-256 SPKI PEM.")
    sec1_hex = der[len(_SPKI_PREFIX) :].hex()
    _parse_sec1_hex(sec1_hex)
    return sec1_hex


def _fingerprint_sec1(pub_hex: str) -> str:
    x, y = _parse_sec1_hex(pub_hex)
    return hashlib.sha256(b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")).hexdigest()


def _verify_p256_canonical(pub_hex: str, payload: dict[str, Any], sig_b64: str) -> bool:
    try:
        qx, qy = _parse_sec1_hex(pub_hex)
        raw = base64.b64decode(sig_b64.strip().encode("ascii"), validate=True)
        if len(raw) != 64:
            return False
        r = int.from_bytes(raw[:32], "big")
        s = int.from_bytes(raw[32:], "big")
        if not (1 <= r < _N and 1 <= s <= _HALF_N):
            return False
        digest = hashlib.sha256(_canonical_json(payload).encode("utf-8")).digest()
        z = int.from_bytes(digest, "big") % _N
        w = pow(s, -1, _N)
        u1 = (z * w) % _N
        u2 = (r * w) % _N
        p1 = _scalar_mul(u1, (_GX, _GY))
        p2 = _scalar_mul(u2, (qx, qy))
        if p1 is None and p2 is None:
            return False
        if p1 is None:
            res = p2
        elif p2 is None:
            res = p1
        else:
            res = _j_to_affine(_j_add((p1[0], p1[1], 1), (p2[0], p2[1], 1)))
        return res is not None and (res[0] % _N) == r
    except Exception:
        return False


def _merkle_leaf(raw_32b: bytes) -> str:
    return hashlib.sha256(b"\x00" + raw_32b).hexdigest()


def _merkle_node(left_hex: str, right_hex: str) -> str:
    return hashlib.sha256(b"\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)).hexdigest()


def _merkle_root(leaves: list[str]) -> str:
    n = len(leaves)
    if n == 0:
        raise ValueError("Empty Merkle tree.")
    if n == 1:
        return leaves[0]
    k = 1 << ((n - 1).bit_length() - 1)
    return _merkle_node(_merkle_root(leaves[:k]), _merkle_root(leaves[k:]))


def _verify_merkle_proof(leaf_hex: str, index: int, tree_size: int, proof: list[dict[str, str]], root: str) -> bool:
    if not (_is_sha256_hex(leaf_hex) and _is_sha256_hex(root)):
        return False
    if tree_size < 1 or not (0 <= index < tree_size):
        return False
    if tree_size == 1:
        return len(proof) == 0 and hmac.compare_digest(leaf_hex, root)
    cur = leaf_hex
    try:
        for step in proof:
            side = step.get("side")
            sib = step.get("hash", "")
            if not _is_sha256_hex(sib):
                return False
            if side == "right":
                cur = _merkle_node(cur, sib)
            elif side == "left":
                cur = _merkle_node(sib, cur)
            else:
                return False
    except Exception:
        return False
    return hmac.compare_digest(cur, root)


def _cert_signable(cert: dict[str, Any]) -> dict[str, Any]:
    return {
        "cert_id": cert["cert_id"],
        "tier": cert["tier"],
        "subject_id": cert["subject_id"],
        "subject_role": cert["subject_role"],
        "issuer_cert_id": cert["issuer_cert_id"],
        "public_key_sec1_hex": cert["public_key_sec1_hex"],
        "key_fingerprint": cert["key_fingerprint"],
        "not_before_ts": float(cert["not_before_ts"]),
        "not_after_ts": float(cert["not_after_ts"]),
        "allowed_scopes": list(cert.get("allowed_scopes", ())),
    }


def _verify_pki_chain(
    leaf: dict[str, Any],
    runtime: dict[str, Any],
    root: dict[str, Any],
    *,
    now_ts: float,
    crl: dict[str, Any] | None,
    min_crl_version: int,
    required_scope: str,
) -> list[str]:
    errs: list[str] = []
    if root.get("tier") != "ROOT":
        errs.append("INVALID_ROOT_TIER")
    if runtime.get("tier") != "RUNTIME":
        errs.append("INVALID_RUNTIME_TIER")
    if leaf.get("tier") != "EPHEMERAL":
        errs.append("INVALID_EPHEMERAL_TIER")
    if str(root.get("subject_role", "")).strip().lower() == "ai":
        errs.append("AI_FORBIDDEN_AS_PKI_ROOT")
    if str(runtime.get("subject_role", "")).strip().lower() == "ai":
        errs.append("AI_FORBIDDEN_AS_PKI_RUNTIME")
    if root.get("issuer_cert_id") != root.get("cert_id"):
        errs.append("ROOT_NOT_SELF_ISSUED")
    if runtime.get("issuer_cert_id") != root.get("cert_id"):
        errs.append("RUNTIME_ISSUER_MISMATCH")
    if leaf.get("issuer_cert_id") != runtime.get("cert_id"):
        errs.append("EPHEMERAL_ISSUER_MISMATCH")

    fps: list[str] = []
    for lbl, cert in (("ROOT", root), ("RUNTIME", runtime), ("EPHEMERAL", leaf)):
        try:
            fp = _fingerprint_sec1(str(cert["public_key_sec1_hex"]))
            if fp != cert.get("key_fingerprint"):
                errs.append(f"{lbl}_FINGERPRINT_MISMATCH")
            fps.append(fp)
        except Exception:
            errs.append(f"{lbl}_INVALID_KEY")
    if len(fps) == 3 and len(set(fps)) != 3:
        errs.append("SYBIL_TIER_KEY_REUSE")

    if not _verify_p256_canonical(str(root.get("public_key_sec1_hex", "")), _cert_signable(root), str(root.get("signature_b64", ""))):
        errs.append("ROOT_SIGNATURE_INVALID")
    if not _verify_p256_canonical(str(root.get("public_key_sec1_hex", "")), _cert_signable(runtime), str(runtime.get("signature_b64", ""))):
        errs.append("RUNTIME_SIGNATURE_INVALID")
    if not _verify_p256_canonical(str(runtime.get("public_key_sec1_hex", "")), _cert_signable(leaf), str(leaf.get("signature_b64", ""))):
        errs.append("EPHEMERAL_SIGNATURE_INVALID")

    for lbl, cert in (("ROOT", root), ("RUNTIME", runtime), ("EPHEMERAL", leaf)):
        if not (float(cert["not_before_ts"]) <= now_ts <= float(cert["not_after_ts"])):
            errs.append(f"{lbl}_EXPIRED_OR_NOT_YET_VALID")

    if required_scope not in list(leaf.get("allowed_scopes", ())):
        errs.append(f"SCOPE_MISSING:{required_scope}")

    if crl is not None:
        if crl.get("issuer_cert_id") != root.get("cert_id"):
            errs.append("CRL_ISSUER_MISMATCH")
        crl_signable = {
            "crl_version": int(crl["crl_version"]),
            "issuer_cert_id": crl["issuer_cert_id"],
            "issued_at_ts": float(crl["issued_at_ts"]),
            "revoked_cert_ids": list(crl.get("revoked_cert_ids", ())),
            "revoked_fingerprints": list(crl.get("revoked_fingerprints", ())),
        }
        if not _verify_p256_canonical(str(root.get("public_key_sec1_hex", "")), crl_signable, str(crl.get("signature_b64", ""))):
            errs.append("CRL_SIGNATURE_INVALID")
        if int(crl.get("crl_version", 0)) < min_crl_version:
            errs.append("CRL_ROLLBACK_DETECTED")
        rev_ids = set(crl.get("revoked_cert_ids", ()))
        rev_fps = set(crl.get("revoked_fingerprints", ()))
        for lbl, cert in (("ROOT", root), ("RUNTIME", runtime), ("EPHEMERAL", leaf)):
            if cert.get("cert_id") in rev_ids or cert.get("key_fingerprint") in rev_fps:
                errs.append(f"CERT_REVOKED:{lbl}")

    return errs


def verify_bundle_dir(bundle_dir: Path, *, min_crl_version: int = 0) -> tuple[bool, dict[str, Any]]:
    """Verify an entire exported Supela Sovereign Gold bundle offline with zero internal imports."""
    errors: list[str] = []
    required_paths = {
        "public_pem": bundle_dir / "supela-public.pem",
        "attestation": bundle_dir / "supela-multiai-attestation.json",
        "gold_json": bundle_dir / "supela-gold.json",
        "gold_sha256": bundle_dir / "supela-gold.sha256",
        "gold_sig": bundle_dir / "supela-gold.sig.b64",
        "worm_registry": bundle_dir / "registry" / "supela-registry.jsonl",
    }
    for name, p in required_paths.items():
        if not p.is_file():
            errors.append(f"MISSING_BUNDLE_FILE:{name}:{p.name}")
    if errors:
        return False, {"ok": False, "errors": errors}

    try:
        pem_sec1 = _sec1_from_pem(required_paths["public_pem"].read_text(encoding="utf-8"))
        pem_fp = _fingerprint_sec1(pem_sec1)
    except Exception as exc:
        return False, {"ok": False, "errors": [f"INVALID_PUBLIC_PEM:{exc}"]}

    try:
        attestation = json.loads(required_paths["attestation"].read_text(encoding="utf-8"))
        gold = json.loads(required_paths["gold_json"].read_text(encoding="utf-8"))
    except Exception as exc:
        return False, {"ok": False, "errors": [f"JSON_PARSE_ERROR:{exc}"]}

    # 1. Verify Gold JSON SHA-256 and ECDSA P-256 sovereign signature
    gold_sha_text = required_paths["gold_sha256"].read_text(encoding="utf-8").strip().split()[0]
    expected_gold_sha = _sha256_hex(_canonical_json(gold))
    if not _is_sha256_hex(gold_sha_text) or not hmac.compare_digest(gold_sha_text, expected_gold_sha):
        errors.append("GOLD_SHA256_MISMATCH")

    gold_sig_b64 = required_paths["gold_sig"].read_text(encoding="utf-8").strip()
    if not _verify_p256_canonical(pem_sec1, gold, gold_sig_b64):
        errors.append("GOLD_ECDSA_SIGNATURE_INVALID")

    if gold.get("sovereign_verdict") != "CONFORME":
        errors.append("GOLD_VERDICT_NOT_CONFORME")
    if str(gold.get("arbiter_role", "")).strip().lower() == "ai":
        errors.append("AI_FORBIDDEN_AS_SOVEREIGN_ARBITER")
    if gold.get("arbiter_key_fingerprint") != pem_fp:
        errors.append("GOLD_PEM_FINGERPRINT_MISMATCH")

    # Non-dit #6: mandatory residual boundary honesty
    unproven = gold.get("unproven_assumptions")
    if not isinstance(unproven, list) or len(unproven) == 0 or not all(isinstance(x, str) and x.strip() for x in unproven):
        errors.append("UNPROVEN_ASSUMPTIONS_MISSING_OR_EMPTY")

    # 2. Verify Attestation link, non-AI separation, PKI 3-tier chain, and 4/4 signatures
    att_sha = _sha256_hex(_canonical_json(attestation))
    if not hmac.compare_digest(str(gold.get("attestation_sha256", "")), att_sha):
        errors.append("GOLD_ATTESTATION_HASH_MISMATCH")
    if attestation.get("consensus") != "QUORUM_CONVERGENT_PENDING_SOVEREIGN_SEAL":
        errors.append("ATTESTATION_CONSENSUS_INVALID")
    if attestation.get("quorum") != "4/4":
        errors.append("ATTESTATION_QUORUM_NOT_4_4")
    if attestation.get("sovereign_truth_established") is not False:
        errors.append("ATTESTATION_MUST_NOT_SELF_ESTABLISH_TRUTH")
    if attestation.get("human_arbitration_required") is not True:
        errors.append("ATTESTATION_MUST_REQUIRE_HUMAN_ARBITRATION")
    if attestation.get("trigger") not in _VALID_TRIGGERS:
        errors.append(f"INVALID_TRIGGER:{attestation.get('trigger')}")

    pki = attestation.get("pki_bundle", {})
    root_cert = pki.get("root_cert", {})
    runtime_cert = pki.get("runtime_cert", {})
    crl = pki.get("crl")
    ephemeral_certs = pki.get("ephemeral_certs", {})

    if root_cert.get("public_key_sec1_hex") != pem_sec1:
        errors.append("ROOT_CERT_PEM_MISMATCH")
    if root_cert.get("cert_id") != gold.get("arbiter_cert_id"):
        errors.append("ARBITER_CERT_ID_MISMATCH")

    try:
        seal_ts = datetime.fromisoformat(str(gold["sealed_utc"])).timestamp()
    except Exception:
        errors.append("GOLD_SEALED_UTC_INVALID")
        seal_ts = 0.0

    entries = attestation.get("attestations", [])
    if not isinstance(entries, list) or len(entries) != 4:
        errors.append("ATTESTATION_ENTRIES_COUNT_NOT_4")
        entries = []

    scopes_seen: set[str] = set()
    agent_fps: set[str] = set()
    for entry in entries:
        scope = str(entry.get("scope", ""))
        scopes_seen.add(scope)
        if entry.get("verdict") != "PASS":
            errors.append(f"AGENT_VERDICT_NOT_PASS:{scope}")
        cert = ephemeral_certs.get(scope)
        if not isinstance(cert, dict):
            errors.append(f"MISSING_EPHEMERAL_CERT:{scope}")
            continue
        agent_fps.add(str(cert.get("key_fingerprint", "")))
        if seal_ts > 0.0:
            errors.extend(
                f"PKI:{scope}:{e}"
                for e in _verify_pki_chain(
                    cert,
                    runtime_cert,
                    root_cert,
                    now_ts=seal_ts,
                    crl=crl,
                    min_crl_version=min_crl_version,
                    required_scope=scope,
                )
            )
        signable = {k: v for k, v in entry.items() if k != "signature_b64"}
        if not _verify_p256_canonical(str(cert.get("public_key_sec1_hex", "")), signable, str(entry.get("signature_b64", ""))):
            errors.append(f"AGENT_SIGNATURE_INVALID:{scope}")

        # Non-dit #5: reject vacuous metrics
        metrics = entry.get("metrics", {})
        if scope == "A12" and int(metrics.get("files_verified", 0)) < 1:
            errors.append("VACUOUS_PASS_A12_ZERO_FILES")
        elif scope == "T5":
            ev = entry.get("command_evidence")
            if not isinstance(ev, dict) or ev.get("exit_code") != 0:
                errors.append("T5_MISSING_OR_FAILED_COMMAND_EVIDENCE")
        elif scope == "T6" and int(metrics.get("distinct_agent_keys", 0)) != 4:
            errors.append("T6_DISTINCT_AGENT_KEYS_NOT_4")
        elif scope == "WORM_CHAIN" and int(metrics.get("acts_count", 0)) < 1:
            errors.append("VACUOUS_PASS_WORM_ZERO_ACTS")

    if scopes_seen != {"A12", "T5", "T6", "WORM_CHAIN"}:
        errors.append("ATTESTATION_SCOPES_INCOMPLETE")
    if len(agent_fps) != 4:
        errors.append("SYBIL_DUPLICATE_AGENT_KEY")

    # 3. Verify WORM registry (sequence gaps, prev_hash, payload act_hash, Merkle root, monotonic TS, signatures)
    trusted_worm_keys = {
        str(root_cert.get("cert_id", "")): str(root_cert.get("public_key_sec1_hex", "")),
        str(runtime_cert.get("cert_id", "")): str(runtime_cert.get("public_key_sec1_hex", "")),
    }
    worm_lines = [ln.strip() for ln in required_paths["worm_registry"].read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not worm_lines:
        errors.append("WORM_REGISTRY_EMPTY")
        worm_records: list[dict[str, Any]] = []
    else:
        worm_records = [json.loads(ln) for ln in worm_lines]

    prev_hash = _GENESIS_PREV
    prev_ts: float | None = None
    leaves: list[str] = []
    for idx, rec in enumerate(worm_records):
        if rec.get("sequence_index") != idx:
            errors.append(f"WORM_SEQUENCE_GAP:{idx}")
        if not hmac.compare_digest(str(rec.get("previous_act_hash", "")), prev_hash):
            errors.append(f"WORM_PREV_HASH_BROKEN:{idx}")
        exp_act_hash = _sha256_hex(f"{rec.get('previous_act_hash')}|{_canonical_json(rec.get('payload'))}")
        if not hmac.compare_digest(str(rec.get("act_hash", "")), exp_act_hash):
            errors.append(f"WORM_PAYLOAD_TAMPERED:{idx}")
        leaves.append(_merkle_leaf(bytes.fromhex(exp_act_hash)))
        exp_root = _merkle_root(leaves)
        if not hmac.compare_digest(str(rec.get("merkle_root", "")), exp_root):
            errors.append(f"WORM_MERKLE_ROOT_MISMATCH:{idx}")
        try:
            dt = datetime.fromisoformat(str(rec["timestamp_utc"]))
            if dt.tzinfo is None:
                raise ValueError("naive ts")
            cur_ts = dt.timestamp()
            if prev_ts is not None and cur_ts < prev_ts:
                errors.append(f"WORM_TIMESTAMP_REGRESSION:{idx}")
            prev_ts = cur_ts
        except Exception:
            errors.append(f"WORM_TIMESTAMP_INVALID:{idx}")
        cid = str(rec.get("signer_cert_id", ""))
        pk = str(rec.get("signer_pubkey_sec1_hex", ""))
        if trusted_worm_keys.get(cid) != pk:
            errors.append(f"WORM_UNTRUSTED_SIGNER:{idx}")
        signable_rec = {k: v for k, v in rec.items() if k != "signature_b64"}
        if not _verify_p256_canonical(pk, signable_rec, str(rec.get("signature_b64", ""))):
            errors.append(f"WORM_SIGNATURE_INVALID:{idx}")
        prev_hash = str(rec.get("act_hash", ""))

    # 4. Verify Gold <-> WORM & RFC 6962 Merkle inclusion proof
    seq_idx = int(gold.get("worm_sequence_index", -1))
    if not (0 <= seq_idx < len(worm_records)):
        errors.append("GOLD_WORM_INDEX_OUT_OF_RANGE")
    else:
        target_rec = worm_records[seq_idx]
        if target_rec.get("act_id") != gold.get("worm_act_id") or target_rec.get("act_hash") != gold.get("worm_act_hash"):
            errors.append("GOLD_WORM_ACT_MISMATCH")
        if not _verify_merkle_proof(
            str(gold.get("merkle_leaf_hash", "")),
            seq_idx,
            int(gold.get("merkle_tree_size", 0)),
            list(gold.get("merkle_inclusion_proof", ())),
            str(gold.get("merkle_root", "")),
        ):
            errors.append("GOLD_MERKLE_INCLUSION_PROOF_INVALID")

    # 5. Verify External Timestamp Anchor (honest LOCAL_UNANCHORED vs independent witness)
    anchor = gold.get("external_timestamp_anchor")
    if not isinstance(anchor, dict):
        errors.append("EXTERNAL_TIMESTAMP_ANCHOR_MISSING")
    else:
        if anchor.get("target_digest") != gold.get("worm_act_hash"):
            errors.append("TIMESTAMP_ANCHOR_TARGET_MISMATCH")
        st = anchor.get("status")
        if st == "LOCAL_UNANCHORED":
            if anchor.get("opposable_time_proven") is not False:
                errors.append("LOCAL_ANCHOR_FALSELY_CLAIMS_OPPOSABLE_TIME")
        elif st == "EXTERNAL_WITNESS_VERIFIED":
            if anchor.get("opposable_time_proven") is not True:
                errors.append("WITNESS_ANCHOR_INCONSISTENT")
            try:
                wpk = str(anchor["witness_pubkey_sec1_hex"])
                wfp = _fingerprint_sec1(wpk)
                forbidden = {root_cert.get("key_fingerprint"), runtime_cert.get("key_fingerprint"), *agent_fps}
                if wfp != anchor.get("witness_key_fingerprint") or wfp in forbidden:
                    errors.append("WITNESS_NOT_INDEPENDENT")
                w_signable = {
                    "target_digest": anchor["target_digest"],
                    "witness_id": anchor["witness_id"],
                    "witness_pubkey_sec1_hex": wpk,
                    "witness_key_fingerprint": wfp,
                    "anchored_utc": anchor["anchored_utc"],
                }
                if not _verify_p256_canonical(wpk, w_signable, str(anchor.get("signature_b64", ""))):
                    errors.append("WITNESS_SIGNATURE_INVALID")
            except Exception:
                errors.append("WITNESS_VERIFICATION_ERROR")
        else:
            errors.append(f"UNKNOWN_TIMESTAMP_ANCHOR_STATUS:{st}")

    summary = {
        "ok": len(errors) == 0,
        "bundle_dir": str(bundle_dir),
        "worm_acts_verified": len(worm_records),
        "merkle_root": gold.get("merkle_root"),
        "timestamp_anchor_status": (anchor or {}).get("status") if isinstance(anchor, dict) else None,
        "opposable_time_proven": (anchor or {}).get("opposable_time_proven") if isinstance(anchor, dict) else None,
        "unproven_assumptions_count": len(unproven) if isinstance(unproven, list) else 0,
        "errors": errors,
    }
    return len(errors) == 0, summary


_GOLDILOCKS_P = (1 << 64) - (1 << 32) + 1
_GOLDILOCKS_G = 7
_SHA256_OID_BYTES = bytes.fromhex("608648016503040201")


def _sx_verify_consistency(first_size: int, second_size: int, first_root: str, second_root: str, proof: list[str]) -> bool:
    if not (_is_sha256_hex(first_root) and _is_sha256_hex(second_root)):
        return False
    if first_size < 1 or second_size < first_size:
        return False
    if first_size == second_size:
        return len(proof) == 0 and hmac.compare_digest(first_root, second_root)
    if not proof or any(not _is_sha256_hex(h) for h in proof):
        return False
    p = ([first_root] + list(proof)) if (first_size & (first_size - 1)) == 0 else list(proof)
    fn, sn = first_size - 1, second_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = p[0]
    for c in p[1:]:
        if sn == 0:
            return False
        if (fn & 1) or (fn == sn):
            fr = _merkle_node(c, fr)
            sr = _merkle_node(c, sr)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = _merkle_node(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and hmac.compare_digest(fr, first_root) and hmac.compare_digest(sr, second_root)


def _sx_ntt(values: list[int], omega: int) -> list[int]:
    n = len(values)
    a = [v % _GOLDILOCKS_P for v in values]
    bits = n.bit_length() - 1
    for i in range(n):
        rev = int(f"{i:0{bits}b}"[::-1], 2) if bits > 0 else 0
        if i < rev:
            a[i], a[rev] = a[rev], a[i]
    length = 2
    while length <= n:
        w_len = pow(omega, n // length, _GOLDILOCKS_P)
        half = length // 2
        for start in range(0, n, length):
            w = 1
            for k in range(half):
                u = a[start + k]
                v = (a[start + k + half] * w) % _GOLDILOCKS_P
                a[start + k] = (u + v) % _GOLDILOCKS_P
                a[start + k + half] = (u - v) % _GOLDILOCKS_P
                w = (w * w_len) % _GOLDILOCKS_P
        length <<= 1
    return a


def _sx_intt(evals: list[int], omega: int) -> list[int]:
    n = len(evals)
    return [(x * pow(n, -1, _GOLDILOCKS_P)) % _GOLDILOCKS_P for x in _sx_ntt(evals, pow(omega, -1, _GOLDILOCKS_P))]


def _sx_fs_absorb(state: bytes, *items: Any) -> bytes:
    h = hashlib.sha256(state)
    for it in items:
        h.update(_canonical_json(it).encode("utf-8"))
        h.update(b"\x00")
    return h.digest()


def _sx_fs_elem(state: bytes, tag: str) -> tuple[bytes, int]:
    nxt = _sx_fs_absorb(state, tag)
    val = int.from_bytes(nxt[:8], "big") % _GOLDILOCKS_P
    return nxt, (val if val != 0 else 1)


def _sx_verify_stark(proof: dict[str, Any], expected_anchor: str) -> bool:
    try:
        if proof.get("schema") != "SUPELA:STARK_FRI:v1" or proof.get("anchor_digest_hex") != expected_anchor:
            return False
        trace_len = int(proof["trace_len"])
        blowup = int(proof["blowup"])
        num_queries = int(proof["num_queries"])
        if trace_len < 8 or (trace_len & (trace_len - 1)) != 0 or blowup < 4 or (blowup & (blowup - 1)) != 0:
            return False
        if num_queries < 4 or len(proof.get("queries", [])) != num_queries:
            return False
        s0_exp = int.from_bytes(hashlib.sha256(bytes.fromhex(expected_anchor)).digest()[:8], "big") % _GOLDILOCKS_P
        s0 = int(proof["initial_state"])
        if s0 != s0_exp:
            return False
        s_last = int(proof["final_state"])
        trace_root = str(proof["trace_root"])
        fri_roots = [str(r) for r in proof["fri_roots"]]
        final_constant = int(proof["final_constant"]) % _GOLDILOCKS_P
        num_rounds = (2 * trace_len).bit_length() - 1
        if len(fri_roots) != num_rounds:
            return False
        m_size = trace_len * blowup
        omega_n = pow(_GOLDILOCKS_G, (_GOLDILOCKS_P - 1) // trace_len, _GOLDILOCKS_P)
        omega_m = pow(_GOLDILOCKS_G, (_GOLDILOCKS_P - 1) // m_size, _GOLDILOCKS_P)
        omega_n_last = pow(omega_n, trace_len - 1, _GOLDILOCKS_P)
        consts = [
            int.from_bytes(hashlib.sha256(f"SUPELA_AIR_C:{t}".encode("ascii")).digest()[:8], "big") % _GOLDILOCKS_P
            for t in range(trace_len)
        ]
        c_coeffs = _sx_intt(consts, omega_n)
        fs = _sx_fs_absorb(b"SUPELA_STARK_V1", expected_anchor, s0, s_last, trace_len, blowup, trace_root)
        fs, alpha0 = _sx_fs_elem(fs, "alpha0")
        fs, alpha1 = _sx_fs_elem(fs, "alpha1")
        fs, alpha2 = _sx_fs_elem(fs, "alpha2")
        betas: list[int] = []
        for r, rr in enumerate(fri_roots):
            fs = _sx_fs_absorb(fs, f"fri_root_{r}", rr)
            fs, b_r = _sx_fs_elem(fs, f"beta_{r}")
            betas.append(b_r)
        fs = _sx_fs_absorb(fs, "final_constant", final_constant)
        inv2 = pow(2, -1, _GOLDILOCKS_P)
        for q_idx, q in enumerate(proof["queries"]):
            fs = _sx_fs_absorb(fs, "query", q_idx)
            j0 = int.from_bytes(fs[:8], "big") % m_size
            if int(q["j0"]) != j0:
                return False
            nxt_j = (j0 + blowup) % m_size
            t_cur = int(q["t_cur"]) % _GOLDILOCKS_P
            t_nxt = int(q["t_nxt"]) % _GOLDILOCKS_P
            if not _verify_merkle_proof(_merkle_leaf(t_cur.to_bytes(8, "big")), j0, m_size, q["proof_t_cur"], trace_root):
                return False
            if not _verify_merkle_proof(_merkle_leaf(t_nxt.to_bytes(8, "big")), nxt_j, m_size, q["proof_t_nxt"], trace_root):
                return False
            x0 = (_GOLDILOCKS_G * pow(omega_m, j0, _GOLDILOCKS_P)) % _GOLDILOCKS_P
            c_x0 = 0
            for c in reversed(c_coeffs):
                c_x0 = (c_x0 * x0 + c) % _GOLDILOCKS_P
            b0 = ((t_cur - s0) * pow((x0 - 1) % _GOLDILOCKS_P, -1, _GOLDILOCKS_P)) % _GOLDILOCKS_P
            b1 = ((t_cur - s_last) * pow((x0 - omega_n_last) % _GOLDILOCKS_P, -1, _GOLDILOCKS_P)) % _GOLDILOCKS_P
            z_tr = ((pow(x0, trace_len, _GOLDILOCKS_P) - 1) * pow((x0 - omega_n_last) % _GOLDILOCKS_P, -1, _GOLDILOCKS_P)) % _GOLDILOCKS_P
            q_tr = ((t_nxt - pow(t_cur, 3, _GOLDILOCKS_P) - c_x0) * pow(z_tr, -1, _GOLDILOCKS_P)) % _GOLDILOCKS_P
            expected_val = (alpha0 * b0 + alpha1 * b1 + alpha2 * q_tr) % _GOLDILOCKS_P
            cur_j, cur_shift, cur_omega = j0, _GOLDILOCKS_G, omega_m
            if len(q["fri_rounds"]) != num_rounds:
                return False
            for r in range(num_rounds):
                m_r = m_size >> r
                half_r = m_r >> 1
                idx = cur_j % half_r
                opp = idx + half_r
                op = q["fri_rounds"][r]
                if int(op["idx"]) != idx or int(op["opp"]) != opp:
                    return False
                v0, v1 = int(op["v0"]) % _GOLDILOCKS_P, int(op["v1"]) % _GOLDILOCKS_P
                if not _verify_merkle_proof(_merkle_leaf(v0.to_bytes(8, "big")), idx, m_r, op["proof0"], fri_roots[r]):
                    return False
                if not _verify_merkle_proof(_merkle_leaf(v1.to_bytes(8, "big")), opp, m_r, op["proof1"], fri_roots[r]):
                    return False
                if (v0 if cur_j < half_r else v1) != expected_val:
                    return False
                x_idx = (cur_shift * pow(cur_omega, idx, _GOLDILOCKS_P)) % _GOLDILOCKS_P
                fe = ((v0 + v1) * inv2) % _GOLDILOCKS_P
                fo = ((v0 - v1) * inv2 * pow(x_idx, -1, _GOLDILOCKS_P)) % _GOLDILOCKS_P
                expected_val = (fe + betas[r] * fo) % _GOLDILOCKS_P
                cur_j = idx
                cur_shift = (cur_shift * cur_shift) % _GOLDILOCKS_P
                cur_omega = (cur_omega * cur_omega) % _GOLDILOCKS_P
            if expected_val != final_constant:
                return False
        return True
    except Exception:
        return False


def _sx_fp2_add(a: tuple[int, int], b: tuple[int, int]) -> tuple[int, int]:
    return ((a[0] + b[0]) % _GOLDILOCKS_P, (a[1] + b[1]) % _GOLDILOCKS_P)


def _sx_fp2_sub(a: tuple[int, int], b: tuple[int, int]) -> tuple[int, int]:
    return ((a[0] - b[0]) % _GOLDILOCKS_P, (a[1] - b[1]) % _GOLDILOCKS_P)


def _sx_fp2_mul(a: tuple[int, int], b: tuple[int, int]) -> tuple[int, int]:
    return (
        (a[0] * b[0] + 7 * a[1] * b[1]) % _GOLDILOCKS_P,
        (a[0] * b[1] + a[1] * b[0]) % _GOLDILOCKS_P,
    )


def _sx_fp2_scale(a: tuple[int, int], s: int) -> tuple[int, int]:
    sm = s % _GOLDILOCKS_P
    return ((a[0] * sm) % _GOLDILOCKS_P, (a[1] * sm) % _GOLDILOCKS_P)


def _sx_fs_fp2(state: bytes, tag: str) -> tuple[bytes, tuple[int, int]]:
    nxt = _sx_fs_absorb(state, tag)
    c0 = int.from_bytes(nxt[:8], "big") % _GOLDILOCKS_P
    c1 = int.from_bytes(nxt[8:16], "big") % _GOLDILOCKS_P
    if c0 == 0 and c1 == 0:
        c0 = 1
    return nxt, (c0, c1)


def _sx_verify_stark_fp2(proof: dict[str, Any], expected_anchor: str, min_soundness_bits: int = 100) -> bool:
    try:
        if proof.get("schema") != "SUPELA:STARK_FRI_FP2:v2" or proof.get("anchor_digest_hex") != expected_anchor:
            return False
        trace_len = int(proof["trace_len"])
        blowup = int(proof["blowup"])
        num_queries = int(proof["num_queries"])
        pow_bits = int(proof["pow_bits"])
        pow_nonce = int(proof["pow_nonce"])
        if trace_len < 8 or (trace_len & (trace_len - 1)) != 0 or blowup < 4 or (blowup & (blowup - 1)) != 0:
            return False
        if num_queries < 4 or len(proof.get("queries", [])) != num_queries:
            return False
        query_bits = num_queries * ((blowup >> 1).bit_length() - 1)
        if (query_bits + max(0, pow_bits)) < min_soundness_bits:
            return False
        s0_exp = int.from_bytes(hashlib.sha256(bytes.fromhex(expected_anchor)).digest()[:8], "big") % _GOLDILOCKS_P
        s0 = int(proof["initial_state"])
        if s0 != s0_exp:
            return False
        s_last = int(proof["final_state"])
        trace_root = str(proof["trace_root"])
        fri_roots = [str(r) for r in proof["fri_roots"]]
        fc_raw = proof["final_constant"]
        final_constant = (int(fc_raw[0]) % _GOLDILOCKS_P, int(fc_raw[1]) % _GOLDILOCKS_P)
        num_rounds = (2 * trace_len).bit_length() - 1
        if len(fri_roots) != num_rounds:
            return False
        m_size = trace_len * blowup
        omega_n = pow(_GOLDILOCKS_G, (_GOLDILOCKS_P - 1) // trace_len, _GOLDILOCKS_P)
        omega_m = pow(_GOLDILOCKS_G, (_GOLDILOCKS_P - 1) // m_size, _GOLDILOCKS_P)
        omega_n_last = pow(omega_n, trace_len - 1, _GOLDILOCKS_P)
        consts = [
            int.from_bytes(hashlib.sha256(f"SUPELA_AIR_C:{t}".encode("ascii")).digest()[:8], "big") % _GOLDILOCKS_P
            for t in range(trace_len)
        ]
        c_coeffs = _sx_intt(consts, omega_n)
        fs = _sx_fs_absorb(b"SUPELA_STARK_FP2_V2", expected_anchor, s0, s_last, trace_len, blowup, pow_bits, trace_root)
        fs, alpha0 = _sx_fs_fp2(fs, "alpha0")
        fs, alpha1 = _sx_fs_fp2(fs, "alpha1")
        fs, alpha2 = _sx_fs_fp2(fs, "alpha2")
        betas: list[tuple[int, int]] = []
        for r, rr in enumerate(fri_roots):
            fs = _sx_fs_absorb(fs, f"fri_root_{r}", rr)
            fs, b_r = _sx_fs_fp2(fs, f"beta_{r}")
            betas.append(b_r)
        fs = _sx_fs_absorb(fs, "final_constant", list(final_constant))
        if pow_bits > 0:
            if pow_bits > 24 or pow_nonce < 0:
                return False
            dig = hashlib.sha256(fs + pow_nonce.to_bytes(8, "big")).digest()
            if (int.from_bytes(dig[:4], "big") >> (32 - pow_bits)) != 0:
                return False
        elif pow_nonce != 0:
            return False
        fs = _sx_fs_absorb(fs, "pow_nonce", pow_nonce)
        inv2 = pow(2, -1, _GOLDILOCKS_P)
        for q_idx, q in enumerate(proof["queries"]):
            fs = _sx_fs_absorb(fs, "query", q_idx)
            j0 = int.from_bytes(fs[:8], "big") % m_size
            if int(q["j0"]) != j0:
                return False
            nxt_j = (j0 + blowup) % m_size
            t_cur = int(q["t_cur"]) % _GOLDILOCKS_P
            t_nxt = int(q["t_nxt"]) % _GOLDILOCKS_P
            if not _verify_merkle_proof(_merkle_leaf(t_cur.to_bytes(8, "big")), j0, m_size, q["proof_t_cur"], trace_root):
                return False
            if not _verify_merkle_proof(_merkle_leaf(t_nxt.to_bytes(8, "big")), nxt_j, m_size, q["proof_t_nxt"], trace_root):
                return False
            x0 = (_GOLDILOCKS_G * pow(omega_m, j0, _GOLDILOCKS_P)) % _GOLDILOCKS_P
            c_x0 = 0
            for c in reversed(c_coeffs):
                c_x0 = (c_x0 * x0 + c) % _GOLDILOCKS_P
            b0 = ((t_cur - s0) * pow((x0 - 1) % _GOLDILOCKS_P, -1, _GOLDILOCKS_P)) % _GOLDILOCKS_P
            b1 = ((t_cur - s_last) * pow((x0 - omega_n_last) % _GOLDILOCKS_P, -1, _GOLDILOCKS_P)) % _GOLDILOCKS_P
            z_tr = ((pow(x0, trace_len, _GOLDILOCKS_P) - 1) * pow((x0 - omega_n_last) % _GOLDILOCKS_P, -1, _GOLDILOCKS_P)) % _GOLDILOCKS_P
            q_tr = ((t_nxt - pow(t_cur, 3, _GOLDILOCKS_P) - c_x0) * pow(z_tr, -1, _GOLDILOCKS_P)) % _GOLDILOCKS_P
            expected_val = _sx_fp2_add(
                _sx_fp2_add(_sx_fp2_scale(alpha0, b0), _sx_fp2_scale(alpha1, b1)),
                _sx_fp2_scale(alpha2, q_tr),
            )
            cur_j, cur_shift, cur_omega = j0, _GOLDILOCKS_G, omega_m
            if len(q["fri_rounds"]) != num_rounds:
                return False
            for r in range(num_rounds):
                m_r = m_size >> r
                half_r = m_r >> 1
                idx = cur_j % half_r
                opp = idx + half_r
                op = q["fri_rounds"][r]
                if int(op["idx"]) != idx or int(op["opp"]) != opp:
                    return False
                v0 = (int(op["v0"][0]) % _GOLDILOCKS_P, int(op["v0"][1]) % _GOLDILOCKS_P)
                v1 = (int(op["v1"][0]) % _GOLDILOCKS_P, int(op["v1"][1]) % _GOLDILOCKS_P)
                l0 = _merkle_leaf(v0[0].to_bytes(8, "big") + v0[1].to_bytes(8, "big"))
                l1 = _merkle_leaf(v1[0].to_bytes(8, "big") + v1[1].to_bytes(8, "big"))
                if not _verify_merkle_proof(l0, idx, m_r, op["proof0"], fri_roots[r]):
                    return False
                if not _verify_merkle_proof(l1, opp, m_r, op["proof1"], fri_roots[r]):
                    return False
                if (v0 if cur_j < half_r else v1) != expected_val:
                    return False
                x_idx = (cur_shift * pow(cur_omega, idx, _GOLDILOCKS_P)) % _GOLDILOCKS_P
                inv_2x = pow((2 * x_idx) % _GOLDILOCKS_P, -1, _GOLDILOCKS_P)
                fe = _sx_fp2_scale(_sx_fp2_add(v0, v1), inv2)
                fo = _sx_fp2_scale(_sx_fp2_sub(v0, v1), inv_2x)
                expected_val = _sx_fp2_add(fe, _sx_fp2_mul(betas[r], fo))
                cur_j = idx
                cur_shift = (cur_shift * cur_shift) % _GOLDILOCKS_P
                cur_omega = (cur_omega * cur_omega) % _GOLDILOCKS_P
            if expected_val != final_constant:
                return False
        return True
    except Exception:
        return False


def _sx_der_tlv(buf: bytes, offset: int) -> tuple[int, bytes, int]:
    tag = buf[offset]
    offset += 1
    first = buf[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        nb = first & 0x7F
        if nb == 0 or nb > 4 or offset + nb > len(buf):
            raise ValueError("DER_INVALID_LENGTH")
        length = int.from_bytes(buf[offset : offset + nb], "big")
        offset += nb
    if offset + length > len(buf):
        raise ValueError("DER_TRUNCATED")
    return tag, buf[offset : offset + length], offset + length


def _sx_verify_rfc3161_der(der_bytes: bytes, expected_hex: str) -> bool:
    try:
        top_t, top_b, end_p = _sx_der_tlv(der_bytes, 0)
        if top_t != 0x30 or end_p != len(der_bytes):
            return False
        pos = 0
        vt, vb, pos = _sx_der_tlv(top_b, pos)
        if vt != 0x02 or int.from_bytes(vb, "big") != 1:
            return False
        pt, _, pos = _sx_der_tlv(top_b, pos)
        if pt != 0x06:
            return False
        mt, mb, pos = _sx_der_tlv(top_b, pos)
        if mt != 0x30:
            return False
        at, ab, mpos = _sx_der_tlv(mb, 0)
        if at != 0x30:
            return False
        ot, ob, _ = _sx_der_tlv(ab, 0)
        if ot != 0x06 or ob != _SHA256_OID_BYTES:
            return False
        ht, hb, mpos = _sx_der_tlv(mb, mpos)
        if ht != 0x04 or len(hb) != 32 or mpos != len(mb):
            return False
        st, _, pos = _sx_der_tlv(top_b, pos)
        gt, _, pos = _sx_der_tlv(top_b, pos)
        return st == 0x02 and gt == 0x18 and hmac.compare_digest(hb.hex(), expected_hex)
    except Exception:
        return False


def verify_section_x_bundle(bundle_path: Path) -> tuple[bool, dict[str, Any]]:
    """Verify a CTO-14 Section X bundle offline with zero internal imports."""
    if not bundle_path.is_file():
        return False, {"ok": False, "errors": ["SECTION_X_BUNDLE_MISSING"]}
    try:
        bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, {"ok": False, "errors": [f"SECTION_X_JSON_ERROR:{exc}"]}

    errors: list[str] = []
    if bundle.get("schema") != "SUPELA:SectionXBundle:v1":
        errors.append("INVALID_SECTION_X_SCHEMA")

    # 1. Verify Merkle-DAG CIDs and acyclicity
    dag_raw = bundle.get("dag", {})
    nodes_list = dag_raw.get("nodes", [])
    nodes_by_cid: dict[str, dict[str, Any]] = {}
    for nd in nodes_list:
        cid = str(nd.get("cid", ""))
        exp_cid = _sha256_hex(
            "MERKLE_DAG_V1|"
            + _canonical_json({"node_type": nd.get("node_type"), "parents": nd.get("parents", []), "payload": nd.get("payload", {})})
        )
        if not hmac.compare_digest(cid, exp_cid):
            errors.append(f"DAG_CID_MISMATCH:{cid}")
        nodes_by_cid[cid] = nd
    color = {c: 0 for c in nodes_by_cid}

    def _dfs(cur: str) -> None:
        color[cur] = 1
        for p in nodes_by_cid[cur].get("parents", []):
            if p not in nodes_by_cid:
                errors.append(f"DAG_DANGLING_PARENT:{cur}->{p}")
                continue
            if color[p] == 1:
                errors.append(f"DAG_CYCLE_DETECTED:{cur}->{p}")
            elif color[p] == 0:
                _dfs(p)
        color[cur] = 2

    for c in sorted(nodes_by_cid):
        if color[c] == 0:
            _dfs(c)

    # 2. Verify O(log n) RFC 6962 consistency check
    cc = bundle.get("consistency_check", {})
    if not _sx_verify_consistency(
        int(cc.get("first_size", 0)),
        int(cc.get("second_size", 0)),
        str(cc.get("first_root", "")),
        str(cc.get("second_root", "")),
        list(cc.get("proof", ())),
    ):
        errors.append("CONSISTENCY_PROOF_INVALID")

    # 3. Verify O(1) checkpoint + anti-self-certification + Mesh quorum + RFC 3161 DER
    cp = bundle.get("o1_checkpoint", {})
    stark = bundle.get("stark_proof", {})
    if cp.get("self_certification_forbidden") is not True:
        errors.append("SELF_CERTIFICATION_FLAG_INVALID")
    if cp.get("zero_vendor_dependency") is not True:
        errors.append("ZERO_VENDOR_FLAG_INVALID")
    if not hmac.compare_digest(str(cp.get("stark_proof_sha256", "")), _sha256_hex(_canonical_json(stark))):
        errors.append("STARK_PROOF_DIGEST_MISMATCH")

    if stark.get("schema") == "SUPELA:STARK_FRI_FP2:v2":
        if not _sx_verify_stark_fp2(stark, str(cp.get("merkle_root", "")), min_soundness_bits=100):
            errors.append("STARK_FRI_FP2_PROOF_INVALID")
    elif not _sx_verify_stark(stark, str(cp.get("merkle_root", ""))):
        errors.append("STARK_FRI_PROOF_INVALID")

    core = {
        "schema": cp.get("schema"),
        "tree_size": int(cp.get("tree_size", 0)),
        "merkle_root": cp.get("merkle_root"),
        "dag_head_cid": cp.get("dag_head_cid"),
        "stark_proof_sha256": cp.get("stark_proof_sha256"),
        "mesh_topology_scope": cp.get("mesh_topology_scope"),
        "threshold": int(cp.get("threshold", 0)),
        "total_witnesses": int(cp.get("total_witnesses", 0)),
        "self_certification_forbidden": cp.get("self_certification_forbidden"),
        "zero_vendor_dependency": cp.get("zero_vendor_dependency"),
        "rfc3161_tstinfo_der_b64": cp.get("rfc3161_tstinfo_der_b64"),
    }
    exp_cp_digest = _sha256_hex(_canonical_json(core))
    if not hmac.compare_digest(str(cp.get("checkpoint_digest", "")), exp_cp_digest):
        errors.append("CHECKPOINT_DIGEST_MISMATCH")
    root_pk = str(cp.get("root_pubkey_sec1_hex", ""))
    if not _verify_p256_canonical(root_pk, core, str(cp.get("root_signature_b64", ""))):
        errors.append("CHECKPOINT_ROOT_SIGNATURE_INVALID")
    try:
        root_fp = _fingerprint_sec1(root_fp_pk := root_pk)
    except Exception:
        root_fp = ""
        errors.append("CHECKPOINT_ROOT_PUBKEY_INVALID")
    cosigs = cp.get("mesh_quorum_sigs", [])
    if len(cosigs) < int(cp.get("threshold", 1)):
        errors.append("MESH_QUORUM_INSUFFICIENT")
    seen_wfps: set[str] = set()
    for w in cosigs:
        wpk = str(w.get("pubkey_sec1_hex", ""))
        try:
            wfp = _fingerprint_sec1(wpk)
        except Exception:
            errors.append("WITNESS_INVALID_KEY")
            continue
        if wfp == root_fp:
            errors.append("SELF_CERTIFICATION_FORBIDDEN")
        if wfp in seen_wfps:
            errors.append("SYBIL_WITNESS_KEY")
        seen_wfps.add(wfp)
        sig_payload = {
            "node_id": w.get("node_id"),
            "tree_size": int(cp.get("tree_size", 0)),
            "merkle_root": cp.get("merkle_root"),
            "dag_head_cid": cp.get("dag_head_cid"),
            "checkpoint_digest": exp_cp_digest,
        }
        if not _verify_p256_canonical(wpk, sig_payload, str(w.get("signature_b64", ""))):
            errors.append(f"WITNESS_SIG_INVALID:{w.get('node_id')}")

    der_b64 = cp.get("rfc3161_tstinfo_der_b64")
    if der_b64:
        try:
            der_bytes = base64.b64decode(str(der_b64).encode("ascii"), validate=True)
            if not _sx_verify_rfc3161_der(der_bytes, str(cp.get("merkle_root", ""))):
                errors.append("RFC3161_TSTINFO_INVALID")
        except Exception:
            errors.append("RFC3161_BASE64_INVALID")

    return len(errors) == 0, {
        "ok": len(errors) == 0,
        "dag_nodes": len(nodes_by_cid),
        "consistency_hashes": len(cc.get("proof", ())),
        "stark_queries": stark.get("num_queries"),
        "mesh_topology_scope": cp.get("mesh_topology_scope"),
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Standalone zero-import verifier for Supela SGF-01 and Section X bundles.")
    parser.add_argument("--bundle-dir", default="", help="Directory containing supela-gold.json, attestation, PEM, and registry/.")
    parser.add_argument("--section-x-bundle", default="", help="Path to section_x_bundle.json to verify offline.")
    parser.add_argument("--min-crl-version", type=int, default=0, help="Minimum acceptable CRL version (anti-rollback).")
    parser.add_argument("--json", action="store_true", help="Emit full JSON verification report.")
    args = parser.parse_args(argv)

    if args.section_x_bundle:
        ok, summary = verify_section_x_bundle(Path(args.section_x_bundle))
        if args.json:
            print(json.dumps(summary, indent=2, ensure_ascii=False))
        else:
            if ok:
                print(
                    f"SECTION X BUNDLE VERIFIED OK: dag_nodes={summary['dag_nodes']} "
                    f"consistency_hashes={summary['consistency_hashes']} stark_queries={summary['stark_queries']} "
                    f"topology={summary['mesh_topology_scope']}"
                )
            else:
                print(f"SECTION X BUNDLE VERIFICATION FAILED: {summary['errors']}")
        return 0 if ok else 1

    if not args.bundle_dir:
        parser.error("Provide --bundle-dir or --section-x-bundle.")

    ok, summary = verify_bundle_dir(Path(args.bundle_dir), min_crl_version=args.min_crl_version)
    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        if ok:
            print(
                f"SOVEREIGN BUNDLE VERIFIED OK: acts={summary['worm_acts_verified']} "
                f"merkle_root={summary['merkle_root']} anchor={summary['timestamp_anchor_status']}"
            )
        else:
            print(f"SOVEREIGN BUNDLE VERIFICATION FAILED: {summary['errors']}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
