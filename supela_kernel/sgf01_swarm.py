"""CTO-13: Fail-closed SGF-01 Section 7/8 Swarm, RFC 6962 Merkle WORM registry, and Sovereign Gold sealing."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .ecdsa_p256 import (
    P256Certificate,
    P256KeyPair,
    SignedRevocationList,
    fingerprint_from_sec1_hex,
    generate_p256_keypair,
    issue_ephemeral_certificate,
    issue_root_certificate,
    issue_runtime_certificate,
    issue_signed_crl,
    sign_canonical_json,
    verify_canonical_json,
    verify_certificate_chain,
)
from .effect_chain_guard import (
    ExecutionChainNode,
    GuardedExecutionChainRunner,
    verify_execution_chain,
)
from .kernel_v2_hardened import HardenedSupelaKernel
from .models import CommandEvidence, canonical_json, sha256_hex

GENESIS_PREV_HASH = "0" * 64
VALID_SGF01_TRIGGERS: tuple[str, ...] = ("EV-FS", "EV-GIT", "EV-CI", "EV-AUDIT")
ACQUISITION_BUDGET_MS = 150.0
POST_WORM_SETTLE_BUDGET_MS = 50.0

DEFAULT_UNPROVEN_ASSUMPTIONS: tuple[str, ...] = (
    "Hardware/BIOS/UEFI/TPM and hypervisor layers beneath the OS remain outside software self-proof.",
    "Physical compromise or coercion of the human Root key holder or offline key storage cannot be ruled out by software.",
    "Pure-Python big-integer ECDSA P-256 / RFC 6979 is not constant-time against local microarchitectural or timing side-channels; protecting a Root key from local timing attacks requires an HSM/TPM or isolated offline signing host.",
    "Host OS kernel integrity outside Session 0 NTFS ACLs and reparse-point checks is assumed.",
    "When external_timestamp_anchor.status == 'LOCAL_UNANCHORED', timestamps verify local monotonic progression (ts >= prev_ts) rather than externally opposable RFC 3161 / independent witness time.",
)

_HEX = frozenset("0123456789abcdef")
_TOTAL_RE = re.compile(r"TOTAL:\s*(\d+)\s*/\s*(\d+)")
_RAN_RE = re.compile(r"Ran\s+(\d+)\s+test")


def _is_sha256_hex(val: Any) -> bool:
    return isinstance(val, str) and len(val) == 64 and all(ch in _HEX for ch in val)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso_utc(ts_str: str) -> float:
    dt = datetime.fromisoformat(ts_str)
    if dt.tzinfo is None:
        raise ValueError(f"Timestamp must be timezone-aware UTC: {ts_str!r}")
    return dt.timestamp()


# ---------------------------------------------------------------------------
# RFC 6962-style Merkle Tree (domain-separated 0x00 leaf / 0x01 internal)
# ---------------------------------------------------------------------------


def merkle_leaf_hash(data: bytes | str) -> str:
    """Hash a leaf with RFC 6962 0x00 domain prefix."""
    if isinstance(data, str):
        raw = bytes.fromhex(data) if _is_sha256_hex(data) else data.encode("utf-8")
    else:
        raw = bytes(data)
    return hashlib.sha256(b"\x00" + raw).hexdigest()


def merkle_node_hash(left_hex: str, right_hex: str) -> str:
    """Hash two child nodes with RFC 6962 0x01 domain prefix."""
    if not (_is_sha256_hex(left_hex) and _is_sha256_hex(right_hex)):
        raise ValueError("Merkle node inputs must be 64-char lowercase hex SHA-256 digests.")
    return hashlib.sha256(b"\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)).hexdigest()


def compute_merkle_root(leaf_hashes_hex: Sequence[str]) -> str:
    """Compute RFC 6962 Merkle root over non-empty sequence of leaf hashes."""
    n = len(leaf_hashes_hex)
    if n == 0:
        raise ValueError("Cannot compute Merkle root of empty tree.")
    for h in leaf_hashes_hex:
        if not _is_sha256_hex(h):
            raise ValueError(f"Invalid leaf hash: {h!r}")
    if n == 1:
        return leaf_hashes_hex[0]
    k = 1 << ((n - 1).bit_length() - 1)
    left = compute_merkle_root(leaf_hashes_hex[:k])
    right = compute_merkle_root(leaf_hashes_hex[k:])
    return merkle_node_hash(left, right)


def build_merkle_inclusion_proof(leaf_hashes_hex: Sequence[str], index: int) -> list[dict[str, str]]:
    """Build RFC 6962 inclusion proof for leaf at `index`."""
    n = len(leaf_hashes_hex)
    if n == 0 or not (0 <= index < n):
        raise ValueError(f"Invalid Merkle index {index} for tree size {n}.")
    if n == 1:
        return []
    k = 1 << ((n - 1).bit_length() - 1)
    if index < k:
        proof = build_merkle_inclusion_proof(leaf_hashes_hex[:k], index)
        proof.append({"side": "right", "hash": compute_merkle_root(leaf_hashes_hex[k:])})
        return proof
    proof = build_merkle_inclusion_proof(leaf_hashes_hex[k:], index - k)
    proof.append({"side": "left", "hash": compute_merkle_root(leaf_hashes_hex[:k])})
    return proof


def verify_merkle_inclusion_proof(
    leaf_hash_hex: str,
    index: int,
    tree_size: int,
    proof: Sequence[dict[str, str]],
    expected_root: str,
) -> bool:
    """Verify an RFC 6962 Merkle inclusion proof against expected_root."""
    if not (_is_sha256_hex(leaf_hash_hex) and _is_sha256_hex(expected_root)):
        return False
    if tree_size < 1 or not (0 <= index < tree_size):
        return False
    if tree_size == 1:
        return len(proof) == 0 and hmac.compare_digest(leaf_hash_hex, expected_root)
    cur = leaf_hash_hex
    try:
        for step in proof:
            side = step.get("side")
            sib = step.get("hash", "")
            if not _is_sha256_hex(sib):
                return False
            if side == "right":
                cur = merkle_node_hash(cur, sib)
            elif side == "left":
                cur = merkle_node_hash(sib, cur)
            else:
                return False
    except Exception:
        return False
    return hmac.compare_digest(cur, expected_root)


def verify_append_only_consistency(
    old_leaf_hashes: Sequence[str],
    new_leaf_hashes: Sequence[str],
    old_root: str,
    new_root: str,
) -> tuple[bool, list[str]]:
    """Verify strict append-only prefix consistency between two Merkle snapshots (anti split-view)."""
    reasons: list[str] = []
    if len(old_leaf_hashes) < 1:
        reasons.append("EMPTY_OLD_TREE")
        return False, reasons
    if len(new_leaf_hashes) < len(old_leaf_hashes):
        reasons.append("TREE_TRUNCATION_DETECTED")
        return False, reasons
    for idx, old_h in enumerate(old_leaf_hashes):
        if not hmac.compare_digest(old_h, new_leaf_hashes[idx]):
            reasons.append(f"HISTORY_FORK_AT_INDEX:{idx}")
            return False, reasons
    try:
        if not hmac.compare_digest(compute_merkle_root(old_leaf_hashes), old_root):
            reasons.append("OLD_MERKLE_ROOT_MISMATCH")
        if not hmac.compare_digest(compute_merkle_root(new_leaf_hashes), new_root):
            reasons.append("NEW_MERKLE_ROOT_MISMATCH")
    except Exception as exc:
        reasons.append(f"MERKLE_ERROR:{exc}")
    return len(reasons) == 0, reasons


# ---------------------------------------------------------------------------
# WORM Registry (linear SHA-256 chain + RFC 6962 Merkle + ECDSA P-256)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WormActRecord:
    """Single append-only act in registry/supela-registry.jsonl."""

    act_id: str
    record_kind: str
    sequence_index: int
    timestamp_utc: str
    previous_act_hash: str
    payload: dict[str, Any]
    act_hash: str
    merkle_root: str
    signer_cert_id: str
    signer_pubkey_sec1_hex: str
    signature_b64: str

    def signable_dict(self) -> dict[str, Any]:
        return {
            "act_id": self.act_id,
            "record_kind": self.record_kind,
            "sequence_index": int(self.sequence_index),
            "timestamp_utc": self.timestamp_utc,
            "previous_act_hash": self.previous_act_hash,
            "payload": self.payload,
            "act_hash": self.act_hash,
            "merkle_root": self.merkle_root,
            "signer_cert_id": self.signer_cert_id,
            "signer_pubkey_sec1_hex": self.signer_pubkey_sec1_hex,
        }

    def to_dict(self) -> dict[str, Any]:
        d = self.signable_dict()
        d["signature_b64"] = self.signature_b64
        return d

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> WormActRecord:
        return cls(
            act_id=str(raw["act_id"]),
            record_kind=str(raw["record_kind"]),
            sequence_index=int(raw["sequence_index"]),
            timestamp_utc=str(raw["timestamp_utc"]),
            previous_act_hash=str(raw["previous_act_hash"]),
            payload=dict(raw["payload"]),
            act_hash=str(raw["act_hash"]),
            merkle_root=str(raw["merkle_root"]),
            signer_cert_id=str(raw["signer_cert_id"]),
            signer_pubkey_sec1_hex=str(raw["signer_pubkey_sec1_hex"]),
            signature_b64=str(raw["signature_b64"]),
        )


@dataclass(frozen=True)
class WormVerificationReport:
    """Verification outcome for registry/supela-registry.jsonl."""

    ok: bool
    acts_count: int
    latest_act_id: str | None
    latest_act_hash: str | None
    latest_merkle_root: str | None
    leaf_hashes: tuple[str, ...]
    reasons: tuple[str, ...]


def compute_worm_act_hash(previous_act_hash: str, payload: dict[str, Any]) -> str:
    """Compute Act_N.act_hash = SHA256(previous_act_hash || canonical_json(payload))."""
    return sha256_hex(f"{previous_act_hash}|{canonical_json(payload)}")


def _read_worm_lines(registry_path: Path) -> list[WormActRecord]:
    if not registry_path.exists():
        return []
    records: list[WormActRecord] = []
    for raw_line in registry_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        records.append(WormActRecord.from_dict(json.loads(line)))
    return records


def verify_worm_registry(
    registry_path: Path,
    *,
    expected_min_acts: int = 1,
    verify_signatures: bool = True,
    trusted_pubkeys_by_cert_id: dict[str, str] | None = None,
) -> WormVerificationReport:
    """Fail-closed WORM verification: missing, empty, gaps, payload tamper, Merkle root, monotonic TS, signatures."""
    if not registry_path.exists():
        return WormVerificationReport(False, 0, None, None, None, (), ("WORM_REGISTRY_MISSING",))

    try:
        records = _read_worm_lines(registry_path)
    except Exception as exc:
        return WormVerificationReport(False, 0, None, None, None, (), (f"WORM_PARSE_ERROR:{exc}",))

    if not records:
        return WormVerificationReport(False, 0, None, None, None, (), ("WORM_REGISTRY_EMPTY",))

    if len(records) < expected_min_acts:
        return WormVerificationReport(
            False,
            len(records),
            records[-1].act_id,
            records[-1].act_hash,
            records[-1].merkle_root,
            (),
            ("VACUOUS_PASS_FORBIDDEN:INSUFFICIENT_WORM_ACTS",),
        )

    reasons: list[str] = []
    prev_hash = GENESIS_PREV_HASH
    prev_ts: float | None = None
    leaf_hashes: list[str] = []

    for idx, rec in enumerate(records):
        if rec.sequence_index != idx:
            reasons.append(f"SEQUENCE_GAP_DETECTED:expected={idx}:got={rec.sequence_index}")
        if not hmac.compare_digest(rec.previous_act_hash, prev_hash):
            reasons.append(f"WORM_PREV_HASH_BROKEN:index={idx}")
        expected_act_hash = compute_worm_act_hash(rec.previous_act_hash, rec.payload)
        if not hmac.compare_digest(rec.act_hash, expected_act_hash):
            reasons.append(f"WORM_PAYLOAD_HASH_TAMPERED:index={idx}")

        leaf_hashes.append(merkle_leaf_hash(bytes.fromhex(expected_act_hash)))
        expected_root = compute_merkle_root(leaf_hashes)
        if not hmac.compare_digest(rec.merkle_root, expected_root):
            reasons.append(f"WORM_MERKLE_ROOT_MISMATCH:index={idx}")

        try:
            cur_ts = _parse_iso_utc(rec.timestamp_utc)
            if prev_ts is not None and cur_ts < prev_ts:
                reasons.append(f"WORM_TIMESTAMP_REGRESSION:index={idx}")
            prev_ts = cur_ts
        except Exception:
            reasons.append(f"WORM_TIMESTAMP_INVALID:index={idx}")

        if verify_signatures:
            if trusted_pubkeys_by_cert_id is not None:
                trusted_pk = trusted_pubkeys_by_cert_id.get(rec.signer_cert_id)
                if trusted_pk is None or not hmac.compare_digest(trusted_pk, rec.signer_pubkey_sec1_hex):
                    reasons.append(f"WORM_UNTRUSTED_SIGNER:index={idx}:{rec.signer_cert_id}")
            if not verify_canonical_json(rec.signer_pubkey_sec1_hex, rec.signable_dict(), rec.signature_b64):
                reasons.append(f"WORM_SIGNATURE_INVALID:index={idx}")

        prev_hash = rec.act_hash

    last = records[-1]
    return WormVerificationReport(
        ok=len(reasons) == 0,
        acts_count=len(records),
        latest_act_id=last.act_id,
        latest_act_hash=last.act_hash,
        latest_merkle_root=last.merkle_root,
        leaf_hashes=tuple(leaf_hashes),
        reasons=tuple(reasons),
    )


def _format_act_id(prefix: str, seq: int, dt: datetime) -> str:
    return f"{prefix}-{dt.strftime('%Y%m%d')}-{seq:04d}"


def append_worm_act(
    registry_path: Path,
    *,
    record_kind: str,
    payload: dict[str, Any],
    signer_cert: P256Certificate,
    signer_key: P256KeyPair,
    timestamp_utc: str | None = None,
    act_id_prefix: str = "SGA",
) -> WormActRecord:
    """Verify existing chain integrity, append a signed Merkle-chained act, and fsync to disk."""
    if signer_key.public_key_sec1_hex() != signer_cert.public_key_sec1_hex:
        raise ValueError("Signer key does not match signer certificate.")
    if record_kind not in ("GENESIS", "SOVEREIGN_SEAL", "FAILURE_AUDIT"):
        raise ValueError(f"Invalid WORM record_kind: {record_kind!r}")

    registry_path.parent.mkdir(parents=True, exist_ok=True)
    existing: list[WormActRecord] = []
    if registry_path.exists() and registry_path.read_text(encoding="utf-8").strip():
        report = verify_worm_registry(registry_path, expected_min_acts=1, verify_signatures=True)
        if not report.ok:
            raise ValueError(f"REFUSING_APPEND_TO_CORRUPTED_WORM:{','.join(report.reasons)}")
        existing = _read_worm_lines(registry_path)

    seq = len(existing)
    if seq == 0 and record_kind != "GENESIS":
        raise ValueError("WORM_GENESIS_REQUIRED_BEFORE_ACTS")
    if seq > 0 and record_kind == "GENESIS":
        raise ValueError("WORM_GENESIS_ALREADY_EXISTS")

    ts_iso = timestamp_utc or _utc_now_iso()
    ts_val = _parse_iso_utc(ts_iso)
    if existing:
        prev_ts_val = _parse_iso_utc(existing[-1].timestamp_utc)
        if ts_val < prev_ts_val:
            raise ValueError("WORM_TIMESTAMP_REGRESSION_ON_APPEND")
        prev_hash = existing[-1].act_hash
        leaf_hashes = [merkle_leaf_hash(bytes.fromhex(r.act_hash)) for r in existing]
    else:
        prev_hash = GENESIS_PREV_HASH
        leaf_hashes = []

    act_hash = compute_worm_act_hash(prev_hash, payload)
    leaf_hashes.append(merkle_leaf_hash(bytes.fromhex(act_hash)))
    merkle_root = compute_merkle_root(leaf_hashes)

    dt = datetime.fromtimestamp(ts_val, tz=timezone.utc)
    act_id = _format_act_id(act_id_prefix, seq, dt)

    unsigned = WormActRecord(
        act_id=act_id,
        record_kind=record_kind,
        sequence_index=seq,
        timestamp_utc=ts_iso,
        previous_act_hash=prev_hash,
        payload=payload,
        act_hash=act_hash,
        merkle_root=merkle_root,
        signer_cert_id=signer_cert.cert_id,
        signer_pubkey_sec1_hex=signer_cert.public_key_sec1_hex,
        signature_b64="",
    )
    sig = sign_canonical_json(signer_key, unsigned.signable_dict())
    record = WormActRecord(
        **unsigned.signable_dict(),
        signature_b64=sig,
    )
    line = canonical_json(record.to_dict()) + "\n"
    with open(registry_path, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())
    return record


def initialize_worm_genesis(
    registry_path: Path,
    *,
    root_cert: P256Certificate,
    root_key: P256KeyPair,
    scope_label: str = "SGF-01:WORM:GENESIS",
    timestamp_utc: str | None = None,
) -> WormActRecord:
    """Create the initial signed GENESIS act in registry/supela-registry.jsonl."""
    if root_cert.subject_role.strip().lower() == "ai":
        raise ValueError("AI_FORBIDDEN_AS_WORM_GENESIS_SIGNER")
    return append_worm_act(
        registry_path,
        record_kind="GENESIS",
        payload={"genesis": True, "scope": scope_label, "root_cert_id": root_cert.cert_id},
        signer_cert=root_cert,
        signer_key=root_key,
        timestamp_utc=timestamp_utc,
        act_id_prefix="SGA",
    )


# ---------------------------------------------------------------------------
# External Timestamp Anchor (Honest LOCAL_UNANCHORED vs Independent Witness)
# ---------------------------------------------------------------------------


def build_local_unanchored_timestamp(target_digest: str, *, claimed_utc: str | None = None) -> dict[str, Any]:
    """Explicitly mark local timestamp as unanchored against external time authority."""
    return {
        "status": "LOCAL_UNANCHORED",
        "opposable_time_proven": False,
        "target_digest": target_digest,
        "claimed_utc": claimed_utc or _utc_now_iso(),
        "note": "Monotonic local WORM progression verified; no external RFC 3161 / third-party witness attached.",
    }


def issue_external_witness_anchor(
    *,
    target_digest: str,
    witness_id: str,
    witness_key: P256KeyPair,
    forbidden_fingerprints: Sequence[str] = (),
    anchored_utc: str | None = None,
) -> dict[str, Any]:
    """Sign an independent third-party external timestamp witness token (rejects self-witnessing)."""
    fp = witness_key.key_fingerprint()
    if fp in set(forbidden_fingerprints):
        raise ValueError("WITNESS_NOT_INDEPENDENT")
    ts_iso = anchored_utc or _utc_now_iso()
    _parse_iso_utc(ts_iso)
    signable = {
        "target_digest": target_digest,
        "witness_id": witness_id,
        "witness_pubkey_sec1_hex": witness_key.public_key_sec1_hex(),
        "witness_key_fingerprint": fp,
        "anchored_utc": ts_iso,
    }
    sig = sign_canonical_json(witness_key, signable)
    return {
        "status": "EXTERNAL_WITNESS_VERIFIED",
        "opposable_time_proven": True,
        **signable,
        "signature_b64": sig,
    }


def verify_external_timestamp_anchor(
    anchor: dict[str, Any],
    *,
    expected_target_digest: str,
    forbidden_fingerprints: Sequence[str] = (),
) -> tuple[bool, str]:
    """Verify an external timestamp anchor (accepts explicit LOCAL_UNANCHORED honestly, or verifies witness sig)."""
    if not isinstance(anchor, dict):
        return False, "ANCHOR_INVALID_TYPE"
    if anchor.get("target_digest") != expected_target_digest:
        return False, "ANCHOR_TARGET_DIGEST_MISMATCH"
    status = anchor.get("status")
    if status == "LOCAL_UNANCHORED":
        if anchor.get("opposable_time_proven") is not False:
            return False, "LOCAL_ANCHOR_MUST_NOT_CLAIM_OPPOSABLE_TIME"
        return True, "LOCAL_UNANCHORED"
    if status == "EXTERNAL_WITNESS_VERIFIED":
        if anchor.get("opposable_time_proven") is not True:
            return False, "WITNESS_ANCHOR_INCONSISTENT"
        pk = str(anchor.get("witness_pubkey_sec1_hex", ""))
        try:
            fp = fingerprint_from_sec1_hex(pk)
        except Exception:
            return False, "WITNESS_INVALID_PUBKEY"
        if fp != anchor.get("witness_key_fingerprint"):
            return False, "WITNESS_FINGERPRINT_MISMATCH"
        if fp in set(forbidden_fingerprints):
            return False, "WITNESS_NOT_INDEPENDENT"
        signable = {
            "target_digest": anchor["target_digest"],
            "witness_id": anchor["witness_id"],
            "witness_pubkey_sec1_hex": pk,
            "witness_key_fingerprint": fp,
            "anchored_utc": anchor["anchored_utc"],
        }
        if not verify_canonical_json(pk, signable, str(anchor.get("signature_b64", ""))):
            return False, "WITNESS_SIGNATURE_INVALID"
        return True, "EXTERNAL_WITNESS_VERIFIED"
    return False, f"UNKNOWN_ANCHOR_STATUS:{status}"


# ---------------------------------------------------------------------------
# Fail-Closed Swarm Probes & Coordinator
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SwarmAgentIdentity:
    """Identity and short-lived PKI credentials for one Swarm evaluation agent."""

    agent_id: str
    scope: str
    role: str
    cert: P256Certificate
    keypair: P256KeyPair


@dataclass(frozen=True)
class ProbeResult:
    """Real measured result from a fail-closed Swarm probe (no hardcoded pass)."""

    scope: str
    verdict: str  # "PASS" | "FAIL"
    metrics: dict[str, Any]
    reasons: tuple[str, ...] = ()
    command_evidence: CommandEvidence | None = None
    elapsed_ms: float = 0.0


@dataclass(frozen=True)
class SGF01SwarmResult:
    """Result of SGF-01 Quorum evaluation (and optional sovereign sealing)."""

    verdict: str  # strict binary "CONFORME" | "ECHEC"
    consensus: str
    run_id: str
    trigger: str
    acquisition_ms: float
    post_worm_settle_ms: float | None
    attestation: dict[str, Any] | None
    gold_seal: dict[str, Any] | None
    failure_worm_act: WormActRecord | None
    reasons: tuple[str, ...] = ()


def probe_corpus_manifest(
    manifest_path: Path,
    root_dir: Path,
    *,
    min_files: int = 1,
    included_suffixes: tuple[str, ...] = (".py", ".md"),
) -> ProbeResult:
    """Fail-closed verification of a SHA-256 release manifest and filesystem scope."""
    t0 = time.perf_counter_ns()
    if not manifest_path.exists():
        return ProbeResult(
            scope="A12",
            verdict="FAIL",
            metrics={"files_verified": 0, "min_files_required": min_files},
            reasons=("MANIFEST_MISSING",),
            elapsed_ms=(time.perf_counter_ns() - t0) / 1_000_000.0,
        )
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        expected: dict[str, str] = manifest.get("files", {})
    except Exception as exc:
        return ProbeResult(
            scope="A12",
            verdict="FAIL",
            metrics={"files_verified": 0},
            reasons=(f"MANIFEST_PARSE_ERROR:{exc}",),
            elapsed_ms=(time.perf_counter_ns() - t0) / 1_000_000.0,
        )

    if len(expected) < min_files:
        return ProbeResult(
            scope="A12",
            verdict="FAIL",
            metrics={"files_expected": len(expected), "min_files_required": min_files},
            reasons=("VACUOUS_PASS_FORBIDDEN:CORPUS_TOO_SMALL",),
            elapsed_ms=(time.perf_counter_ns() - t0) / 1_000_000.0,
        )

    actual: dict[str, str] = {}
    for p in sorted(root_dir.rglob("*")):
        if not p.is_file() or "__pycache__" in p.parts or p == manifest_path:
            continue
        if p.suffix.lower() not in included_suffixes:
            continue
        actual[p.relative_to(root_dir).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()

    missing = sorted(set(expected.keys()) - set(actual.keys()))
    extra = sorted(set(actual.keys()) - set(expected.keys()))
    mismatched = [k for k, v in expected.items() if actual.get(k) != v]
    bundle_digest = hashlib.sha256(canonical_json(actual).encode("utf-8")).hexdigest()
    bundle_ok = hmac.compare_digest(bundle_digest, str(manifest.get("bundle_sha256", "")))

    reasons: list[str] = []
    if missing:
        reasons.append(f"CORPUS_MISSING_FILES:{len(missing)}")
    if extra:
        reasons.append(f"CORPUS_ORPHAN_OR_EXTRA_FILES:{len(extra)}")
    if mismatched:
        reasons.append(f"CORPUS_HASH_MISMATCH:{len(mismatched)}")
    if not bundle_ok:
        reasons.append("CORPUS_BUNDLE_DIGEST_MISMATCH")

    elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
    return ProbeResult(
        scope="A12",
        verdict="PASS" if not reasons else "FAIL",
        metrics={
            "files_expected": len(expected),
            "files_verified": len(actual),
            "orphans_or_extra": len(extra),
            "mismatches": len(mismatched),
            "bundle_sha256": bundle_digest,
        },
        reasons=tuple(reasons),
        elapsed_ms=elapsed,
    )


def probe_delta_command(
    cmd: Sequence[str],
    cwd: Path,
    *,
    min_tests_passed: int = 1,
    timeout_s: float = 120.0,
    guarded_runner: GuardedExecutionChainRunner | None = None,
) -> ProbeResult:
    """Fail-closed execution probe producing hashed CommandEvidence with non-zero test floor."""
    t0 = time.perf_counter_ns()
    if not cmd or not Path(str(cmd[0])).exists() and guarded_runner is None:
        return ProbeResult(
            scope="T5",
            verdict="FAIL",
            metrics={"tests_passed": 0, "min_tests_required": min_tests_passed},
            reasons=("DELTA_EXECUTABLE_MISSING",),
            elapsed_ms=(time.perf_counter_ns() - t0) / 1_000_000.0,
        )

    try:
        if guarded_runner is not None:
            _decisions, proc = guarded_runner.run(cmd)
        else:
            proc = subprocess.run(
                list(cmd),
                cwd=str(cwd),
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
            )
    except Exception as exc:
        return ProbeResult(
            scope="T5",
            verdict="FAIL",
            metrics={"tests_passed": 0},
            reasons=(f"DELTA_EXECUTION_ERROR:{exc}",),
            elapsed_ms=(time.perf_counter_ns() - t0) / 1_000_000.0,
        )

    stdout = proc.stdout or ""
    stderr = proc.stderr or ""
    ev = CommandEvidence(
        command=" ".join(str(x) for x in cmd),
        exit_code=int(proc.returncode),
        stdout_sha256=hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
        stderr_sha256=hashlib.sha256(stderr.encode("utf-8")).hexdigest(),
        ts=time.time(),
        raw_output_ref=f"cwd={cwd}",
    )

    tests_passed = 0
    tests_total = 0
    m_tot = _TOTAL_RE.search(stdout)
    m_ran = _RAN_RE.search(stdout + "\n" + stderr)
    if m_tot:
        tests_passed = int(m_tot.group(1))
        tests_total = int(m_tot.group(2))
    elif m_ran:
        tests_total = int(m_ran.group(1))
        tests_passed = tests_total if proc.returncode == 0 else 0

    reasons: list[str] = []
    if proc.returncode != 0:
        reasons.append(f"DELTA_EXIT_CODE:{proc.returncode}")
    if tests_passed < min_tests_passed:
        reasons.append(f"VACUOUS_PASS_FORBIDDEN:tests_passed={tests_passed}:min={min_tests_passed}")
    if tests_total > 0 and tests_passed != tests_total:
        reasons.append(f"DELTA_PARTIAL_FAILURE:{tests_passed}/{tests_total}")

    elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
    return ProbeResult(
        scope="T5",
        verdict="PASS" if not reasons else "FAIL",
        metrics={
            "exit_code": int(proc.returncode),
            "tests_passed": tests_passed,
            "tests_total": tests_total,
            "stdout_sha256": ev.stdout_sha256,
        },
        reasons=tuple(reasons),
        command_evidence=ev,
        elapsed_ms=elapsed,
    )


def probe_asymmetry_guards(
    *,
    kernel: HardenedSupelaKernel,
    chain_nodes: Sequence[ExecutionChainNode],
    agent_identities: Sequence[SwarmAgentIdentity],
    root_cert: P256Certificate,
    runtime_cert: P256Certificate,
    now_ts: float,
    crl: SignedRevocationList | None = None,
    min_crl_version: int = 0,
    acl_checker: Callable[[Path], list[str]] | None = None,
) -> ProbeResult:
    """Fail-closed verification of CTO-12 execution chain, active REQUIRED_RULES, anti-Sybil, and 3-tier PKI."""
    t0 = time.perf_counter_ns()
    reasons: list[str] = []

    if kernel.suspended:
        reasons.append("PI0_SUSPENSION_ACTIVE")

    snap = kernel.state_snapshot()
    rules = snap.get("rules", {})
    for rule_id in HardenedSupelaKernel.REQUIRED_RULES:
        if rules.get(rule_id, {}).get("status") != "ACTIVE":
            reasons.append(f"REQUIRED_RULE_NOT_ACTIVE:{rule_id}")

    if not chain_nodes:
        reasons.append("VACUOUS_PASS_FORBIDDEN:EMPTY_EXECUTION_CHAIN")
        verified_chain_count = 0
    else:
        chain_report = verify_execution_chain(chain_nodes, acl_checker=acl_checker)
        verified_chain_count = len(chain_report.verified_nodes)
        if not chain_report.ok:
            reasons.extend(chain_report.violations)

    if len(agent_identities) != 4:
        reasons.append(f"QUORUM_SIZE_MISMATCH:{len(agent_identities)}")

    seen_ids: set[str] = set()
    seen_fps: set[str] = set()
    for ag in agent_identities:
        if ag.agent_id in seen_ids:
            reasons.append(f"SYBIL_DUPLICATE_AGENT_ID:{ag.agent_id}")
        seen_ids.add(ag.agent_id)
        fp = ag.keypair.key_fingerprint()
        if fp != ag.cert.key_fingerprint:
            reasons.append(f"AGENT_KEY_CERT_MISMATCH:{ag.agent_id}")
        if fp in seen_fps:
            reasons.append(f"SYBIL_DUPLICATE_AGENT_KEY:{ag.agent_id}")
        seen_fps.add(fp)
        ok_pki, pki_reasons = verify_certificate_chain(
            ag.cert,
            runtime_cert,
            root_cert,
            now_ts=now_ts,
            crl=crl,
            min_crl_version=min_crl_version,
            required_scope=ag.scope,
        )
        if not ok_pki:
            reasons.extend(f"PKI:{ag.agent_id}:{r}" for r in pki_reasons)

    elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
    return ProbeResult(
        scope="T6",
        verdict="PASS" if not reasons else "FAIL",
        metrics={
            "verified_chain_nodes": verified_chain_count,
            "distinct_agent_keys": len(seen_fps),
            "required_rules_checked": len(HardenedSupelaKernel.REQUIRED_RULES),
        },
        reasons=tuple(reasons),
        elapsed_ms=elapsed,
    )


def probe_integrity_worm(
    registry_path: Path,
    *,
    trusted_pubkeys_by_cert_id: dict[str, str] | None = None,
) -> ProbeResult:
    """Fail-closed WORM verification (linear SHA-256 + RFC 6962 Merkle + monotonic TS + signatures)."""
    t0 = time.perf_counter_ns()
    rep = verify_worm_registry(
        registry_path,
        expected_min_acts=1,
        verify_signatures=True,
        trusted_pubkeys_by_cert_id=trusted_pubkeys_by_cert_id,
    )
    elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
    return ProbeResult(
        scope="WORM_CHAIN",
        verdict="PASS" if rep.ok else "FAIL",
        metrics={
            "acts_count": rep.acts_count,
            "latest_act_id": rep.latest_act_id,
            "latest_merkle_root": rep.latest_merkle_root,
        },
        reasons=rep.reasons,
        elapsed_ms=elapsed,
    )


class SGF01SwarmCoordinator:
    """Coordinates the 4/4 fail-closed SGF-01 Swarm and CTO-06 non-AI Sovereign Gold sealing."""

    def __init__(
        self,
        *,
        kernel: HardenedSupelaKernel,
        root_cert: P256Certificate,
        runtime_cert: P256Certificate,
        runtime_key: P256KeyPair,
        crl: SignedRevocationList | None = None,
        min_crl_version: int = 0,
    ) -> None:
        self._kernel = kernel
        self._root_cert = root_cert
        self._runtime_cert = runtime_cert
        self._runtime_key = runtime_key
        self._crl = crl
        self._min_crl_version = min_crl_version

    def _record_failure_audit(
        self,
        registry_path: Path,
        *,
        run_id: str,
        trigger: str,
        reasons: Sequence[str],
    ) -> WormActRecord | None:
        """Append a FAILURE_AUDIT record if the registry is intact (anti-omission Non-dit #1)."""
        if not registry_path.exists():
            return None
        rep = verify_worm_registry(registry_path, expected_min_acts=1, verify_signatures=True)
        if not rep.ok:
            return None
        return append_worm_act(
            registry_path,
            record_kind="FAILURE_AUDIT",
            payload={
                "run_id": run_id,
                "trigger": trigger,
                "verdict": "ECHEC",
                "reasons": list(reasons),
            },
            signer_cert=self._runtime_cert,
            signer_key=self._runtime_key,
            act_id_prefix="SGF-FAIL",
        )

    def run_quorum_evaluation(
        self,
        *,
        trigger: str,
        agent_identities: Sequence[SwarmAgentIdentity],
        corpus_probe: Callable[[], ProbeResult],
        delta_probe: Callable[[], ProbeResult],
        asymmetry_probe: Callable[[], ProbeResult],
        integrity_probe: Callable[[], ProbeResult],
        registry_path: Path,
        attestation_output_path: Path,
        now_ts: float | None = None,
    ) -> SGF01SwarmResult:
        """Execute all 4 probes, enforce 4/4 consensus + PKI + timing, and produce signed multi-AI attestation."""
        t_start = time.perf_counter_ns()
        eval_ts = now_ts if now_ts is not None else time.time()
        run_id = f"SWARM-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"

        if trigger not in VALID_SGF01_TRIGGERS:
            reasons = (f"INVALID_OR_CIRCULAR_TRIGGER:{trigger}",)
            fail_act = self._record_failure_audit(registry_path, run_id=run_id, trigger=trigger, reasons=reasons)
            return SGF01SwarmResult(
                verdict="ECHEC",
                consensus="CONSENSUS_REJECTED",
                run_id=run_id,
                trigger=trigger,
                acquisition_ms=(time.perf_counter_ns() - t_start) / 1_000_000.0,
                post_worm_settle_ms=None,
                attestation=None,
                gold_seal=None,
                failure_worm_act=fail_act,
                reasons=reasons,
            )

        agent_by_scope = {ag.scope: ag for ag in agent_identities}
        expected_scopes = ("A12", "T5", "T6", "WORM_CHAIN")
        if set(agent_by_scope.keys()) != set(expected_scopes) or len(agent_identities) != 4:
            reasons = ("QUORUM_AGENT_ROSTER_INVALID",)
            fail_act = self._record_failure_audit(registry_path, run_id=run_id, trigger=trigger, reasons=reasons)
            return SGF01SwarmResult(
                verdict="ECHEC",
                consensus="CONSENSUS_REJECTED",
                run_id=run_id,
                trigger=trigger,
                acquisition_ms=(time.perf_counter_ns() - t_start) / 1_000_000.0,
                post_worm_settle_ms=None,
                attestation=None,
                gold_seal=None,
                failure_worm_act=fail_act,
                reasons=reasons,
            )

        acquisition_ms = (time.perf_counter_ns() - t_start) / 1_000_000.0
        probe_fns = (
            ("A12", corpus_probe),
            ("T5", delta_probe),
            ("T6", asymmetry_probe),
            ("WORM_CHAIN", integrity_probe),
        )

        probe_results: dict[str, ProbeResult] = {}
        all_reasons: list[str] = []
        if acquisition_ms > ACQUISITION_BUDGET_MS:
            all_reasons.append(f"ACQUISITION_LATENCY_EXCEEDED:{acquisition_ms:.2f}ms>{ACQUISITION_BUDGET_MS}ms")

        for scope, fn in probe_fns:
            res = fn()
            probe_results[scope] = res
            if res.verdict != "PASS":
                all_reasons.extend(f"{scope}:{r}" for r in (res.reasons or ("PROBE_FAILED",)))

        # Sign each agent's canonical attestation entry with its own Ephemeral P-256 key
        attestation_entries: list[dict[str, Any]] = []
        ts_iso = datetime.fromtimestamp(eval_ts, tz=timezone.utc).isoformat()
        for scope in expected_scopes:
            ag = agent_by_scope[scope]
            res = probe_results[scope]
            ok_pki, pki_errs = verify_certificate_chain(
                ag.cert,
                self._runtime_cert,
                self._root_cert,
                now_ts=eval_ts,
                crl=self._crl,
                min_crl_version=self._min_crl_version,
                required_scope=scope,
            )
            if not ok_pki:
                all_reasons.extend(f"PKI:{ag.agent_id}:{r}" for r in pki_errs)

            ev_dict = (
                {
                    "command": res.command_evidence.command,
                    "exit_code": res.command_evidence.exit_code,
                    "stdout_sha256": res.command_evidence.stdout_sha256,
                    "stderr_sha256": res.command_evidence.stderr_sha256,
                }
                if res.command_evidence is not None
                else None
            )
            signable_entry = {
                "run_id": run_id,
                "trigger": trigger,
                "agent": ag.agent_id,
                "role": ag.role,
                "scope": scope,
                "verdict": res.verdict,
                "metrics": res.metrics,
                "reasons": list(res.reasons),
                "command_evidence": ev_dict,
                "elapsed_ms": round(res.elapsed_ms, 3),
                "timestamp_utc": ts_iso,
                "cert_id": ag.cert.cert_id,
                "key_fingerprint": ag.cert.key_fingerprint,
            }
            sig = sign_canonical_json(ag.keypair, signable_entry)
            attestation_entries.append({**signable_entry, "signature_b64": sig})

        if all_reasons:
            fail_act = self._record_failure_audit(registry_path, run_id=run_id, trigger=trigger, reasons=all_reasons)
            return SGF01SwarmResult(
                verdict="ECHEC",
                consensus="CONSENSUS_REJECTED",
                run_id=run_id,
                trigger=trigger,
                acquisition_ms=acquisition_ms,
                post_worm_settle_ms=None,
                attestation=None,
                gold_seal=None,
                failure_worm_act=fail_act,
                reasons=tuple(all_reasons),
            )

        attestation = {
            "schema": "SGF-01:MultiAIAttestation:v2",
            "run_id": run_id,
            "trigger": trigger,
            "consensus": "QUORUM_CONVERGENT_PENDING_SOVEREIGN_SEAL",
            "quorum": "4/4",
            "sovereign_truth_established": False,
            "human_arbitration_required": True,
            "timestamp_utc": ts_iso,
            "telemetry": {
                "telemetry_mode": "IN_PROCESS_CLOCK_ONLY",
                "acquisition_ms": round(acquisition_ms, 3),
                "acquisition_budget_ms": ACQUISITION_BUDGET_MS,
                "cpu_percent_measured": None,
                "residual_memory_bytes_measured": None,
            },
            "pki_bundle": {
                "root_cert": self._root_cert.to_dict(),
                "runtime_cert": self._runtime_cert.to_dict(),
                "ephemeral_certs": {scope: agent_by_scope[scope].cert.to_dict() for scope in expected_scopes},
                "crl": self._crl.to_dict() if self._crl is not None else None,
            },
            "attestations": attestation_entries,
        }
        attestation_output_path.parent.mkdir(parents=True, exist_ok=True)
        attestation_output_path.write_text(
            json.dumps(attestation, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return SGF01SwarmResult(
            verdict="CONFORME",
            consensus="QUORUM_CONVERGENT_PENDING_SOVEREIGN_SEAL",
            run_id=run_id,
            trigger=trigger,
            acquisition_ms=acquisition_ms,
            post_worm_settle_ms=None,
            attestation=attestation,
            gold_seal=None,
            failure_worm_act=None,
            reasons=(),
        )

    def seal_sovereign_gold(
        self,
        *,
        attestation_path: Path,
        registry_path: Path,
        output_dir: Path,
        arbiter_id: str,
        arbiter_role: str,
        arbiter_cert: P256Certificate,
        arbiter_key: P256KeyPair,
        now_ts: float | None = None,
        external_witness_id: str | None = None,
        external_witness_key: P256KeyPair | None = None,
        perf_counter_ns: Callable[[], int] | None = None,
    ) -> SGF01SwarmResult:
        """Promote a 4/4 Swarm attestation to a sovereign Gold Seal (non-IA arbiter + active Pi0=False)."""
        clock_ns = perf_counter_ns if perf_counter_ns is not None else time.perf_counter_ns
        eval_ts = now_ts if now_ts is not None else time.time()
        if not attestation_path.exists():
            raise ValueError("ATTESTATION_FILE_MISSING")
        attestation = json.loads(attestation_path.read_text(encoding="utf-8"))
        run_id = str(attestation.get("run_id", ""))
        trigger = str(attestation.get("trigger", ""))

        # Non-dit #3: active Pi0 or suspended required rule blocks sealing fail-closed
        if self._kernel.suspended:
            raise PermissionError("PI0_SUSPENSION_ACTIVE:sovereign_seal_blocked")
        snap = self._kernel.state_snapshot()
        rules = snap.get("rules", {})
        for rule_id in HardenedSupelaKernel.REQUIRED_RULES:
            if rules.get(rule_id, {}).get("status") != "ACTIVE":
                raise PermissionError(f"REQUIRED_RULE_SUSPENDED:{rule_id}")

        # CTO-06: strict AI exclusion on sovereign arbiter
        tainted_ids = set(snap.get("ai_tainted_principals", ()))
        tainted_fps = set(snap.get("ai_tainted_fingerprints", ()))
        arb_fp = arbiter_key.key_fingerprint()
        if (
            arbiter_role.strip().lower() == "ai"
            or arbiter_cert.subject_role.strip().lower() == "ai"
            or arbiter_id in tainted_ids
            or arb_fp in tainted_fps
        ):
            raise PermissionError("AI_FORBIDDEN_AS_SOVEREIGN_SEALER")
        if arbiter_cert.public_key_sec1_hex != arbiter_key.public_key_sec1_hex():
            raise ValueError("ARBITER_KEY_CERT_MISMATCH")

        if attestation.get("consensus") != "QUORUM_CONVERGENT_PENDING_SOVEREIGN_SEAL":
            raise ValueError("ATTESTATION_NOT_IN_QUORUM_CONVERGENT_STATE")

        # Re-verify all 4 agent signatures & PKI chains before sealing
        pki_bundle = attestation["pki_bundle"]
        root_cert = P256Certificate.from_dict(pki_bundle["root_cert"])
        runtime_cert = P256Certificate.from_dict(pki_bundle["runtime_cert"])
        crl_raw = pki_bundle.get("crl")
        crl = SignedRevocationList.from_dict(crl_raw) if crl_raw else None
        ephemeral_certs = {k: P256Certificate.from_dict(v) for k, v in pki_bundle["ephemeral_certs"].items()}

        entries = attestation.get("attestations", [])
        if len(entries) != 4:
            raise ValueError("ATTESTATION_QUORUM_INCOMPLETE")

        seen_fps: set[str] = set()
        for entry in entries:
            scope = entry["scope"]
            cert = ephemeral_certs[scope]
            if entry["verdict"] != "PASS":
                raise ValueError(f"ATTESTATION_AGENT_NOT_PASS:{scope}")
            if cert.key_fingerprint in seen_fps:
                raise ValueError("SYBIL_DUPLICATE_AGENT_KEY")
            seen_fps.add(cert.key_fingerprint)
            ok_pki, pki_errs = verify_certificate_chain(
                cert,
                runtime_cert,
                root_cert,
                now_ts=eval_ts,
                crl=crl,
                min_crl_version=self._min_crl_version,
                required_scope=scope,
            )
            if not ok_pki:
                raise PermissionError(f"PKI_CHAIN_INVALID:{','.join(pki_errs)}")
            signable_entry = {k: v for k, v in entry.items() if k != "signature_b64"}
            if not verify_canonical_json(cert.public_key_sec1_hex, signable_entry, entry["signature_b64"]):
                raise ValueError(f"AGENT_SIGNATURE_INVALID:{scope}")

        # Verify sovereign arbiter certificate against Root
        if arbiter_cert.tier == "ROOT":
            if arbiter_cert.cert_id != root_cert.cert_id:
                raise PermissionError("ARBITER_ROOT_CERT_MISMATCH")
            if not verify_canonical_json(arbiter_cert.public_key_sec1_hex, arbiter_cert.signable_dict(), arbiter_cert.signature_b64):
                raise PermissionError("ARBITER_ROOT_SIGNATURE_INVALID")
        else:
            raise PermissionError("SOVEREIGN_ARBITER_MUST_HOLD_ROOT_CERT")

        att_sha256 = sha256_hex(canonical_json(attestation))
        seal_ts_iso = datetime.fromtimestamp(eval_ts, tz=timezone.utc).isoformat()
        act_payload = {
            "run_id": run_id,
            "trigger": trigger,
            "attestation_sha256": att_sha256,
            "arbiter_id": arbiter_id,
            "arbiter_role": arbiter_role,
            "sovereign_verdict": "CONFORME",
        }
        worm_act = append_worm_act(
            registry_path,
            record_kind="SOVEREIGN_SEAL",
            payload=act_payload,
            signer_cert=arbiter_cert,
            signer_key=arbiter_key,
            timestamp_utc=seal_ts_iso,
            act_id_prefix="SGA",
        )
        t_post_worm_start = clock_ns()

        # Compute inclusion proof over current WORM registry
        worm_report = verify_worm_registry(registry_path, expected_min_acts=1, verify_signatures=True)
        if not worm_report.ok:
            raise ValueError(f"POST_APPEND_WORM_INVALID:{','.join(worm_report.reasons)}")
        leaf_hash = merkle_leaf_hash(bytes.fromhex(worm_act.act_hash))
        inclusion_proof = build_merkle_inclusion_proof(worm_report.leaf_hashes, worm_act.sequence_index)

        forbidden_witness_fps = [root_cert.key_fingerprint, runtime_cert.key_fingerprint, *seen_fps]
        if external_witness_id and external_witness_key is not None:
            ts_anchor = issue_external_witness_anchor(
                target_digest=worm_act.act_hash,
                witness_id=external_witness_id,
                witness_key=external_witness_key,
                forbidden_fingerprints=forbidden_witness_fps,
                anchored_utc=seal_ts_iso,
            )
        else:
            ts_anchor = build_local_unanchored_timestamp(worm_act.act_hash, claimed_utc=seal_ts_iso)

        gold_body = {
            "schema": "SGF-01:GoldSeal:v2",
            "kernel_version": "1.13.0",
            "run_id": run_id,
            "trigger": trigger,
            "sovereign_verdict": "CONFORME",
            "attestation_sha256": att_sha256,
            "arbiter_id": arbiter_id,
            "arbiter_role": arbiter_role,
            "arbiter_cert_id": arbiter_cert.cert_id,
            "arbiter_key_fingerprint": arb_fp,
            "worm_act_id": worm_act.act_id,
            "worm_sequence_index": worm_act.sequence_index,
            "worm_act_hash": worm_act.act_hash,
            "merkle_root": worm_act.merkle_root,
            "merkle_tree_size": worm_report.acts_count,
            "merkle_leaf_hash": leaf_hash,
            "merkle_inclusion_proof": inclusion_proof,
            "external_timestamp_anchor": ts_anchor,
            "unproven_assumptions": list(DEFAULT_UNPROVEN_ASSUMPTIONS),
            "sealed_utc": seal_ts_iso,
        }
        gold_canonical = canonical_json(gold_body)
        gold_sha256 = sha256_hex(gold_canonical)
        gold_sig_b64 = sign_canonical_json(arbiter_key, gold_body)

        output_dir.mkdir(parents=True, exist_ok=True)
        gold_json_path = output_dir / "supela-gold.json"
        gold_sha_path = output_dir / "supela-gold.sha256"
        gold_sig_path = output_dir / "supela-gold.sig.b64"
        pub_pem_path = output_dir / "supela-public.pem"

        gold_json_path.write_text(json.dumps(gold_body, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        gold_sha_path.write_text(f"{gold_sha256}  supela-gold.json\n", encoding="utf-8")
        gold_sig_path.write_text(gold_sig_b64 + "\n", encoding="utf-8")
        pub_pem_path.write_text(arbiter_key.public_key_pem(), encoding="utf-8")

        post_worm_settle_ms = (clock_ns() - t_post_worm_start) / 1_000_000.0
        return SGF01SwarmResult(
            verdict="CONFORME",
            consensus="SOVEREIGN_GOLD_SEALED",
            run_id=run_id,
            trigger=trigger,
            acquisition_ms=float(attestation["telemetry"]["acquisition_ms"]),
            post_worm_settle_ms=post_worm_settle_ms,
            attestation=attestation,
            gold_seal=gold_body,
            failure_worm_act=None,
            reasons=(),
        )


def run_self_demo(output_dir: Path) -> SGF01SwarmResult:
    """Execute a complete local end-to-end SGF-01 4/4 Swarm + PKI + WORM + Gold Seal cycle."""
    cto_root = Path(__file__).resolve().parents[1]
    manifest_path = cto_root / "MANIFEST_v1.15.0.sha256.json"
    registry_path = output_dir / "registry" / "supela-registry.jsonl"
    attestation_path = output_dir / "supela-multiai-attestation.json"

    now_ts = time.time()
    root_key = generate_p256_keypair()
    runtime_key = generate_p256_keypair()
    root_cert = issue_root_certificate(
        cert_id="CERT-ROOT-DEMO",
        subject_id="human:sovereign_arbiter",
        subject_role="human_sovereign",
        root_key=root_key,
        not_before_ts=now_ts - 60.0,
        not_after_ts=now_ts + 86400.0,
    )
    runtime_cert = issue_runtime_certificate(
        root_cert=root_cert,
        root_key=root_key,
        cert_id="CERT-RUNTIME-DEMO",
        subject_id="runtime:supela_session0",
        subject_role="runtime_guard",
        runtime_key=runtime_key,
        not_before_ts=now_ts - 60.0,
        not_after_ts=now_ts + 43200.0,
    )
    crl = issue_signed_crl(
        root_cert=root_cert,
        root_key=root_key,
        crl_version=1,
        issued_at_ts=now_ts,
    )

    specs = (
        ("supela-agent-corpus", "A12"),
        ("supela-agent-delta", "T5"),
        ("supela-agent-asym", "T6"),
        ("supela-agent-integ", "WORM_CHAIN"),
    )
    agents: list[SwarmAgentIdentity] = []
    for ag_id, scope in specs:
        ak = generate_p256_keypair()
        ac = issue_ephemeral_certificate(
            runtime_cert=runtime_cert,
            runtime_key=runtime_key,
            cert_id=f"CERT-EPH-{scope}",
            subject_id=ag_id,
            subject_role="ai_evaluator",
            ephemeral_key=ak,
            not_before_ts=now_ts - 10.0,
            not_after_ts=now_ts + 600.0,
            allowed_scopes=(scope,),
        )
        agents.append(SwarmAgentIdentity(agent_id=ag_id, scope=scope, role="ai_evaluator", cert=ac, keypair=ak))

    initialize_worm_genesis(
        registry_path,
        root_cert=root_cert,
        root_key=root_key,
        timestamp_utc=datetime.fromtimestamp(now_ts - 1.0, tz=timezone.utc).isoformat(),
    )

    kernel = HardenedSupelaKernel(require_dpapi=False)
    try:
        py_path = Path(sys.executable).resolve()
        py_sha = hashlib.sha256(py_path.read_bytes()).hexdigest()
        audit_script = (cto_root / "run_cto_audit.py").resolve()
        audit_sha = hashlib.sha256(audit_script.read_bytes()).hexdigest()
        chain_nodes = (
            ExecutionChainNode(role="interpreter", path=py_path, expected_sha256=py_sha),
            ExecutionChainNode(role="script", path=audit_script, expected_sha256=audit_sha),
        )

        coord = SGF01SwarmCoordinator(
            kernel=kernel,
            root_cert=root_cert,
            runtime_cert=runtime_cert,
            runtime_key=runtime_key,
            crl=crl,
            min_crl_version=1,
        )
        res = coord.run_quorum_evaluation(
            trigger="EV-CI",
            agent_identities=agents,
            corpus_probe=lambda: probe_corpus_manifest(manifest_path, cto_root, min_files=10),
            delta_probe=lambda: probe_delta_command(
                [sys.executable, "-I", "run_cto_audit.py"],
                cto_root,
                min_tests_passed=140,
            ),
            asymmetry_probe=lambda: probe_asymmetry_guards(
                kernel=kernel,
                chain_nodes=chain_nodes,
                agent_identities=agents,
                root_cert=root_cert,
                runtime_cert=runtime_cert,
                now_ts=now_ts,
                crl=crl,
                min_crl_version=1,
                acl_checker=lambda _p: [],
            ),
            integrity_probe=lambda: probe_integrity_worm(
                registry_path,
                trusted_pubkeys_by_cert_id={
                    root_cert.cert_id: root_cert.public_key_sec1_hex,
                    runtime_cert.cert_id: runtime_cert.public_key_sec1_hex,
                },
            ),
            registry_path=registry_path,
            attestation_output_path=attestation_path,
            now_ts=now_ts,
        )
        if res.verdict != "CONFORME":
            return res
        return coord.seal_sovereign_gold(
            attestation_path=attestation_path,
            registry_path=registry_path,
            output_dir=output_dir,
            arbiter_id="human:sovereign_arbiter",
            arbiter_role="human_sovereign",
            arbiter_cert=root_cert,
            arbiter_key=root_key,
            now_ts=now_ts,
        )
    finally:
        kernel.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SGF-01 fail-closed Swarm coordinator CLI.")
    parser.add_argument("--self-demo", action="store_true", help="Run an end-to-end local Swarm + Sovereign Gold Seal bundle.")
    parser.add_argument("--output-dir", default="", help="Output directory for --self-demo.")
    args = parser.parse_args(argv)

    if args.self_demo:
        if args.output_dir:
            out_dir = Path(args.output_dir)
            res = run_self_demo(out_dir)
            print(
                f"SGF01_SWARM: verdict={res.verdict} consensus={res.consensus} "
                f"acq_ms={res.acquisition_ms:.2f} settle_ms={res.post_worm_settle_ms} "
                f"reasons={list(res.reasons)}"
            )
            return 0 if res.verdict == "CONFORME" else 1
        with tempfile.TemporaryDirectory() as tmpdir:
            res = run_self_demo(Path(tmpdir))
            print(
                f"SGF01_SWARM: verdict={res.verdict} consensus={res.consensus} "
                f"acq_ms={res.acquisition_ms:.2f} settle_ms={res.post_worm_settle_ms} "
                f"reasons={list(res.reasons)}"
            )
            return 0 if res.verdict == "CONFORME" else 1

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
