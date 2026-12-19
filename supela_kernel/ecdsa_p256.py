"""NIST P-256 ECDSA via the cryptography library (SEC1 raw r||s, low-S).

Production sign and verify go through cryptography (SECP256R1). Signatures stay
base64(r || s) with s <= N/2, the encoding of the retired stdlib signer in
quarantine/ecdsa_p256_stdlib.py. Deterministic RFC 6979 signing uses
cryptography's deterministic_signing when that OpenSSL build accepts it.
Otherwise only the nonce k is taken from the quarantined RFC 6979 function;
the curve operation still uses cryptography.

This module does not claim FIPS, ISO/IEC 27001, or ITSG-33 validation.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from .models import canonical_json

# NIST P-256 order. Public constant used by low-S checks and existing tests.
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_HALF_N = P256_N // 2
# Field prime, used only to reject out-of-range coordinates before the library.
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF

_SPKI_P256_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")

_RETIRED_PATH = Path(__file__).resolve().parents[1] / "quarantine" / "ecdsa_p256_stdlib.py"
_deterministic_ok: bool | None = None


def signing_backend() -> str:
    """Name the path that sign_digest will use on this interpreter."""
    if _deterministic_available():
        return "cryptography-deterministic-ecdsa"
    return "cryptography-with-quarantined-rfc6979-nonce"


def _deterministic_available() -> bool:
    global _deterministic_ok
    if _deterministic_ok is not None:
        return _deterministic_ok
    try:
        probe = ec.generate_private_key(ec.SECP256R1())
        digest = hashlib.sha256(b"supela-ecdsa-probe").digest()
        probe.sign(digest, _prehashed_ecdsa(deterministic=True))
        _deterministic_ok = True
    except Exception:
        _deterministic_ok = False
    return _deterministic_ok


def _prehashed_ecdsa(*, deterministic: bool):
    if deterministic:
        return ec.ECDSA(utils.Prehashed(hashes.SHA256()), deterministic_signing=True)
    return ec.ECDSA(utils.Prehashed(hashes.SHA256()))


def _retired_module():
    name = "supela_ecdsa_stdlib_retired"
    cached = sys.modules.get(name)
    if cached is not None:
        return cached
    spec = importlib.util.spec_from_file_location(name, _RETIRED_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Retired ECDSA module missing: {_RETIRED_PATH}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _rfc6979_k(private_int: int, digest_32b: bytes) -> int:
    """Nonce only. Used when cryptography cannot do RFC 6979 itself."""
    return _retired_module()._rfc6979_generate_k(private_int, digest_32b)


def _private_key(private_int: int):
    return ec.derive_private_key(int(private_int), ec.SECP256R1())


def _load_public_key(pub_sec1_hex: str):
    x, y = parse_public_key_sec1_hex(pub_sec1_hex)
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()


def is_on_curve(x: int, y: int) -> bool:
    """Return True if affine point (x, y) is accepted as a NIST P-256 point."""
    if not isinstance(x, int) or not isinstance(y, int):
        return False
    if not (0 <= x < P256_P and 0 <= y < P256_P):
        return False
    try:
        ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        return True
    except Exception:
        return False


@dataclass(frozen=True)
class P256KeyPair:
    """ECDSA NIST P-256 key pair."""

    private_int: int
    public_x: int
    public_y: int

    def public_key_sec1_hex(self) -> str:
        """Uncompressed 65-byte SEC1 public key encoded as 130 lowercase hex chars."""
        return "04" + self.public_x.to_bytes(32, "big").hex() + self.public_y.to_bytes(32, "big").hex()

    def public_key_pem(self) -> str:
        """Standard SubjectPublicKeyInfo PEM public key."""
        der = _SPKI_P256_PREFIX + bytes.fromhex(self.public_key_sec1_hex())
        b64 = base64.b64encode(der).decode("ascii")
        lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
        return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END PUBLIC KEY-----\n"

    def key_fingerprint(self) -> str:
        """SHA-256 fingerprint of the uncompressed SEC1 public key bytes."""
        return fingerprint_from_sec1_hex(self.public_key_sec1_hex())


def keypair_from_private_int(private_int: int) -> P256KeyPair:
    """Derive a P256KeyPair from a validated scalar 1 <= d < N."""
    if not isinstance(private_int, int) or not (1 <= private_int < P256_N):
        raise ValueError("P-256 private scalar must satisfy 1 <= d < N.")
    numbers = _private_key(private_int).public_key().public_numbers()
    if not is_on_curve(numbers.x, numbers.y):
        raise ValueError("Derived public key point is invalid.")
    return P256KeyPair(private_int=private_int, public_x=numbers.x, public_y=numbers.y)


def generate_p256_keypair() -> P256KeyPair:
    """Generate a cryptographically random P-256 key pair."""
    key = ec.generate_private_key(ec.SECP256R1())
    return keypair_from_private_int(key.private_numbers().private_value)


def parse_public_key_sec1_hex(pub_sec1_hex: str) -> tuple[int, int]:
    """Validate and decode an uncompressed 130-hex-char SEC1 P-256 public key."""
    if not isinstance(pub_sec1_hex, str):
        raise ValueError("Public key must be a hex string.")
    norm = pub_sec1_hex.strip().lower()
    if len(norm) != 130 or not norm.startswith("04"):
        raise ValueError("Expected uncompressed 65-byte SEC1 P-256 hex public key.")
    raw = bytes.fromhex(norm)
    x = int.from_bytes(raw[1:33], "big")
    y = int.from_bytes(raw[33:65], "big")
    if not is_on_curve(x, y):
        raise ValueError("Public key point does not lie on NIST P-256.")
    return x, y


def public_key_sec1_from_pem(pem_text: str) -> str:
    """Extract and validate an uncompressed SEC1 hex key from a SPKI P-256 PEM."""
    lines = [
        ln.strip()
        for ln in pem_text.strip().splitlines()
        if ln.strip() and not ln.strip().startswith("-----")
    ]
    if not lines:
        raise ValueError("Empty PEM public key.")
    der = base64.b64decode("".join(lines).encode("ascii"), validate=True)
    if len(der) != 91 or not der.startswith(_SPKI_P256_PREFIX):
        raise ValueError("PEM does not match NIST P-256 SubjectPublicKeyInfo layout.")
    sec1_hex = der[len(_SPKI_P256_PREFIX) :].hex()
    parse_public_key_sec1_hex(sec1_hex)
    return sec1_hex


def fingerprint_from_sec1_hex(pub_sec1_hex: str) -> str:
    """Compute SHA-256 fingerprint of a validated uncompressed SEC1 public key."""
    x, y = parse_public_key_sec1_hex(pub_sec1_hex)
    norm_bytes = b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")
    return hashlib.sha256(norm_bytes).hexdigest()


def _raw_from_rs(r: int, s: int) -> str:
    if s > P256_HALF_N:
        s = P256_N - s
    if not (1 <= r < P256_N and 1 <= s <= P256_HALF_N):
        raise ValueError("ECDSA signing produced r or s outside the low-S range.")
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return base64.b64encode(raw_sig).decode("ascii")


def _sign_rs(private_int: int, digest: bytes) -> tuple[int, int]:
    if _deterministic_available():
        der = _private_key(private_int).sign(digest, _prehashed_ecdsa(deterministic=True))
        return utils.decode_dss_signature(der)
    k = _rfc6979_k(private_int, digest)
    r = _private_key(k).public_key().public_numbers().x % P256_N
    z = int.from_bytes(digest, "big") % P256_N
    s = (pow(k, -1, P256_N) * (z + r * private_int)) % P256_N
    return r, s


def sign_digest(keypair: P256KeyPair, digest_32b: bytes) -> str:
    """Sign a 32-byte digest with ECDSA P-256 (RFC 6979, low-S canonicalized) -> base64(r||s)."""
    if not isinstance(digest_32b, (bytes, bytearray)) or len(digest_32b) != 32:
        raise ValueError("ECDSA P-256 requires a 32-byte digest.")
    r, s = _sign_rs(keypair.private_int, bytes(digest_32b))
    return _raw_from_rs(r, s)


def verify_digest(pub_sec1_hex: str, digest_32b: bytes, sig_b64: str) -> bool:
    """Verify a base64(r||s) low-S ECDSA P-256 signature over a 32-byte digest."""
    try:
        if not isinstance(digest_32b, (bytes, bytearray)) or len(digest_32b) != 32:
            return False
        if not isinstance(sig_b64, str) or not sig_b64.strip():
            return False
        public_key = _load_public_key(pub_sec1_hex)
        raw = base64.b64decode(sig_b64.strip().encode("ascii"), validate=True)
        if len(raw) != 64:
            return False
        r = int.from_bytes(raw[:32], "big")
        s = int.from_bytes(raw[32:], "big")
        if not (1 <= r < P256_N and 1 <= s <= P256_HALF_N):
            return False
        der = utils.encode_dss_signature(r, s)
        public_key.verify(der, bytes(digest_32b), _prehashed_ecdsa(deterministic=False))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
    except Exception:
        return False


def sign_canonical_json(keypair: P256KeyPair, payload: dict[str, Any]) -> str:
    """Sign SHA-256(canonical_json(payload)) with ECDSA P-256."""
    digest = hashlib.sha256(canonical_json(payload).encode("utf-8")).digest()
    return sign_digest(keypair, digest)


def verify_canonical_json(pub_sec1_hex: str, payload: dict[str, Any], sig_b64: str) -> bool:
    """Verify ECDSA P-256 signature over SHA-256(canonical_json(payload))."""
    digest = hashlib.sha256(canonical_json(payload).encode("utf-8")).digest()
    return verify_digest(pub_sec1_hex, digest, sig_b64)


@dataclass(frozen=True)
class P256Certificate:
    """3-tier PKI certificate (ROOT, RUNTIME, EPHEMERAL) signed with ECDSA P-256."""

    cert_id: str
    tier: str
    subject_id: str
    subject_role: str
    issuer_cert_id: str
    public_key_sec1_hex: str
    key_fingerprint: str
    not_before_ts: float
    not_after_ts: float
    allowed_scopes: tuple[str, ...]
    signature_b64: str = ""

    def signable_dict(self) -> dict[str, Any]:
        return {
            "cert_id": self.cert_id,
            "tier": self.tier,
            "subject_id": self.subject_id,
            "subject_role": self.subject_role,
            "issuer_cert_id": self.issuer_cert_id,
            "public_key_sec1_hex": self.public_key_sec1_hex,
            "key_fingerprint": self.key_fingerprint,
            "not_before_ts": float(self.not_before_ts),
            "not_after_ts": float(self.not_after_ts),
            "allowed_scopes": list(self.allowed_scopes),
        }

    def to_dict(self) -> dict[str, Any]:
        data = self.signable_dict()
        data["signature_b64"] = self.signature_b64
        return data

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> P256Certificate:
        return cls(
            cert_id=str(raw["cert_id"]),
            tier=str(raw["tier"]),
            subject_id=str(raw["subject_id"]),
            subject_role=str(raw["subject_role"]),
            issuer_cert_id=str(raw["issuer_cert_id"]),
            public_key_sec1_hex=str(raw["public_key_sec1_hex"]),
            key_fingerprint=str(raw["key_fingerprint"]),
            not_before_ts=float(raw["not_before_ts"]),
            not_after_ts=float(raw["not_after_ts"]),
            allowed_scopes=tuple(str(s) for s in raw.get("allowed_scopes", ())),
            signature_b64=str(raw.get("signature_b64", "")),
        )


@dataclass(frozen=True)
class SignedRevocationList:
    """Monotonic Root-signed Certificate Revocation List (CRL)."""

    crl_version: int
    issuer_cert_id: str
    issued_at_ts: float
    revoked_cert_ids: tuple[str, ...]
    revoked_fingerprints: tuple[str, ...]
    signature_b64: str = ""

    def signable_dict(self) -> dict[str, Any]:
        return {
            "crl_version": int(self.crl_version),
            "issuer_cert_id": self.issuer_cert_id,
            "issued_at_ts": float(self.issued_at_ts),
            "revoked_cert_ids": list(self.revoked_cert_ids),
            "revoked_fingerprints": list(self.revoked_fingerprints),
        }

    def to_dict(self) -> dict[str, Any]:
        data = self.signable_dict()
        data["signature_b64"] = self.signature_b64
        return data

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SignedRevocationList:
        return cls(
            crl_version=int(raw["crl_version"]),
            issuer_cert_id=str(raw["issuer_cert_id"]),
            issued_at_ts=float(raw["issued_at_ts"]),
            revoked_cert_ids=tuple(str(x) for x in raw.get("revoked_cert_ids", ())),
            revoked_fingerprints=tuple(str(x) for x in raw.get("revoked_fingerprints", ())),
            signature_b64=str(raw.get("signature_b64", "")),
        )


def issue_root_certificate(
    *,
    cert_id: str,
    subject_id: str,
    subject_role: str,
    root_key: P256KeyPair,
    not_before_ts: float,
    not_after_ts: float,
    allowed_scopes: Sequence[str] = ("sovereign_root", "sign_runtime", "sign_crl", "sovereign_seal"),
) -> P256Certificate:
    """Issue a self-signed non-AI Root certificate."""
    if subject_role.strip().lower() == "ai":
        raise ValueError("AI_FORBIDDEN_AS_PKI_ROOT")
    if not_after_ts <= not_before_ts:
        raise ValueError("Invalid certificate validity window.")
    unsigned = P256Certificate(
        cert_id=cert_id,
        tier="ROOT",
        subject_id=subject_id,
        subject_role=subject_role,
        issuer_cert_id=cert_id,
        public_key_sec1_hex=root_key.public_key_sec1_hex(),
        key_fingerprint=root_key.key_fingerprint(),
        not_before_ts=not_before_ts,
        not_after_ts=not_after_ts,
        allowed_scopes=tuple(allowed_scopes),
    )
    sig = sign_canonical_json(root_key, unsigned.signable_dict())
    return P256Certificate(**{**unsigned.signable_dict(), "allowed_scopes": unsigned.allowed_scopes, "signature_b64": sig})


def issue_runtime_certificate(
    *,
    root_cert: P256Certificate,
    root_key: P256KeyPair,
    cert_id: str,
    subject_id: str,
    subject_role: str,
    runtime_key: P256KeyPair,
    not_before_ts: float,
    not_after_ts: float,
    allowed_scopes: Sequence[str] = ("sign_ephemeral", "worm_failure_audit"),
) -> P256Certificate:
    """Issue a Runtime certificate signed by a non-AI Root key."""
    if root_cert.tier != "ROOT":
        raise ValueError("Runtime issuer must be ROOT tier.")
    if subject_role.strip().lower() == "ai":
        raise ValueError("AI_FORBIDDEN_AS_PKI_RUNTIME")
    if runtime_key.key_fingerprint() == root_cert.key_fingerprint:
        raise ValueError("SYBIL_KEY_REUSE_ROOT_RUNTIME")
    if not_after_ts <= not_before_ts or not_after_ts > root_cert.not_after_ts:
        raise ValueError("Runtime validity exceeds Root validity window.")
    unsigned = P256Certificate(
        cert_id=cert_id,
        tier="RUNTIME",
        subject_id=subject_id,
        subject_role=subject_role,
        issuer_cert_id=root_cert.cert_id,
        public_key_sec1_hex=runtime_key.public_key_sec1_hex(),
        key_fingerprint=runtime_key.key_fingerprint(),
        not_before_ts=not_before_ts,
        not_after_ts=not_after_ts,
        allowed_scopes=tuple(allowed_scopes),
    )
    sig = sign_canonical_json(root_key, unsigned.signable_dict())
    return P256Certificate(**{**unsigned.signable_dict(), "allowed_scopes": unsigned.allowed_scopes, "signature_b64": sig})


def issue_ephemeral_certificate(
    *,
    runtime_cert: P256Certificate,
    runtime_key: P256KeyPair,
    cert_id: str,
    subject_id: str,
    subject_role: str,
    ephemeral_key: P256KeyPair,
    not_before_ts: float,
    not_after_ts: float,
    allowed_scopes: Sequence[str],
    max_ttl_seconds: float = 3600.0,
) -> P256Certificate:
    """Issue a short-lived Ephemeral certificate signed by Runtime."""
    if runtime_cert.tier != "RUNTIME":
        raise ValueError("Ephemeral issuer must be RUNTIME tier.")
    if ephemeral_key.key_fingerprint() == runtime_cert.key_fingerprint:
        raise ValueError("SYBIL_KEY_REUSE_RUNTIME_EPHEMERAL")
    ttl = not_after_ts - not_before_ts
    if ttl <= 0 or ttl > max_ttl_seconds:
        raise ValueError(f"Ephemeral TTL must be in (0, {max_ttl_seconds}].")
    if not_after_ts > runtime_cert.not_after_ts:
        raise ValueError("Ephemeral validity exceeds Runtime validity window.")
    unsigned = P256Certificate(
        cert_id=cert_id,
        tier="EPHEMERAL",
        subject_id=subject_id,
        subject_role=subject_role,
        issuer_cert_id=runtime_cert.cert_id,
        public_key_sec1_hex=ephemeral_key.public_key_sec1_hex(),
        key_fingerprint=ephemeral_key.key_fingerprint(),
        not_before_ts=not_before_ts,
        not_after_ts=not_after_ts,
        allowed_scopes=tuple(allowed_scopes),
    )
    sig = sign_canonical_json(runtime_key, unsigned.signable_dict())
    return P256Certificate(**{**unsigned.signable_dict(), "allowed_scopes": unsigned.allowed_scopes, "signature_b64": sig})


def issue_signed_crl(
    *,
    root_cert: P256Certificate,
    root_key: P256KeyPair,
    crl_version: int,
    issued_at_ts: float,
    revoked_cert_ids: Sequence[str] = (),
    revoked_fingerprints: Sequence[str] = (),
) -> SignedRevocationList:
    """Issue a Root-signed monotonic Certificate Revocation List."""
    if root_cert.tier != "ROOT":
        raise ValueError("CRL issuer must be ROOT tier.")
    if crl_version < 1:
        raise ValueError("crl_version must be >= 1.")
    unsigned = SignedRevocationList(
        crl_version=crl_version,
        issuer_cert_id=root_cert.cert_id,
        issued_at_ts=issued_at_ts,
        revoked_cert_ids=tuple(sorted(set(str(x) for x in revoked_cert_ids))),
        revoked_fingerprints=tuple(sorted(set(str(x) for x in revoked_fingerprints))),
    )
    sig = sign_canonical_json(root_key, unsigned.signable_dict())
    return SignedRevocationList(
        crl_version=unsigned.crl_version,
        issuer_cert_id=unsigned.issuer_cert_id,
        issued_at_ts=unsigned.issued_at_ts,
        revoked_cert_ids=unsigned.revoked_cert_ids,
        revoked_fingerprints=unsigned.revoked_fingerprints,
        signature_b64=sig,
    )


def verify_certificate_chain(
    leaf_cert: P256Certificate,
    runtime_cert: P256Certificate,
    root_cert: P256Certificate,
    *,
    now_ts: float,
    crl: SignedRevocationList | None = None,
    min_crl_version: int = 0,
    required_scope: str | None = None,
) -> tuple[bool, list[str]]:
    """Verify full 3-tier PKI chain (ROOT -> RUNTIME -> EPHEMERAL), TTL, scope, non-AI, and CRL."""
    reasons: list[str] = []

    if root_cert.tier != "ROOT":
        reasons.append("INVALID_ROOT_TIER")
    if runtime_cert.tier != "RUNTIME":
        reasons.append("INVALID_RUNTIME_TIER")
    if leaf_cert.tier != "EPHEMERAL":
        reasons.append("INVALID_EPHEMERAL_TIER")

    if root_cert.subject_role.strip().lower() == "ai":
        reasons.append("AI_FORBIDDEN_AS_PKI_ROOT")
    if runtime_cert.subject_role.strip().lower() == "ai":
        reasons.append("AI_FORBIDDEN_AS_PKI_RUNTIME")

    if root_cert.issuer_cert_id != root_cert.cert_id:
        reasons.append("ROOT_NOT_SELF_ISSUED")
    if runtime_cert.issuer_cert_id != root_cert.cert_id:
        reasons.append("RUNTIME_ISSUER_MISMATCH")
    if leaf_cert.issuer_cert_id != runtime_cert.cert_id:
        reasons.append("EPHEMERAL_ISSUER_MISMATCH")

    # Verify fingerprint consistency and strict cross-tier distinctness
    fps: list[str] = []
    for label, cert in (("ROOT", root_cert), ("RUNTIME", runtime_cert), ("EPHEMERAL", leaf_cert)):
        try:
            computed_fp = fingerprint_from_sec1_hex(cert.public_key_sec1_hex)
            if computed_fp != cert.key_fingerprint:
                reasons.append(f"{label}_FINGERPRINT_MISMATCH")
            fps.append(computed_fp)
        except Exception:
            reasons.append(f"{label}_INVALID_PUBLIC_KEY")
    if len(set(fps)) != 3 and len(fps) == 3:
        reasons.append("SYBIL_TIER_KEY_REUSE")

    # Verify cryptographic signatures
    if not verify_canonical_json(root_cert.public_key_sec1_hex, root_cert.signable_dict(), root_cert.signature_b64):
        reasons.append("ROOT_SIGNATURE_INVALID")
    if not verify_canonical_json(root_cert.public_key_sec1_hex, runtime_cert.signable_dict(), runtime_cert.signature_b64):
        reasons.append("RUNTIME_SIGNATURE_INVALID")
    if not verify_canonical_json(runtime_cert.public_key_sec1_hex, leaf_cert.signable_dict(), leaf_cert.signature_b64):
        reasons.append("EPHEMERAL_SIGNATURE_INVALID")

    # Verify time windows
    for label, cert in (("ROOT", root_cert), ("RUNTIME", runtime_cert), ("EPHEMERAL", leaf_cert)):
        if not (cert.not_before_ts <= now_ts <= cert.not_after_ts):
            reasons.append(f"{label}_EXPIRED_OR_NOT_YET_VALID")

    if required_scope and required_scope not in leaf_cert.allowed_scopes:
        reasons.append(f"SCOPE_MISSING:{required_scope}")

    if crl is not None:
        if crl.issuer_cert_id != root_cert.cert_id:
            reasons.append("CRL_ISSUER_MISMATCH")
        if not verify_canonical_json(root_cert.public_key_sec1_hex, crl.signable_dict(), crl.signature_b64):
            reasons.append("CRL_SIGNATURE_INVALID")
        if crl.crl_version < min_crl_version:
            reasons.append("CRL_ROLLBACK_DETECTED")
        rev_ids = set(crl.revoked_cert_ids)
        rev_fps = set(crl.revoked_fingerprints)
        for label, cert in (("ROOT", root_cert), ("RUNTIME", runtime_cert), ("EPHEMERAL", leaf_cert)):
            if cert.cert_id in rev_ids or cert.key_fingerprint in rev_fps:
                reasons.append(f"CERT_REVOKED:{label}:{cert.cert_id}")

    return len(reasons) == 0, reasons
