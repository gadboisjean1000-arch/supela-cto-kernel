"""QUARANTINE — retired pure-stdlib NIST P-256 ECDSA.

Not the production implementation. supela_kernel.ecdsa_p256 signs and verifies
with the cryptography library. This file remains so the RFC 6979 nonce function
can be reused if deterministic_signing is unavailable, and so old signatures
can be compared. Do not import it for new production signing.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from supela_kernel.models import canonical_json

# NIST P-256 / secp256r1 domain parameters
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_HALF_N = P256_N // 2
P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

_SPKI_P256_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")


def is_on_curve(x: int, y: int) -> bool:
    """Return True if affine point (x, y) lies on NIST P-256."""
    if not (0 <= x < P256_P and 0 <= y < P256_P):
        return False
    return (y * y - (x * x * x + P256_A * x + P256_B)) % P256_P == 0


def _j_double(pt: tuple[int, int, int]) -> tuple[int, int, int]:
    """Double a Jacobian point (X, Y, Z) on a = -3 mod p."""
    x1, y1, z1 = pt
    if z1 == 0 or y1 == 0:
        return (0, 1, 0)
    z1_sq = (z1 * z1) % P256_P
    y1_sq = (y1 * y1) % P256_P
    s = (4 * x1 * y1_sq) % P256_P
    m = (3 * (x1 - z1_sq) * (x1 + z1_sq)) % P256_P
    x3 = (m * m - 2 * s) % P256_P
    y3 = (m * (s - x3) - 8 * y1_sq * y1_sq) % P256_P
    z3 = (2 * y1 * z1) % P256_P
    return (x3, y3, z3)


def _j_add(p1: tuple[int, int, int], p2: tuple[int, int, int]) -> tuple[int, int, int]:
    """Add two Jacobian points on NIST P-256."""
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1_sq = (z1 * z1) % P256_P
    z2_sq = (z2 * z2) % P256_P
    u1 = (x1 * z2_sq) % P256_P
    u2 = (x2 * z1_sq) % P256_P
    s1 = (y1 * z2 * z2_sq) % P256_P
    s2 = (y2 * z1 * z1_sq) % P256_P
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _j_double(p1)
    h = (u2 - u1) % P256_P
    r = (s2 - s1) % P256_P
    h_sq = (h * h) % P256_P
    h_cu = (h * h_sq) % P256_P
    v = (u1 * h_sq) % P256_P
    x3 = (r * r - h_cu - 2 * v) % P256_P
    y3 = (r * (v - x3) - s1 * h_cu) % P256_P
    z3 = (h * z1 * z2) % P256_P
    return (x3, y3, z3)


def _j_to_affine(pt: tuple[int, int, int]) -> tuple[int, int] | None:
    """Convert Jacobian point to affine (x, y), or None for point at infinity."""
    x, y, z = pt
    if z == 0:
        return None
    z_inv = pow(z, -1, P256_P)
    z_inv2 = (z_inv * z_inv) % P256_P
    z_inv3 = (z_inv2 * z_inv) % P256_P
    return ((x * z_inv2) % P256_P, (y * z_inv3) % P256_P)


def _scalar_mul(k: int, affine_pt: tuple[int, int]) -> tuple[int, int] | None:
    """Compute k * affine_pt using Jacobian double-and-add."""
    k = k % P256_N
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
    pt = _scalar_mul(private_int, (P256_GX, P256_GY))
    if pt is None or not is_on_curve(pt[0], pt[1]):
        raise ValueError("Derived public key point is invalid.")
    return P256KeyPair(private_int=private_int, public_x=pt[0], public_y=pt[1])


def generate_p256_keypair() -> P256KeyPair:
    """Generate a cryptographically random P-256 key pair."""
    d = secrets.randbelow(P256_N - 1) + 1
    return keypair_from_private_int(d)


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


def _rfc6979_generate_k(private_int: int, digest_32b: bytes) -> int:
    """Generate deterministic RFC 6979 nonce k in [1, N-1] using HMAC-SHA256."""
    if len(digest_32b) != 32:
        raise ValueError("RFC 6979 requires a 32-byte SHA-256 digest.")
    q_bytes = private_int.to_bytes(32, "big")
    h1_int = int.from_bytes(digest_32b, "big") % P256_N
    h1_bytes = h1_int.to_bytes(32, "big")

    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + q_bytes + h1_bytes, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + q_bytes + h1_bytes, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()

    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < P256_N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def sign_digest(keypair: P256KeyPair, digest_32b: bytes) -> str:
    """Sign a 32-byte digest with ECDSA P-256 (RFC 6979, low-S canonicalized) -> base64(r||s)."""
    if not isinstance(digest_32b, (bytes, bytearray)) or len(digest_32b) != 32:
        raise ValueError("ECDSA P-256 requires a 32-byte digest.")
    digest = bytes(digest_32b)
    z = int.from_bytes(digest, "big") % P256_N
    k = _rfc6979_generate_k(keypair.private_int, digest)
    pt = _scalar_mul(k, (P256_GX, P256_GY))
    if pt is None:
        raise ValueError("ECDSA signing produced point at infinity.")
    r = pt[0] % P256_N
    if r == 0:
        raise ValueError("ECDSA signing produced r == 0.")
    s = (pow(k, -1, P256_N) * (z + r * keypair.private_int)) % P256_N
    if s == 0:
        raise ValueError("ECDSA signing produced s == 0.")
    if s > P256_HALF_N:
        s = P256_N - s
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return base64.b64encode(raw_sig).decode("ascii")


def verify_digest(pub_sec1_hex: str, digest_32b: bytes, sig_b64: str) -> bool:
    """Verify a base64(r||s) low-S ECDSA P-256 signature over a 32-byte digest."""
    try:
        if not isinstance(digest_32b, (bytes, bytearray)) or len(digest_32b) != 32:
            return False
        if not isinstance(sig_b64, str) or not sig_b64.strip():
            return False
        qx, qy = parse_public_key_sec1_hex(pub_sec1_hex)
        raw = base64.b64decode(sig_b64.strip().encode("ascii"), validate=True)
        if len(raw) != 64:
            return False
        r = int.from_bytes(raw[:32], "big")
        s = int.from_bytes(raw[32:], "big")
        if not (1 <= r < P256_N and 1 <= s <= P256_HALF_N):
            return False
        z = int.from_bytes(bytes(digest_32b), "big") % P256_N
        w = pow(s, -1, P256_N)
        u1 = (z * w) % P256_N
        u2 = (r * w) % P256_N
        p1 = _scalar_mul(u1, (P256_GX, P256_GY))
        p2 = _scalar_mul(u2, (qx, qy))
        if p1 is None and p2 is None:
            return False
        if p1 is None:
            res = p2
        elif p2 is None:
            res = p1
        else:
            res = _j_to_affine(_j_add((p1[0], p1[1], 1), (p2[0], p2[1], 1)))
        if res is None:
            return False
        return (res[0] % P256_N) == r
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
