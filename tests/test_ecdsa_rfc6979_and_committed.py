"""RFC 6979 / low-S vectors and a scan of signatures already stored in the tree."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import re
import sys
import unittest
from pathlib import Path

from supela_kernel.ecdsa_p256 import (
    P256_HALF_N,
    keypair_from_private_int,
    sign_digest,
    signing_backend,
    verify_digest,
)

ROOT = Path(__file__).resolve().parents[1]
# RFC 6979 A.2.5, ECDSA P-256, SHA-256("sample"). s below is the low-S form.
RFC6979_D = int("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721", 16)
RFC6979_R = int("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716", 16)
RFC6979_S_LOW = int("0834E36AD29A83BF2BC9385E491D6099C8FDF9D1ED67AA7EA5F51F93782857A9", 16)
_SIG_RE = re.compile(r"""signature_b64["']?\s*[:=]\s*["']([A-Za-z0-9+/=]{40,})["']""")
_PUB_RE = re.compile(r"""public_key_sec1_hex["']?\s*[:=]\s*["']([0-9a-fA-F]{130})["']""")


def _retired():
    name = "supela_ecdsa_stdlib_retired_test"
    cached = sys.modules.get(name)
    if cached is not None:
        return cached
    path = ROOT / "quarantine" / "ecdsa_p256_stdlib.py"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"missing retired signer: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _committed_signature_records() -> list[tuple[Path, str, str | None]]:
    found: list[tuple[Path, str, str | None]] = []
    skip_dirs = {".git", "__pycache__", ".venv", "venv"}
    for path in ROOT.rglob("*"):
        if not path.is_file() or any(part in skip_dirs for part in path.parts):
            continue
        if path.suffix.lower() not in {".py", ".json", ".md", ".txt", ".yml", ".yaml"}:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        pubs = _PUB_RE.findall(text)
        pub = pubs[0] if len(pubs) == 1 else None
        for sig in _SIG_RE.findall(text):
            found.append((path, sig, pub))
    return found


class TestEcdsaRfc6979AndCommittedSignatures(unittest.TestCase):
    def test_rfc6979_p256_sha256_sample_matches_retired_low_s(self) -> None:
        self.assertIn(
            signing_backend(),
            {"cryptography-deterministic-ecdsa", "cryptography-with-quarantined-rfc6979-nonce"},
        )
        digest = hashlib.sha256(b"sample").digest()
        current = keypair_from_private_int(RFC6979_D)
        retired_key = _retired().keypair_from_private_int(RFC6979_D)
        produced = sign_digest(current, digest)
        retired_sig = _retired().sign_digest(retired_key, digest)
        self.assertEqual(produced, retired_sig)
        raw = base64.b64decode(produced)
        r = int.from_bytes(raw[:32], "big")
        s = int.from_bytes(raw[32:], "big")
        self.assertEqual(r, RFC6979_R)
        self.assertEqual(s, RFC6979_S_LOW)
        self.assertLessEqual(s, P256_HALF_N)
        pub = current.public_key_sec1_hex()
        self.assertTrue(verify_digest(pub, digest, produced))
        self.assertTrue(verify_digest(pub, digest, retired_sig))
        high_s = _retired().P256_N - s
        malleated = base64.b64encode(raw[:32] + high_s.to_bytes(32, "big")).decode("ascii")
        self.assertFalse(verify_digest(pub, digest, malleated))

    def test_more_digests_match_retired_signer(self) -> None:
        current = keypair_from_private_int(RFC6979_D)
        retired_key = _retired().keypair_from_private_int(RFC6979_D)
        for digest in (
            hashlib.sha256(b"test").digest(),
            b"\x01" * 32,
            b"\xff" * 32,
        ):
            self.assertEqual(
                sign_digest(current, digest),
                _retired().sign_digest(retired_key, digest),
            )

    def test_every_committed_signature_still_verifies(self) -> None:
        records = _committed_signature_records()
        # The tree currently stores no signature_b64 value. The RFC 6979 test above
        # locks the encoding against the retired signer. A future committed signature
        # without its digest must fail this test instead of being reported as verified.
        self.assertEqual(records, [])
