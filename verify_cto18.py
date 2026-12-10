"""Third-party auditability check for CTO-18 (BARRAGE-0).

One command, stdlib only, no trust in the auditor:

    python verify_cto18.py            # manifest + CTO-18 replay
    python verify_cto18.py --full     # manifest + full suite replay

Exit code 0 only if every sealed hash matches and every test passes.
"""

from __future__ import annotations

import hashlib
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
MANIFEST_PATH = REPO_ROOT / "MANIFEST_CTO18.sha256.json"


def verify_manifest() -> list[str]:
    errors: list[str] = []
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    for rel_path, sealed_hash in sorted(manifest["files"].items()):
        file_path = REPO_ROOT / rel_path
        if not file_path.exists():
            errors.append(f"MISSING: {rel_path}")
            continue
        actual = hashlib.sha256(file_path.read_bytes()).hexdigest()
        if actual != sealed_hash:
            errors.append(f"HASH_MISMATCH: {rel_path} sealed={sealed_hash} actual={actual}")
    return errors


def main() -> int:
    if not MANIFEST_PATH.exists():
        print(f"[CTO-18] FAIL: manifest not found: {MANIFEST_PATH}")
        return 1

    errors = verify_manifest()
    if errors:
        for err in errors:
            print(f"[CTO-18] {err}")
        print("[CTO-18] FAIL: sealed manifest does not match working tree")
        return 1
    print("[CTO-18] Manifest: every sealed SHA-256 matches")

    loader = unittest.TestLoader()
    if "--full" in sys.argv:
        suite = loader.discover(str(REPO_ROOT / "tests"), top_level_dir=str(REPO_ROOT))
        label = "full suite"
    else:
        suite = loader.discover(str(REPO_ROOT / "tests"), pattern="test_cto_18*.py", top_level_dir=str(REPO_ROOT))
        label = "CTO-18 replay"
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    if result.wasSuccessful():
        print(f"[CTO-18] PASS ({label}: {result.testsRun} tests, {len(result.skipped)} skipped)")
        return 0
    print(f"[CTO-18] FAIL ({label}: {result.testsRun} tests)")
    return 1


if __name__ == "__main__":
    sys.exit(main())
