"""Generate or verify the SHA-256 release manifest for supela_cto_kernel v1.14.0."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MANIFEST_PATH = ROOT / "MANIFEST_v1.14.0.sha256.json"
INCLUDED_SUFFIXES = {".py", ".md"}


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _collect_files() -> dict[str, str]:
    entries: dict[str, str] = {}
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        if "__pycache__" in path.parts:
            continue
        if path == MANIFEST_PATH:
            continue
        if path.suffix.lower() not in INCLUDED_SUFFIXES:
            continue
        rel = path.relative_to(ROOT).as_posix()
        entries[rel] = _sha256_file(path)
    return entries


def _bundle_digest(files: dict[str, str]) -> str:
    canonical = json.dumps(files, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def seal() -> None:
    files = _collect_files()
    manifest = {
        "manifest_id": "SUPELA-CTO-KERNEL-v1.14.0",
        "version": "1.14.0",
        "files": files,
        "bundle_sha256": _bundle_digest(files),
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"MANIFEST SEALED: {len(files)} files, bundle_sha256={manifest['bundle_sha256']}")


def _verify_current_tree() -> int:
    if not MANIFEST_PATH.exists():
        print("MANIFEST MISSING")
        return 1
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    expected_files: dict[str, str] = manifest.get("files", {})
    actual_files = _collect_files()

    if set(expected_files.keys()) != set(actual_files.keys()):
        missing = sorted(set(expected_files.keys()) - set(actual_files.keys()))
        extra = sorted(set(actual_files.keys()) - set(expected_files.keys()))
        print(f"MANIFEST MISMATCH: missing={missing}, extra={extra}")
        return 1

    mismatches = [k for k, v in expected_files.items() if actual_files.get(k) != v]
    if mismatches:
        print(f"MANIFEST HASH MISMATCH: {mismatches}")
        return 1

    if _bundle_digest(actual_files) != manifest.get("bundle_sha256"):
        print("MANIFEST BUNDLE HASH MISMATCH")
        return 1

    print(f"MANIFEST OK: {len(actual_files)} files verified, bundle_sha256={manifest['bundle_sha256']}")
    return 0


def _verify_historical_bundles() -> int:
    """Recompute each older manifest's bundle digest. File bytes are a snapshot and are not on this tree."""
    rc = 0
    for path in sorted(ROOT.glob("MANIFEST_v*.sha256.json")):
        if path.resolve() == MANIFEST_PATH.resolve():
            continue
        try:
            manifest = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            print(f"MANIFEST JSON INVALID: {path.name}: {exc}")
            rc = 1
            continue
        files = manifest.get("files")
        recorded = manifest.get("bundle_sha256")
        if not isinstance(files, dict) or not isinstance(recorded, str):
            print(f"MANIFEST SCHEMA INVALID: {path.name}")
            rc = 1
            continue
        if _bundle_digest(files) != recorded:
            print(f"MANIFEST BUNDLE HASH MISMATCH: {path.name}")
            rc = 1
            continue
        print(
            f"MANIFEST BUNDLE OK: {path.name} ({len(files)} recorded files; "
            "historical snapshot, file bytes are not compared to the working tree)"
        )
    return rc


def verify() -> int:
    rc = _verify_current_tree()
    if _verify_historical_bundles() != 0:
        rc = 1
    return rc


def main() -> int:
    parser = argparse.ArgumentParser(description="Seal or verify Supela CTO Kernel SHA-256 manifest.")
    parser.add_argument("--verify", action="store_true", help="Verify files against MANIFEST_v1.14.0.sha256.json")
    args = parser.parse_args()
    if args.verify:
        return verify()
    seal()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
