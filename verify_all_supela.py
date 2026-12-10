"""Unified verification runner across supela_cto_kernel (v1.15.0), supela_paquet, supela_windows_boot, and supela_unicode_guard."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

CTO_ROOT = Path(__file__).resolve().parent
if str(CTO_ROOT) not in sys.path:
    sys.path.insert(0, str(CTO_ROOT))
SCRATCH_ROOT = CTO_ROOT.parent
PAQUET_DIR = SCRATCH_ROOT / "supela_paquet" / "supela"
BOOT_DIR = SCRATCH_ROOT / "supela_windows_boot"


def _with_utf8_mode(cmd: list[str]) -> list[str]:
    """-I ignores PYTHONUTF8. -X utf8 still selects UTF-8 mode on Windows consoles."""
    if not cmd or cmd[0] != sys.executable or "-X" in cmd:
        return cmd
    return [cmd[0], "-X", "utf8", *cmd[1:]]


def _safe_print(text: str) -> None:
    try:
        print(text)
    except UnicodeEncodeError:
        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        payload = (text + "\n").encode(encoding, errors="replace")
        buffer = getattr(sys.stdout, "buffer", None)
        if buffer is None:
            return
        buffer.write(payload)
        buffer.flush()


def _run_step(label: str, cmd: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    print(f"\n=== {label} ===")
    proc = subprocess.run(
        _with_utf8_mode(cmd),
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.stdout:
        _safe_print(proc.stdout.strip())
    if proc.returncode != 0 and proc.stderr:
        _safe_print(proc.stderr.strip())
    if proc.returncode != 0:
        raise RuntimeError(f"{label} failed with exit code {proc.returncode}")
    return proc


def main() -> int:
    _run_step("1. CTO Kernel Manifest Verification (v1.15.0)", [sys.executable, "-I", "seal_manifest.py", "--verify"], CTO_ROOT)
    _run_step("2. CTO Kernel Audit (CTO-01..CTO-17)", [sys.executable, "-I", "run_cto_audit.py"], CTO_ROOT)
    # Sibling repositories are not vendored in this checkout. When they are present, the checks are unchanged.
    if PAQUET_DIR.is_dir():
        _run_step(
            "3. Supela Paquet Fail-Closed Tests",
            [sys.executable, "-s", "-E", "-m", "unittest", "-v", "test_supela", "test_supela_plus", "test_supela_meteo", "test_fail_closed"],
            PAQUET_DIR,
        )

        print("\n=== 4. Supela Paquet <= 100 Lines CI Check ===")
        for fname in ("supela.py", "supela_plus.py", "supela_meteo.py", "supela_authority.py"):
            lines = len((PAQUET_DIR / fname).read_text(encoding="utf-8").splitlines())
            print(f"{fname}: {lines} lines")
            if lines > 100:
                raise RuntimeError(f"{fname} exceeds 100 lines ({lines})")
    else:
        print("\n=== 3. Supela Paquet Fail-Closed Tests ===")
        print(f"SKIP: sibling checkout not present ({PAQUET_DIR}).")
        print("\n=== 4. Supela Paquet <= 100 Lines CI Check ===")
        print(f"SKIP: sibling checkout not present ({PAQUET_DIR}).")

    if BOOT_DIR.is_dir():
        _run_step(
            "5. Supela Windows Boot Manifest Verification (v0.14.0)",
            [sys.executable, "-I", "seal_boot_manifest.py", "--verify"],
            BOOT_DIR,
        )
        _run_step(
            "6. Supela Windows Boot Unit Tests",
            [sys.executable, "-s", "-E", "-m", "unittest", "discover", "-s", "tests", "-v"],
            BOOT_DIR,
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            boot_proc = _run_step(
                "7. Supela Windows Boot + CTO Kernel v1.15.0 Live Verification",
                [
                    sys.executable,
                    "-I",
                    "supela_boot.py",
                    "--trigger-source",
                    "Verification",
                    "--ledger",
                    str(tmp_path / "verify_registre.jsonl"),
                    "--kernel-db",
                    str(tmp_path / "verify_kernel.sqlite3"),
                    "--json",
                ],
                BOOT_DIR,
            )
        boot_json = json.loads(boot_proc.stdout)
        gov = boot_json.get("kernel_governance", {})
        if (
            boot_json.get("status") != "PASS"
            or gov.get("kernel_version") != "1.15.0"
            or not gov.get("unicode_guard_ok")
            or not gov.get("ok")
            or not gov.get("manifest_ok")
            or not gov.get("boot_manifest_ok")
            or not gov.get("dpapi_strict")
            or not gov.get("trace_valid")
        ):
            raise RuntimeError(f"Live boot verification failed: {boot_json}")
    else:
        print("\n=== 5. Supela Windows Boot Manifest Verification (v0.14.0) ===")
        print(f"SKIP: sibling checkout not present ({BOOT_DIR}).")
        print("\n=== 6. Supela Windows Boot Unit Tests ===")
        print(f"SKIP: sibling checkout not present ({BOOT_DIR}).")
        print("\n=== 7. Supela Windows Boot + CTO Kernel v1.15.0 Live Verification ===")
        print(f"SKIP: sibling checkout not present ({BOOT_DIR}).")

    with tempfile.TemporaryDirectory() as swarm_tmp:
        _run_step(
            "8a. SGF-01 Swarm 4/4 + PKI + Sovereign Gold Self-Demo",
            [sys.executable, "-s", "-E", "-m", "supela_kernel.sgf01_swarm", "--self-demo", "--output-dir", swarm_tmp],
            CTO_ROOT,
        )
        _run_step(
            "8b. Standalone Zero-Import Sovereign Bundle Verifier",
            [sys.executable, "-I", "verify_sovereign_bundle.py", "--bundle-dir", swarm_tmp],
            CTO_ROOT,
        )

    with tempfile.TemporaryDirectory() as secx_tmp:
        _run_step(
            "9a. CTO-14/15 Section X Exponential Self-Demo (DAG, F_{p^2} STARK/FRI >=100-bit, O(log n), Mesh, RFC 3161)",
            [sys.executable, "-s", "-E", "-m", "supela_kernel.section_x_exponential", "--self-demo", "--output-dir", secx_tmp],
            CTO_ROOT,
        )
        _run_step(
            "9b. Standalone Zero-Import Section X Bundle Verifier",
            [sys.executable, "-I", "verify_sovereign_bundle.py", "--section-x-bundle", str(Path(secx_tmp) / "section_x_bundle.json")],
            CTO_ROOT,
        )

    _run_step(
        "10. CTO-15 RFC 3161 Loopback TSA Client (CTO-07 Grant + Nonce + No-Redirect)",
        [sys.executable, "-s", "-E", "-m", "supela_kernel.rfc3161_client", "--loopback-demo"],
        CTO_ROOT,
    )

    with tempfile.TemporaryDirectory() as eaas_tmp:
        _run_step(
            "11. CTO-16 EaaS Engine Self-Demo (4 Relations, Tarjan Cycles, Kernel-Verified Anchors, 4D Audit)",
            [sys.executable, "-s", "-E", "-m", "supela_kernel.eaas_engine", "--self-demo", "--output-dir", eaas_tmp],
            CTO_ROOT,
        )

    print("\n=== 12. CTO-17 Unicode Guard Stack & Anti-Trojan-Source Scan ===")
    from supela_kernel.unicode_guard import Profile, scan_text_lines

    unicode_guard_dir = SCRATCH_ROOT / "supela_unicode_guard"
    if unicode_guard_dir.is_dir():
        _run_step(
            "12a. Supela Unicode Guard Tests",
            [sys.executable, "-s", "-E", "-m", "unittest", "discover", "-s", "tests", "-t", ".", "-v"],
            unicode_guard_dir,
        )
        _run_step(
            "12b. Supela Unicode Guard Kernel Bridge Integration",
            [sys.executable, "-s", "-E", "-m", "supela_unicode_guard", "verify-kernel-integration"],
            unicode_guard_dir,
        )
        _run_step(
            "12c. Supela Unicode Guard Surface Manifest Verify",
            [
                sys.executable,
                "-s",
                "-E",
                "-m",
                "supela_unicode_guard",
                "seal-manifest",
                "--root",
                str(unicode_guard_dir),
                "--output",
                str(unicode_guard_dir / "MANIFEST_SURFACE_v1.0.sha256.json"),
                "--verify",
            ],
            unicode_guard_dir,
        )

    scanned_files = 0
    scan_roots = [CTO_ROOT]
    if PAQUET_DIR.is_dir():
        scan_roots.append(PAQUET_DIR)
    boot_supela = BOOT_DIR / "supela"
    if boot_supela.is_dir():
        scan_roots.append(boot_supela)
    if unicode_guard_dir.is_dir():
        scan_roots.append(unicode_guard_dir)
    for root_dir in scan_roots:
        for py_file in sorted(root_dir.rglob("*.py")):
            if "__pycache__" in py_file.parts:
                continue
            text = py_file.read_bytes().decode("utf-8", errors="strict")
            findings = scan_text_lines(text, Profile.FREE_TEXT_SAFE)
            scanned_files += 1
            if findings:
                raise RuntimeError(f"Unicode/Trojan Source finding in {py_file}: {findings}")
    print(f"ANTI_TROJAN_SOURCE_SCAN_OK: {scanned_files} Python files scanned clean")

    absent_siblings: list[Path] = []
    if not PAQUET_DIR.is_dir():
        absent_siblings.append(PAQUET_DIR)
    if not BOOT_DIR.is_dir():
        absent_siblings.append(BOOT_DIR)
    if not unicode_guard_dir.is_dir():
        absent_siblings.append(unicode_guard_dir)
    if absent_siblings:
        print("\nKERNEL CHECKS PASSED (CTO-01..CTO-17 v1.15.0).")
        print("SIBLING CHECKS NOT RUN (checkout absent):")
        for item in absent_siblings:
            print(f"  - {item}")
    else:
        print("\nALL SUPELA STACK CHECKS PASSED (CTO-01..CTO-17 v1.14.0 + supela_paquet + windows_boot + unicode_guard)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
