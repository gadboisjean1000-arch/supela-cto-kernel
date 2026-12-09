"""CLI audit runner executing CTO-01 through CTO-16 verification suites."""

from __future__ import annotations

import sys
import unittest
from dataclasses import dataclass
from pathlib import Path

_CTO_ROOT = str(Path(__file__).resolve().parent)
if _CTO_ROOT not in sys.path:
    sys.path.insert(0, _CTO_ROOT)

from tests.test_cto_01_baseline import TestCTO01HardenedV2, TestCTO01NaiveV1
from tests.test_cto_02_ghost_authorization import (
    TestCTO02BreakNaiveV1,
    TestCTO02HardenedV2,
    TestCTO02ReflexivityMeta,
)
from tests.test_cto_03_production_hardening import (
    TestCTO03AntiSybilIdentity,
    TestCTO03Concurrency,
    TestCTO03PersistenceAndTamper,
    TestCTO03SupelaEngineBridge,
    TestCTO03TTL,
)
from tests.test_cto_04_epistemic_boundary import TestCTO04EpistemicBoundary
from tests.test_cto_05_relational_emergence import TestCTO05RelationalEmergence
from tests.test_cto_06_ai_governance_boundary import TestCTO06AIGovernanceBoundary
from tests.test_cto_07_capability_permission_grants import TestCTO07CapabilityPermissionGrants
from tests.test_cto_08_general_execution_boundary import TestCTO08GeneralExecutionBoundary
from tests.test_cto_09_break01_hardening import TestCTO09Break01Hardening
from tests.test_cto_10_adversarial_ai_bus import TestCTO10AdversarialAIBus
from tests.test_cto_11_information_gain import TestCTO11InformationGain
from tests.test_cto_12_material_effect_and_exec_chain import TestCTO12MaterialEffectAndExecChain
from tests.test_cto_13_sgf01_swarm_and_pki import TestCTO13SGF01SwarmAndPKI
from tests.test_cto_14_section_x_exponential import TestCTO14SectionXExponential
from tests.test_cto_15_fp2_stark_and_rfc3161 import TestCTO15Fp2StarkAndRFC3161
from tests.test_cto_16_eaas_engine import TestCTO16EaaSEngine
from tests.test_cto_17_unicode_guard import TestCTO17UnicodeGuard


@dataclass(frozen=True)
class SuiteReport:
    name: str
    total: int
    passed: int
    failed: int
    errors: int
    skipped: int


def _run_case_class(name: str, cls: type[unittest.TestCase]) -> SuiteReport:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(cls)
    result = unittest.TestResult()
    suite.run(result)
    failed = len(result.failures)
    errors = len(result.errors)
    skipped = len(result.skipped)
    return SuiteReport(
        name=name,
        total=result.testsRun,
        passed=result.testsRun - failed - errors - skipped,
        failed=failed,
        errors=errors,
        skipped=skipped,
    )


def main() -> int:
    reports = [
        _run_case_class("CTO-01 Baseline (v0.1 Naive)", TestCTO01NaiveV1),
        _run_case_class("CTO-01 Baseline (v1.0 Hardened)", TestCTO01HardenedV2),
        _run_case_class("CTO-02 BREAK (v0.1 Naive — exploits succeed)", TestCTO02BreakNaiveV1),
        _run_case_class("CTO-02 DEFENSE (v1.0 Hardened — exploits blocked)", TestCTO02HardenedV2),
        _run_case_class("CTO-02 META (Supela contre Supela)", TestCTO02ReflexivityMeta),
        _run_case_class("CTO-03 CONCURRENCY (Race & single-use)", TestCTO03Concurrency),
        _run_case_class("CTO-03 TTL (Proof/Decision expiry & rollback)", TestCTO03TTL),
        _run_case_class("CTO-03 ANTI-SYBIL (Key fingerprints & registry)", TestCTO03AntiSybilIdentity),
        _run_case_class("CTO-03 PERSISTENCE (SQLite WAL & anti-tamper)", TestCTO03PersistenceAndTamper),
        _run_case_class("CTO-03 BRIDGE (SupelaEngine P-3..Reopening)", TestCTO03SupelaEngineBridge),
        _run_case_class("CTO-04 EPISTEMIC BOUNDARY (5 statuses, emergence, Pi0 openness)", TestCTO04EpistemicBoundary),
        _run_case_class("CTO-05 RELATIONAL EMERGENCE (R(A,B|C) without diminution)", TestCTO05RelationalEmergence),
        _run_case_class("CTO-06 AI GOVERNANCE BOUNDARY (attestation, anti-laundering, P-3 collusion)", TestCTO06AIGovernanceBoundary),
        _run_case_class("CTO-07 CAPABILITY != PERMISSION (verifiable grants & fail-closed net gate)", TestCTO07CapabilityPermissionGrants),
        _run_case_class("CTO-08 GENERAL EXECUTION BOUNDARY (fs, cmd, git, policy fail-closed)", TestCTO08GeneralExecutionBoundary),
        _run_case_class("CTO-09 BREAK-01 HARDENING (DPAPI strict, flags, junctions, git/policy guards)", TestCTO09Break01Hardening),
        _run_case_class("CTO-10 ADVERSARIAL AI BUS (re-execution, quarantine, collusion, human arbitration)", TestCTO10AdversarialAIBus),
        _run_case_class("CTO-11 INFORMATION GAIN (Shannon, synergy, KL/JSD, Bayes, proof envelope)", TestCTO11InformationGain),
        _run_case_class("CTO-12 MATERIAL EFFECT & EXEC CHAIN (SSRF, Confused Deputy CLI, DLL/ACL chain)", TestCTO12MaterialEffectAndExecChain),
        _run_case_class("CTO-13 SGF-01 SWARM, PKI 3-TIER, MERKLE WORM & 6 NON-DITS", TestCTO13SGF01SwarmAndPKI),
        _run_case_class("CTO-14 SECTION X (MERKLE-DAG, O(log n) CONSISTENCY, STARK/FRI, MESH & RFC 3161)", TestCTO14SectionXExponential),
        _run_case_class("CTO-15 F_p^2 >=100-BIT STARK/FRI & CTO-07 RFC 3161 TSA CLIENT", TestCTO15Fp2StarkAndRFC3161),
        _run_case_class("CTO-16 EAAS ENGINE (4 RELATIONS, TARJAN CYCLES, VERIFIED ANCHORS, RESET)", TestCTO16EaaSEngine),
        _run_case_class("CTO-17 UNICODE GUARD (6 LOCKS, UTS #39 SKELETON, DLQ SHA-256, KERNEL/BUS)", TestCTO17UnicodeGuard),
    ]
    print("=== SUPELA CTO AUDIT (CTO-01 + CTO-02 + CTO-03 + CTO-04 + CTO-05 + CTO-06 + CTO-07 + CTO-08 + CTO-09 + CTO-10 + CTO-11 + CTO-12 + CTO-13 + CTO-14 + CTO-15 + CTO-16 + CTO-17) ===")
    all_ok = True
    total_tests = 0
    total_passed = 0
    total_skipped = 0
    for r in reports:
        total_tests += r.total
        total_passed += r.passed
        total_skipped += r.skipped
        if r.failed or r.errors:
            status = "FAIL"
            all_ok = False
        elif r.skipped:
            status = "INCOMPLETE"
        else:
            status = "PASS"
        print(
            f"[{status}] {r.name}: {r.passed}/{r.total} "
            f"(failures={r.failed}, errors={r.errors}, skipped={r.skipped})"
        )
    # Denominator is tests that ran to a pass/fail. Skips stay out of both numbers
    # so a skipped bridge is not a pass, and a fully executed suite still matches.
    print(f"TOTAL: {total_passed}/{total_tests - total_skipped} (skipped={total_skipped})")
    if total_skipped:
        print("AUDIT NOTE: skipped tests were not executed and are not counted as passed.")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
