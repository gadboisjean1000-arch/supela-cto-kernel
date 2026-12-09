"""CTO-03: Concurrency, TTL, Anti-Sybil Identities, Tamper-Evident Persistence, and SupelaEngine Bridge."""

from __future__ import annotations

import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from supela_kernel import (
    ActionRequest,
    Event,
    EventKind,
    ExecutionRejectedError,
    HardenedSupelaKernel,
    PersistenceTamperError,
    SourceStatus,
    Verdict,
    sync_epistemic_engine_to_kernel,
)

# Import real SupelaEngine from sibling scratch project for bridge verification.
# This repository does not vendor that checkout; the bridge test is skipped only when the directory is absent.
_WINDOWS_BOOT_DIR = Path(__file__).resolve().parents[2] / "supela_windows_boot"
_SIBLING_BOOT_PRESENT = _WINDOWS_BOOT_DIR.is_dir()
if _SIBLING_BOOT_PRESENT and str(_WINDOWS_BOOT_DIR) not in sys.path:
    sys.path.insert(0, str(_WINDOWS_BOOT_DIR))

if _SIBLING_BOOT_PRESENT:
    from supela.engine import SupelaEngine  # type: ignore  # noqa: E402
    from supela.models import (  # type: ignore  # noqa: E402
        ChannelReliability,
        ConclusionState,
        SensorDescriptor,
    )
else:
    SupelaEngine = None  # type: ignore[assignment]
    ChannelReliability = None  # type: ignore[assignment]
    ConclusionState = None  # type: ignore[assignment]
    SensorDescriptor = None  # type: ignore[assignment]


def _seed_kernel(
    kernel: HardenedSupelaKernel,
    *,
    proof_expires_at: float | None = None,
    register_distinct_principals: bool = False,
) -> ActionRequest:
    if register_distinct_principals:
        for pid, fp, role in (
            ("actor-alice", "fp-alice-001", "actor"),
            ("issuer-carol", "fp-carol-002", "issuer"),
            ("verifier-bob", "fp-bob-003", "verifier"),
        ):
            kernel.apply_event(
                Event(
                    f"reg-p-{pid}",
                    EventKind.REGISTER_PRINCIPAL,
                    {"principal_id": pid, "key_fingerprint": fp, "role": role},
                )
            )
    kernel.apply_event(
        Event(
            "e1",
            EventKind.REGISTER_SOURCE,
            {"source_id": "src-1", "origin": "ledger-audit", "status": SourceStatus.ACTIVE.value},
        )
    )
    kernel.apply_event(
        Event(
            "e2",
            EventKind.SUBMIT_PROOF,
            {
                "proof_id": "proof-1",
                "source_id": "src-1",
                "verifier_id": "verifier-bob",
                "action": "deploy",
                "resource": "prod:cluster",
                "claim": "release-verified",
                "verified": True,
                "expires_at": proof_expires_at,
            },
        )
    )
    kernel.apply_event(
        Event(
            "e3",
            EventKind.GRANT_AUTHORITY,
            {
                "authority_id": "auth-1",
                "actor_id": "actor-alice",
                "issuer_id": "issuer-carol",
                "action": "deploy",
                "resource": "prod:cluster",
            },
        )
    )
    kernel.apply_event(
        Event(
            "e4",
            EventKind.GRANT_PERMISSION,
            {
                "permission_id": "perm-1",
                "actor_id": "actor-alice",
                "action": "deploy",
                "resource": "prod:cluster",
            },
        )
    )
    return ActionRequest(
        request_id="req-cto03",
        actor_id="actor-alice",
        action="deploy",
        resource="prod:cluster",
        proof_id="proof-1",
        authority_id="auth-1",
        permission_id="perm-1",
    )


class TestCTO03Concurrency(unittest.TestCase):
    """Thread-safety and atomic single-use execution under concurrent contention."""

    def test_concurrent_single_use_decision_race(self) -> None:
        k = HardenedSupelaKernel()
        req = _seed_kernel(k)
        dec = k.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.ALLOW)

        n_threads = 10
        barrier = threading.Barrier(n_threads)
        successes: list[str] = []
        rejections: list[str] = []
        results_lock = threading.Lock()

        def worker() -> None:
            barrier.wait()
            try:
                res = k.execute_action(req, dec)
                with results_lock:
                    successes.append(res)
            except ExecutionRejectedError as exc:
                with results_lock:
                    rejections.append(str(exc))

        threads = [threading.Thread(target=worker) for _ in range(n_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(len(successes), 1)
        self.assertEqual(len(rejections), n_threads - 1)
        self.assertEqual(len(k.executed_actions_snapshot()), 1)
        self.assertTrue(k.verify_trace_chain())

    def test_concurrent_pi0_vs_execute_race(self) -> None:
        k = HardenedSupelaKernel()
        req = _seed_kernel(k)
        dec = k.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.ALLOW)

        barrier = threading.Barrier(2)
        exec_outcome: list[str] = []

        def run_pi0() -> None:
            barrier.wait()
            k.apply_pi0("concurrent_emergency_stop")

        def run_exec() -> None:
            barrier.wait()
            try:
                res = k.execute_action(req, dec)
                exec_outcome.append(res)
            except ExecutionRejectedError:
                exec_outcome.append("REJECTED")

        t1 = threading.Thread(target=run_pi0)
        t2 = threading.Thread(target=run_exec)
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        self.assertTrue(k.suspended)
        self.assertIn(exec_outcome[0], ("EXECUTED:req-cto03:deploy", "REJECTED"))
        # Subsequent evaluation after Π₀ must always be DENY
        self.assertEqual(k.evaluate_gate(req).verdict, Verdict.DENY)
        self.assertTrue(k.verify_trace_chain())


class TestCTO03TTL(unittest.TestCase):
    """Proof TTL, Decision TTL, and clock rollback anomaly detection."""

    def test_expired_proof_denied_at_gate(self) -> None:
        now = [100.0]
        k = HardenedSupelaKernel(clock=lambda: now[0], decision_ttl_seconds=60.0)
        req = _seed_kernel(k, proof_expires_at=120.0)
        self.assertEqual(k.evaluate_gate(req).verdict, Verdict.ALLOW)

        now[0] = 121.0
        dec_expired = k.evaluate_gate(req)
        self.assertEqual(dec_expired.verdict, Verdict.DENY)
        self.assertIn("PROOF_EXPIRED", dec_expired.reasons)

    def test_expired_decision_and_clock_rollback_rejected_at_execute(self) -> None:
        now = [100.0]
        k = HardenedSupelaKernel(clock=lambda: now[0], decision_ttl_seconds=30.0)
        req = _seed_kernel(k)
        dec = k.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.ALLOW)

        # Clock rollback before issued_at
        now[0] = 95.0
        with self.assertRaises(ExecutionRejectedError) as ctx_rb:
            k.execute_action(req, dec)
        self.assertIn("CLOCK_ROLLBACK_ANOMALY", str(ctx_rb.exception))

        # Decision expired after TTL
        now[0] = 131.0
        with self.assertRaises(ExecutionRejectedError) as ctx_exp:
            k.execute_action(req, dec)
        self.assertIn("DECISION_EXPIRED", str(ctx_exp.exception))
        self.assertEqual(k.executed_actions_snapshot(), [])


class TestCTO03AntiSybilIdentity(unittest.TestCase):
    """Key-fingerprint anti-Sybil detection and strict principal registry."""

    def test_sybil_key_collusion_blocked_across_distinct_ids(self) -> None:
        k = HardenedSupelaKernel(require_registered_principals=False)
        req = _seed_kernel(k)
        # Distinct string IDs ("actor-alice" vs "issuer-carol") share the SAME key fingerprint!
        k.apply_event(
            Event(
                "reg-sybil-1",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "actor-alice", "key_fingerprint": "fp-shared-key", "role": "actor"},
            )
        )
        k.apply_event(
            Event(
                "reg-sybil-2",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "issuer-carol", "key_fingerprint": "fp-shared-key", "role": "issuer"},
            )
        )
        dec = k.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.DENY)
        self.assertIn("SYBIL_KEY_COLLUSION", dec.reasons)

    def test_strict_principal_registry_and_revocation(self) -> None:
        k = HardenedSupelaKernel(require_registered_principals=True)
        req = _seed_kernel(k, register_distinct_principals=False)
        dec_unreg = k.evaluate_gate(req)
        self.assertEqual(dec_unreg.verdict, Verdict.DENY)
        self.assertIn("PRINCIPAL_UNREGISTERED", dec_unreg.reasons)

        k2 = HardenedSupelaKernel(require_registered_principals=True)
        req2 = _seed_kernel(k2, register_distinct_principals=True)
        self.assertEqual(k2.evaluate_gate(req2).verdict, Verdict.ALLOW)

        # Revoke verifier principal
        k2.apply_event(Event("rev-p", EventKind.REVOKE_PRINCIPAL, {"principal_id": "verifier-bob"}))
        dec_rev = k2.evaluate_gate(req2)
        self.assertEqual(dec_rev.verdict, Verdict.DENY)
        self.assertIn("PRINCIPAL_INACTIVE", dec_rev.reasons)


class TestCTO03PersistenceAndTamper(unittest.TestCase):
    """Durable SQLite persistence across restarts and tamper detection."""

    def test_persistence_across_restart_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "supela_kernel.sqlite3"
            now = [1000.0]

            k1 = HardenedSupelaKernel(storage_path=db_path, clock=lambda: now[0])
            req = _seed_kernel(k1)
            dec = k1.evaluate_gate(req)
            self.assertEqual(k1.execute_action(req, dec), "EXECUTED:req-cto03:deploy")
            k1.close()

            # Reopen: consumed decision cannot be replayed
            k2 = HardenedSupelaKernel(storage_path=db_path, clock=lambda: now[0])
            with self.assertRaises(ExecutionRejectedError) as ctx:
                k2.execute_action(req, dec)
            self.assertIn("DECISION_REPLAYED", str(ctx.exception))

            # Apply Π₀ and reopen: suspension persists durably
            k2.apply_pi0("durable_lockdown")
            hist_len = len(k2.history_snapshot())
            k2.close()

            k3 = HardenedSupelaKernel(storage_path=db_path, clock=lambda: now[0])
            self.assertTrue(k3.suspended)
            self.assertEqual(len(k3.history_snapshot()), hist_len)
            self.assertEqual(k3.evaluate_gate(req).verdict, Verdict.DENY)
            self.assertTrue(k3.verify_trace_chain())
            k3.close()

            # Tamper directly with meta.suspended in SQLite -> PersistenceTamperError on load
            conn = sqlite3.connect(str(db_path))
            conn.execute("UPDATE meta SET v = '0' WHERE k = 'suspended'")
            conn.commit()
            conn.close()

            with self.assertRaises(PersistenceTamperError):
                HardenedSupelaKernel(storage_path=db_path, clock=lambda: now[0])


class TestCTO03SupelaEngineBridge(unittest.TestCase):
    """Real bridge between SupelaEngine (P-3..Reopening) and HardenedSupelaKernel."""

    def test_engine_discredited_sensor_downgrades_gate_while_preserving_O(self) -> None:
        if SupelaEngine is None or SensorDescriptor is None or ChannelReliability is None or ConclusionState is None:
            self.skipTest("Sibling repository supela_windows_boot is not present; SupelaEngine bridge is not executed.")
        engine = SupelaEngine()
        engine.register_sensor(
            SensorDescriptor(
                sensor_id="win_integrity_sensor",
                domain="windows_host",
                available=True,
                reliability=ChannelReliability.CALIBRATED,
                calibration_verified=True,
                coverage_verified=True,
                channel_operational=True,
            )
        )
        raw_obs = engine.ingest_observation(
            sensor_id="win_integrity_sensor",
            payload={"secure_boot": True, "tpm_ready": True},
            provenance="windows:boot:win_integrity_sensor",
            obs_id="obs-boot-1",
        )
        conc = engine.create_conclusion(
            conclusion_id="conc:boot_ok",
            statement="Windows boot integrity verified",
            initial_state=ConclusionState.SUPPORTED,
            reason="Calibrated sensor observation received",
            dependent_sensors=("win_integrity_sensor",),
            evidence_refs=(raw_obs.obs_id,),
        )

        kernel = HardenedSupelaKernel()
        sync1 = sync_epistemic_engine_to_kernel(
            engine,
            kernel,
            verifier_id="verifier-engine-bridge",
            action="start_service",
            resource="svc:supela",
        )
        self.assertEqual(sync1["sources_synced"], 1)
        self.assertEqual(sync1["proofs_submitted"], 1)

        kernel.apply_event(
            Event(
                "auth-grant",
                EventKind.GRANT_AUTHORITY,
                {
                    "authority_id": "auth-svc",
                    "actor_id": "actor-runner",
                    "issuer_id": "issuer-admin",
                    "action": "start_service",
                    "resource": "svc:supela",
                },
            )
        )
        kernel.apply_event(
            Event(
                "perm-grant",
                EventKind.GRANT_PERMISSION,
                {
                    "permission_id": "perm-svc",
                    "actor_id": "actor-runner",
                    "action": "start_service",
                    "resource": "svc:supela",
                },
            )
        )
        req = ActionRequest(
            request_id="req-svc-1",
            actor_id="actor-runner",
            action="start_service",
            resource="svc:supela",
            proof_id=f"proof:{conc.conclusion_id}",
            authority_id="auth-svc",
            permission_id="perm-svc",
        )
        dec1 = kernel.evaluate_gate(req)
        self.assertEqual(dec1.verdict, Verdict.ALLOW)
        self.assertEqual(kernel.execute_action(req, dec1), "EXECUTED:req-svc-1:start_service")

        # Discredit sensor in SupelaEngine -> conclusion drops to UNKNOWN, raw O remains O == O
        engine.revise_sensor_reliability(
            "win_integrity_sensor",
            ChannelReliability.DISCREDITED,
            "Spoofed TPM telemetry detected",
        )
        self.assertEqual(engine.conclusions[conc.conclusion_id].state, ConclusionState.UNKNOWN)
        self.assertTrue(raw_obs.verify_integrity())

        sync2 = sync_epistemic_engine_to_kernel(
            engine,
            kernel,
            verifier_id="verifier-engine-bridge",
            action="start_service",
            resource="svc:supela",
        )
        self.assertEqual(sync2["sources_refuted"], 1)
        self.assertEqual(sync2["proofs_submitted"], 1)

        dec2 = kernel.evaluate_gate(req)
        self.assertEqual(dec2.verdict, Verdict.DENY)
        self.assertIn("PROOF_NOT_VERIFIED", dec2.reasons)
        self.assertIn("PROOF_SOURCE_REFUTED", dec2.reasons)


if __name__ == "__main__":
    unittest.main()
