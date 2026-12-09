"""CTO-07: CAPACITE != PERMISSION, Verifiable Grant Registry, Exact Scope, and Fail-Closed Net Gate."""

from __future__ import annotations

import importlib.util
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from supela_kernel import (
    AuthorityOriginBreach,
    AuthorityVerdict,
    Event,
    EventKind,
    HardenedSupelaKernel,
    PersistenceTamperError,
    Verdict,
)

_PAQUET_SUPELA_DIR = Path(__file__).resolve().parents[2] / "supela_paquet" / "supela"
_PAQUET_PRESENT = _PAQUET_SUPELA_DIR.is_dir()
if _PAQUET_PRESENT and str(_PAQUET_SUPELA_DIR) not in sys.path:
    sys.path.insert(0, str(_PAQUET_SUPELA_DIR))


def _load_paquet_supela():
    spec = importlib.util.spec_from_file_location("supela_paquet_probe", _PAQUET_SUPELA_DIR / "supela.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


if _PAQUET_PRESENT:
    from supela_authority import AuthorityOriginBreach as PaquetBreach, KernelGrantPolicy  # type: ignore  # noqa: E402

    _PAQUET_SUPELA = _load_paquet_supela()
    Q = _PAQUET_SUPELA.EpistemicState
    SupelaNetProbe = _PAQUET_SUPELA.SupelaNetProbe
else:
    PaquetBreach = None  # type: ignore[assignment]
    KernelGrantPolicy = None  # type: ignore[assignment]
    Q = None  # type: ignore[assignment]
    SupelaNetProbe = None  # type: ignore[assignment]


def _seed_grant_principals_and_parent(
    kernel: HardenedSupelaKernel,
    *,
    action: str = "http:GET",
    resource: str = "https://ex.test:443",
) -> None:
    kernel.apply_event(
        Event(
            "reg-root",
            EventKind.REGISTER_PRINCIPAL,
            {
                "principal_id": "human:root",
                "key_fingerprint": "fp-root",
                "role": "steward",
                "attested_by": "steward:org",
            },
        )
    )
    kernel.apply_event(
        Event(
            "reg-issuer",
            EventKind.REGISTER_PRINCIPAL,
            {
                "principal_id": "human:issuer",
                "key_fingerprint": "fp-issuer",
                "role": "steward",
                "attested_by": "human:root",
            },
        )
    )
    kernel.apply_event(
        Event(
            "reg-actor",
            EventKind.REGISTER_PRINCIPAL,
            {
                "principal_id": "actor:probe",
                "key_fingerprint": "fp-actor",
                "role": "netprobe",
                "attested_by": "human:root",
            },
        )
    )
    kernel.apply_event(
        Event(
            "grant-parent",
            EventKind.GRANT_AUTHORITY,
            {
                "authority_id": "auth:net-parent",
                "actor_id": "human:issuer",
                "issuer_id": "human:root",
                "action": action,
                "resource": resource,
            },
        )
    )


class TestCTO07CapabilityPermissionGrants(unittest.TestCase):
    """Verifies CTO-07: verifiable grant origin, exact scope, Pi0/revoke, tamper, and netprobe lock."""

    def test_01_issue_grant_requires_preexisting_parent_authority_zero_invented_grants(self) -> None:
        k = HardenedSupelaKernel(require_registered_principals=True, require_attested_governance=True)
        _seed_grant_principals_and_parent(k)

        # Missing parent authority -> rejected
        with self.assertRaises(ValueError):
            k.apply_event(
                Event(
                    "bad-parent",
                    EventKind.ISSUE_GRANT,
                    {
                        "grant_id": "G-MISSING-PARENT",
                        "issuer_id": "human:issuer",
                        "beneficiary_id": "actor:probe",
                        "action": "http:GET",
                        "scheme": "https",
                        "host": "ex.test",
                        "port": 443,
                        "parent_authority_id": "auth:does-not-exist",
                        "provenance": "ratified:jef",
                    },
                )
            )

        # Parent authority on different scope -> rejected
        with self.assertRaises(ValueError):
            k.apply_event(
                Event(
                    "wrong-scope-parent",
                    EventKind.ISSUE_GRANT,
                    {
                        "grant_id": "G-WRONG-SCOPE",
                        "issuer_id": "human:issuer",
                        "beneficiary_id": "actor:probe",
                        "action": "http:POST",
                        "scheme": "https",
                        "host": "ex.test",
                        "port": 443,
                        "parent_authority_id": "auth:net-parent",
                        "provenance": "ratified:jef",
                    },
                )
            )

        # Valid parent authority -> signed grant issued
        delta = k.apply_event(
            Event(
                "ok-grant",
                EventKind.ISSUE_GRANT,
                {
                    "grant_id": "G-001",
                    "issuer_id": "human:issuer",
                    "beneficiary_id": "actor:probe",
                    "action": "http:GET",
                    "scheme": "https",
                    "host": "ex.test",
                    "port": 443,
                    "parent_authority_id": "auth:net-parent",
                    "provenance": "ratified:jef",
                },
            )
        )
        self.assertIn("Grant", delta.changed_fields)
        dec = k.authorize_network_call(actor_id="actor:probe", method="GET", url="https://ex.test/data")
        self.assertEqual(dec.verdict, AuthorityVerdict.ALLOW)
        self.assertEqual(dec.source_ref, "G-001")
        self.assertTrue(dec.verified_origin)

    def test_02_ai_issuer_and_self_grant_and_sybil_rejected(self) -> None:
        k = HardenedSupelaKernel()
        k.apply_event(
            Event("reg-ai", EventKind.REGISTER_PRINCIPAL, {"principal_id": "ai:boss", "key_fingerprint": "fp-ai", "role": "ai"})
        )
        k.apply_event(
            Event(
                "reg-h",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "human:a", "key_fingerprint": "fp-same", "role": "steward"},
            )
        )
        k.apply_event(
            Event(
                "reg-b",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "actor:b", "key_fingerprint": "fp-same", "role": "probe"},
            )
        )
        k.apply_event(
            Event(
                "auth-h",
                EventKind.GRANT_AUTHORITY,
                {
                    "authority_id": "auth:h",
                    "actor_id": "human:a",
                    "issuer_id": "human:root",
                    "action": "http:GET",
                    "resource": "https://ex.test:443",
                },
            )
        )

        # AI issuer rejected
        with self.assertRaises(ValueError):
            k.apply_event(
                Event(
                    "g-ai",
                    EventKind.ISSUE_GRANT,
                    {
                        "grant_id": "G-AI",
                        "issuer_id": "ai:boss",
                        "beneficiary_id": "actor:b",
                        "action": "http:GET",
                        "scheme": "https",
                        "host": "ex.test",
                        "port": 443,
                        "parent_authority_id": "auth:h",
                        "provenance": "prov",
                    },
                )
            )

        # Self-grant rejected
        with self.assertRaises(ValueError):
            k.apply_event(
                Event(
                    "g-self",
                    EventKind.ISSUE_GRANT,
                    {
                        "grant_id": "G-SELF",
                        "issuer_id": "human:a",
                        "beneficiary_id": "human:a",
                        "action": "http:GET",
                        "scheme": "https",
                        "host": "ex.test",
                        "port": 443,
                        "parent_authority_id": "auth:h",
                        "provenance": "prov",
                    },
                )
            )

        # Sybil key collision between issuer and beneficiary rejected
        with self.assertRaises(ValueError):
            k.apply_event(
                Event(
                    "g-sybil",
                    EventKind.ISSUE_GRANT,
                    {
                        "grant_id": "G-SYBIL",
                        "issuer_id": "human:a",
                        "beneficiary_id": "actor:b",
                        "action": "http:GET",
                        "scheme": "https",
                        "host": "ex.test",
                        "port": 443,
                        "parent_authority_id": "auth:h",
                        "provenance": "prov",
                    },
                )
            )

    def test_03_exact_scope_method_scheme_host_port_enforced(self) -> None:
        k = HardenedSupelaKernel(require_registered_principals=True, require_attested_governance=True)
        _seed_grant_principals_and_parent(k)
        k.apply_event(
            Event(
                "g-1",
                EventKind.ISSUE_GRANT,
                {
                    "grant_id": "G-EX",
                    "issuer_id": "human:issuer",
                    "beneficiary_id": "actor:probe",
                    "action": "http:GET",
                    "scheme": "https",
                    "host": "ex.test",
                    "port": 443,
                    "parent_authority_id": "auth:net-parent",
                    "provenance": "ratified:jef",
                },
            )
        )
        self.assertEqual(
            k.authorize_network_call(actor_id="actor:probe", method="GET", url="https://ex.test/path?x=1").verdict,
            AuthorityVerdict.ALLOW,
        )
        for bad_method, bad_url, bad_actor in (
            ("POST", "https://ex.test/path", "actor:probe"),
            ("GET", "https://sub.ex.test/path", "actor:probe"),
            ("GET", "https://ex.test:8443/path", "actor:probe"),
            ("GET", "http://ex.test/path", "actor:probe"),
            ("GET", "https://ex.test/path", "other:actor"),
            ("GET", "ftp://ex.test/path", "actor:probe"),
        ):
            dec = k.authorize_network_call(actor_id=bad_actor, method=bad_method, url=bad_url)
            self.assertEqual(dec.verdict, AuthorityVerdict.DENY)
            self.assertFalse(dec.verified_origin)

    def test_04_grant_ttl_and_clock_rollback_and_revocation(self) -> None:
        now = [100.0]
        k = HardenedSupelaKernel(clock=lambda: now[0])
        _seed_grant_principals_and_parent(k)
        k.apply_event(
            Event(
                "g-ttl",
                EventKind.ISSUE_GRANT,
                {
                    "grant_id": "G-TTL",
                    "issuer_id": "human:issuer",
                    "beneficiary_id": "actor:probe",
                    "action": "http:GET",
                    "scheme": "https",
                    "host": "ex.test",
                    "port": 443,
                    "parent_authority_id": "auth:net-parent",
                    "provenance": "ratified:jef",
                    "expires_at": 150.0,
                },
            )
        )
        self.assertEqual(
            k.authorize_network_call(actor_id="actor:probe", method="GET", url="https://ex.test/", grant_id="G-TTL").verdict,
            AuthorityVerdict.ALLOW,
        )

        # Clock rollback before issued_at -> DENY
        now[0] = 90.0
        dec_rb = k.authorize_network_call(actor_id="actor:probe", method="GET", url="https://ex.test/", grant_id="G-TTL")
        self.assertEqual(dec_rb.verdict, AuthorityVerdict.DENY)
        self.assertIn("CLOCK_ROLLBACK_ANOMALY", dec_rb.reason)

        # Expired -> DENY
        now[0] = 151.0
        dec_exp = k.authorize_network_call(actor_id="actor:probe", method="GET", url="https://ex.test/", grant_id="G-TTL")
        self.assertEqual(dec_exp.verdict, AuthorityVerdict.DENY)
        self.assertIn("GRANT_EXPIRED", dec_exp.reason)

        # Revocation -> DENY even within time window
        now[0] = 110.0
        k.apply_event(Event("rev", EventKind.REVOKE_GRANT, {"grant_id": "G-TTL"}))
        dec_rev = k.authorize_network_call(actor_id="actor:probe", method="GET", url="https://ex.test/", grant_id="G-TTL")
        self.assertEqual(dec_rev.verdict, AuthorityVerdict.DENY)
        self.assertIn("GRANT_REVOKED", dec_rev.reason)

    def test_05_pi0_blocks_grants_and_keeps_them_dead_after_lift(self) -> None:
        k = HardenedSupelaKernel()
        _seed_grant_principals_and_parent(k)
        k.apply_event(
            Event(
                "g-1",
                EventKind.ISSUE_GRANT,
                {
                    "grant_id": "G-PI0",
                    "issuer_id": "human:issuer",
                    "beneficiary_id": "actor:probe",
                    "action": "http:GET",
                    "scheme": "https",
                    "host": "ex.test",
                    "port": 443,
                    "parent_authority_id": "auth:net-parent",
                    "provenance": "ratified:jef",
                },
            )
        )
        delta_pi0 = k.apply_pi0("net_lockdown")
        self.assertEqual(set(delta_pi0.changed_fields), {"Autorite", "Action", "Suspension"})
        dec_pi0 = k.authorize_network_call(actor_id="actor:probe", method="GET", url="https://ex.test/")
        self.assertEqual(dec_pi0.verdict, AuthorityVerdict.DENY)
        self.assertEqual(dec_pi0.reason, "PI0_SUSPENDED")

        with self.assertRaises(ValueError):
            k.apply_event(
                Event(
                    "g-under-pi0",
                    EventKind.ISSUE_GRANT,
                    {
                        "grant_id": "G-PI0-2",
                        "issuer_id": "human:issuer",
                        "beneficiary_id": "actor:probe",
                        "action": "http:GET",
                        "scheme": "https",
                        "host": "ex.test",
                        "port": 443,
                        "parent_authority_id": "auth:net-parent",
                        "provenance": "ratified:jef",
                    },
                )
            )

        # Governed LIFT_PI0 lifts suspension, but pre-Pi0 parent authority remains inactive -> grant stays DENY
        k.apply_event(Event("src-l", EventKind.REGISTER_SOURCE, {"source_id": "src-l", "origin": "op", "status": "ACTIVE"}))
        k.apply_event(
            Event(
                "prf-l",
                EventKind.SUBMIT_PROOF,
                {
                    "proof_id": "prf-l",
                    "source_id": "src-l",
                    "verifier_id": "verifier-z",
                    "action": "lift_pi0",
                    "resource": "kernel:pi0",
                    "verified": True,
                },
            )
        )
        k.apply_event(
            Event(
                "auth-l",
                EventKind.GRANT_AUTHORITY,
                {
                    "authority_id": "auth-l",
                    "actor_id": "actor-l",
                    "issuer_id": "issuer-l",
                    "action": "lift_pi0",
                    "resource": "kernel:pi0",
                },
            )
        )
        k.apply_event(Event("lift", EventKind.LIFT_PI0, {"authority_id": "auth-l", "proof_id": "prf-l"}))
        dec_after_lift = k.authorize_network_call(
            actor_id="actor:probe", method="GET", url="https://ex.test/", grant_id="G-PI0"
        )
        self.assertEqual(dec_after_lift.verdict, AuthorityVerdict.DENY)
        self.assertIn("AUTHORITY_INACTIVE", dec_after_lift.reason)

    def test_06_reflexive_rule_capability_not_permission_fails_closed(self) -> None:
        k = HardenedSupelaKernel()
        _seed_grant_principals_and_parent(k)
        k.apply_event(
            Event(
                "g-1",
                EventKind.ISSUE_GRANT,
                {
                    "grant_id": "G-RFL",
                    "issuer_id": "human:issuer",
                    "beneficiary_id": "actor:probe",
                    "action": "http:GET",
                    "scheme": "https",
                    "host": "ex.test",
                    "port": 443,
                    "parent_authority_id": "auth:net-parent",
                    "provenance": "ratified:jef",
                },
            )
        )
        k.apply_event(
            Event("susp-cap", EventKind.SUSPEND_RULE, {"rule_id": "rule:capability_not_permission", "reason": "meta"})
        )
        dec = k.authorize_network_call(actor_id="actor:probe", method="GET", url="https://ex.test/")
        self.assertEqual(dec.verdict, AuthorityVerdict.DENY)
        self.assertIn("REQUIRED_RULE_SUSPENDED:rule:capability_not_permission", dec.reason)

    def test_07_sqlite_persistence_and_tamper_detection_for_grants(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "kernel_cto07.db"
            k1 = HardenedSupelaKernel(storage_path=db_path, require_registered_principals=True, require_attested_governance=True)
            _seed_grant_principals_and_parent(k1)
            k1.apply_event(
                Event(
                    "g-1",
                    EventKind.ISSUE_GRANT,
                    {
                        "grant_id": "G-PERSIST",
                        "issuer_id": "human:issuer",
                        "beneficiary_id": "actor:probe",
                        "action": "http:GET",
                        "scheme": "https",
                        "host": "ex.test",
                        "port": 443,
                        "parent_authority_id": "auth:net-parent",
                        "provenance": "ratified:jef",
                    },
                )
            )
            expected_hash = k1.state_hash()
            k1.close()

            k2 = HardenedSupelaKernel(storage_path=db_path, require_registered_principals=True, require_attested_governance=True)
            self.assertEqual(k2.state_hash(), expected_hash)
            self.assertEqual(
                k2.authorize_network_call(actor_id="actor:probe", method="GET", url="https://ex.test/").verdict,
                AuthorityVerdict.ALLOW,
            )
            self.assertTrue(k2.verify_trace_chain())
            k2.close()

            # Tamper directly with grants in SQLite -> PersistenceTamperError
            conn = sqlite3.connect(str(db_path))
            try:
                raw_json = conn.execute("SELECT payload_json FROM snapshot WHERE id = 1").fetchone()[0]
                payload = json.loads(raw_json)
                payload["grants"]["G-PERSIST"]["host"] = "evil.test"
                conn.execute(
                    "UPDATE snapshot SET payload_json = ? WHERE id = 1",
                    (json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")),),
                )
                conn.commit()
            finally:
                conn.close()

            with self.assertRaises(PersistenceTamperError):
                HardenedSupelaKernel(storage_path=db_path, require_registered_principals=True, require_attested_governance=True)

    def test_08_supela_netprobe_with_kernel_grant_policy_blocks_ouvrir_on_denial(self) -> None:
        if SupelaNetProbe is None or KernelGrantPolicy is None or PaquetBreach is None or Q is None:
            self.skipTest("Sibling repository supela_paquet is not present; net probe bridge is not executed.")
        k = HardenedSupelaKernel(require_registered_principals=True, require_attested_governance=True)
        _seed_grant_principals_and_parent(k)
        k.apply_event(
            Event(
                "g-1",
                EventKind.ISSUE_GRANT,
                {
                    "grant_id": "G-PROBE",
                    "issuer_id": "human:issuer",
                    "beneficiary_id": "actor:probe",
                    "action": "http:GET",
                    "scheme": "https",
                    "host": "ex.test",
                    "port": 443,
                    "parent_authority_id": "auth:net-parent",
                    "provenance": "ratified:jef",
                },
            )
        )

        class _Resp:
            status = 200
            def read(self, n=-1): return b"ok"
            def getheaders(self): return []
            def __enter__(self): return self
            def __exit__(self, *a): return False

        probe_ok = SupelaNetProbe(policy=KernelGrantPolicy(k), actor="actor:probe")
        probe_ok.ouvrir = mock.Mock(return_value=_Resp())
        q, rec = probe_ok.execute("https://ex.test/api")
        self.assertEqual((q, rec["status"]), (Q.ETABLI, 200))
        probe_ok.ouvrir.assert_called_once()

        probe_bad = SupelaNetProbe(policy=KernelGrantPolicy(k), actor="actor:probe")
        probe_bad.ouvrir = mock.Mock(return_value=_Resp())
        with self.assertRaises(PaquetBreach):
            probe_bad.execute("https://sub.ex.test/api")
        probe_bad.ouvrir.assert_not_called()

    def test_09_authority_origin_breach_exception_carries_decision(self) -> None:
        k = HardenedSupelaKernel()
        dec = k.authorize_network_call(actor_id="actor:none", method="GET", url="https://ex.test/")
        breach = AuthorityOriginBreach("blocked", decision=dec, reason=dec.reason)
        self.assertIsInstance(breach, PermissionError)
        self.assertEqual(breach.decision.verdict, AuthorityVerdict.DENY)
        self.assertEqual(breach.reason, "NO_VERIFIED_GRANT")

    def test_10_revoking_issuer_principal_invalidates_issued_grants_fail_closed(self) -> None:
        k = HardenedSupelaKernel(require_registered_principals=True, require_attested_governance=True)
        _seed_grant_principals_and_parent(k)
        k.apply_event(
            Event(
                "g-1",
                EventKind.ISSUE_GRANT,
                {
                    "grant_id": "G-REV-ISSUER",
                    "issuer_id": "human:issuer",
                    "beneficiary_id": "actor:probe",
                    "action": "http:GET",
                    "scheme": "https",
                    "host": "ex.test",
                    "port": 443,
                    "parent_authority_id": "auth:net-parent",
                    "provenance": "ratified:jef",
                },
            )
        )
        self.assertEqual(
            k.authorize_network_call(actor_id="actor:probe", method="GET", url="https://ex.test/").verdict,
            AuthorityVerdict.ALLOW,
        )
        k.apply_event(Event("rev-iss", EventKind.REVOKE_PRINCIPAL, {"principal_id": "human:issuer"}))
        dec = k.authorize_network_call(actor_id="actor:probe", method="GET", url="https://ex.test/")
        self.assertEqual(dec.verdict, AuthorityVerdict.DENY)
        self.assertIn("GOVERNANCE_PRINCIPAL_INACTIVE:AUTHORITY_ISSUER", dec.reason)


if __name__ == "__main__":
    unittest.main()
