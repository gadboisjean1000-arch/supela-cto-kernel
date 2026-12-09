"""CTO-06: AI Governance Boundary, Anti-Spoofing Attestation, Anti-Laundering, and P-3 Collusion Signals."""

from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

from supela_kernel import (
    ActionRequest,
    AIStance,
    Event,
    EventKind,
    HardenedSupelaKernel,
    PersistenceTamperError,
    SourceStatus,
    Verdict,
    sync_collusion_signals_to_engine,
)

_WINDOWS_BOOT_DIR = Path(__file__).resolve().parents[2] / "supela_windows_boot"
_SIBLING_BOOT_PRESENT = _WINDOWS_BOOT_DIR.is_dir()
if _SIBLING_BOOT_PRESENT and str(_WINDOWS_BOOT_DIR) not in sys.path:
    sys.path.insert(0, str(_WINDOWS_BOOT_DIR))

if _SIBLING_BOOT_PRESENT:
    from supela.engine import SupelaEngine  # type: ignore  # noqa: E402
else:
    SupelaEngine = None  # type: ignore[assignment]


def _seed_attested_human_context(
    kernel: HardenedSupelaKernel,
    *,
    action: str = "deploy",
    resource: str = "prod:cluster",
) -> ActionRequest:
    kernel.apply_event(
        Event(
            "reg-root-att",
            EventKind.REGISTER_PRINCIPAL,
            {"principal_id": "human:attester", "key_fingerprint": "fp-att", "role": "human_steward"},
        )
    )
    for pid, fp, role in (
        ("actor-alice", "fp-alice", "operator"),
        ("issuer-carol", "fp-carol", "steward"),
        ("verifier-bob", "fp-bob", "auditor"),
    ):
        kernel.apply_event(
            Event(
                f"reg-{pid}",
                EventKind.REGISTER_PRINCIPAL,
                {
                    "principal_id": pid,
                    "key_fingerprint": fp,
                    "role": role,
                    "attested_by": "human:attester",
                },
            )
        )
    kernel.apply_event(
        Event(
            "src-1",
            EventKind.REGISTER_SOURCE,
            {"source_id": "src-1", "origin": "lab", "status": SourceStatus.ACTIVE.value},
        )
    )
    kernel.apply_event(
        Event(
            "prf-1",
            EventKind.SUBMIT_PROOF,
            {
                "proof_id": "proof-1",
                "source_id": "src-1",
                "verifier_id": "verifier-bob",
                "action": action,
                "resource": resource,
                "verified": True,
            },
        )
    )
    kernel.apply_event(
        Event(
            "auth-1",
            EventKind.GRANT_AUTHORITY,
            {
                "authority_id": "auth-1",
                "actor_id": "actor-alice",
                "issuer_id": "issuer-carol",
                "action": action,
                "resource": resource,
            },
        )
    )
    kernel.apply_event(
        Event(
            "perm-1",
            EventKind.GRANT_PERMISSION,
            {
                "permission_id": "perm-1",
                "actor_id": "actor-alice",
                "action": action,
                "resource": resource,
            },
        )
    )
    return ActionRequest(
        request_id="req-cto06",
        actor_id="actor-alice",
        action=action,
        resource=resource,
        proof_id="proof-1",
        authority_id="auth-1",
        permission_id="perm-1",
    )


class TestCTO06AIGovernanceBoundary(unittest.TestCase):
    """Verifies hard AI exclusion, anti-laundering, strict attestation, and honest P-3 collusion signals."""

    def test_01_ai_forbidden_as_authority_issuer_and_delegation_issuer(self) -> None:
        k = HardenedSupelaKernel()
        k.apply_event(
            Event(
                "reg-ai",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "ai:issuer", "key_fingerprint": "fp-ai-1", "role": "ai"},
            )
        )
        with self.assertRaises(ValueError) as ctx_grant:
            k.apply_event(
                Event(
                    "auth-ai",
                    EventKind.GRANT_AUTHORITY,
                    {
                        "authority_id": "auth-bad",
                        "actor_id": "actor-alice",
                        "issuer_id": "ai:issuer",
                        "action": "read",
                        "resource": "doc:1",
                    },
                )
            )
        self.assertIn("AI_FORBIDDEN_AS_AUTHORITY_ISSUER", str(ctx_grant.exception))

        k.apply_event(
            Event(
                "auth-root",
                EventKind.GRANT_AUTHORITY,
                {
                    "authority_id": "auth-root",
                    "actor_id": "actor-alice",
                    "issuer_id": "human:carol",
                    "action": "read",
                    "resource": "doc:1",
                },
            )
        )
        with self.assertRaises(ValueError) as ctx_del:
            k.apply_event(
                Event(
                    "del-ai",
                    EventKind.DELEGATE_AUTHORITY,
                    {
                        "authority_id": "auth-del-bad",
                        "parent_authority_id": "auth-root",
                        "actor_id": "actor-dave",
                        "issuer_id": "ai:issuer",
                        "action": "read",
                        "resource": "doc:1",
                    },
                )
            )
        self.assertIn("AI_FORBIDDEN_AS_AUTHORITY_ISSUER", str(ctx_del.exception))

    def test_02_ai_forbidden_as_proof_verifier_and_proposition_promoter(self) -> None:
        k = HardenedSupelaKernel()
        k.apply_event(
            Event(
                "reg-ai",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "ai:verifier", "key_fingerprint": "fp-ai-v", "role": "AI"},
            )
        )
        k.apply_event(
            Event(
                "src-1",
                EventKind.REGISTER_SOURCE,
                {"source_id": "src-1", "origin": "lab", "status": SourceStatus.ACTIVE.value},
            )
        )
        with self.assertRaises(ValueError) as ctx_prf:
            k.apply_event(
                Event(
                    "prf-ai",
                    EventKind.SUBMIT_PROOF,
                    {
                        "proof_id": "p-ai",
                        "source_id": "src-1",
                        "verifier_id": "ai:verifier",
                        "action": "publish",
                        "resource": "cosmos:canon",
                        "verified": True,
                    },
                )
            )
        self.assertIn("AI_FORBIDDEN_AS_PROOF_VERIFIER", str(ctx_prf.exception))

        # Even if a proof existed before AI registration, PROMOTE_PROPOSITION rejects AI verifier
        k.apply_event(
            Event(
                "prf-pre",
                EventKind.SUBMIT_PROOF,
                {
                    "proof_id": "p-pre",
                    "source_id": "src-1",
                    "verifier_id": "masked-verifier",
                    "action": "publish",
                    "resource": "cosmos:canon",
                    "verified": True,
                },
            )
        )
        k.apply_event(
            Event(
                "rec-prop",
                EventKind.RECORD_PROPOSITION,
                {
                    "proposition_id": "prop-1",
                    "statement": "Claim",
                    "status": "HYPOTHETICAL",
                    "provenance": ["user:jef"],
                    "origin_ids": ["user:jef"],
                },
            )
        )
        k.apply_event(
            Event(
                "reveal-ai",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "masked-verifier", "key_fingerprint": "fp-masked", "role": "ai"},
            )
        )
        with self.assertRaises(ValueError) as ctx_prom:
            k.apply_event(
                Event(
                    "prom-ai",
                    EventKind.PROMOTE_PROPOSITION,
                    {"proposition_id": "prop-1", "proof_id": "p-pre"},
                )
            )
        self.assertIn("AI_FORBIDDEN_AS_PROOF_VERIFIER", str(ctx_prom.exception))

    def test_03_ai_forbidden_from_lifting_pi0(self) -> None:
        k = HardenedSupelaKernel()
        k.apply_event(
            Event(
                "src-1",
                EventKind.REGISTER_SOURCE,
                {"source_id": "src-1", "origin": "lab", "status": SourceStatus.ACTIVE.value},
            )
        )
        k.apply_event(
            Event(
                "prf-lift",
                EventKind.SUBMIT_PROOF,
                {
                    "proof_id": "proof-lift",
                    "source_id": "src-1",
                    "verifier_id": "verifier-bob",
                    "action": "lift_pi0",
                    "resource": "kernel:pi0",
                    "verified": True,
                },
            )
        )
        k.apply_event(
            Event(
                "reg-ai",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "ai:lifter", "key_fingerprint": "fp-ai-lift", "role": "ai"},
            )
        )
        k.apply_event(
            Event(
                "auth-lift",
                EventKind.GRANT_AUTHORITY,
                {
                    "authority_id": "auth-lift",
                    "actor_id": "ai:lifter",
                    "issuer_id": "issuer-carol",
                    "action": "lift_pi0",
                    "resource": "kernel:pi0",
                },
            )
        )
        k.apply_pi0("emergency")
        # Re-grant fresh post-Pi0 lift authority with AI actor_id
        k.apply_event(
            Event(
                "auth-lift-2",
                EventKind.GRANT_AUTHORITY,
                {
                    "authority_id": "auth-lift-2",
                    "actor_id": "ai:lifter",
                    "issuer_id": "issuer-carol",
                    "action": "lift_pi0",
                    "resource": "kernel:pi0",
                },
            )
        )
        with self.assertRaises(ValueError) as ctx_lift:
            k.apply_event(
                Event(
                    "lift-fail",
                    EventKind.LIFT_PI0,
                    {"authority_id": "auth-lift-2", "proof_id": "proof-lift"},
                )
            )
        self.assertIn("AI_FORBIDDEN_AS_PI0_LIFTER", str(ctx_lift.exception))
        self.assertTrue(k.suspended)

    def test_04_anti_laundering_blocks_ai_id_and_ai_key_reregistration_as_human(self) -> None:
        k = HardenedSupelaKernel()
        k.apply_event(
            Event(
                "reg-ai",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "ai:agent-1", "key_fingerprint": "fp-ai-key", "role": "ai"},
            )
        )
        with self.assertRaises(ValueError) as ctx_id:
            k.apply_event(
                Event(
                    "launder-id",
                    EventKind.REGISTER_PRINCIPAL,
                    {"principal_id": "ai:agent-1", "key_fingerprint": "fp-new", "role": "human"},
                )
            )
        self.assertIn("AI_ROLE_LAUNDERING_FORBIDDEN", str(ctx_id.exception))

        with self.assertRaises(ValueError) as ctx_key:
            k.apply_event(
                Event(
                    "launder-key",
                    EventKind.REGISTER_PRINCIPAL,
                    {"principal_id": "human:alias", "key_fingerprint": "fp-ai-key", "role": "human"},
                )
            )
        self.assertIn("AI_ROLE_LAUNDERING_FORBIDDEN", str(ctx_key.exception))

    def test_05_defense_in_depth_gate_denies_retroactively_tainted_ai_issuer_or_verifier(self) -> None:
        k = HardenedSupelaKernel()
        k.apply_event(
            Event(
                "src-1",
                EventKind.REGISTER_SOURCE,
                {"source_id": "src-1", "origin": "lab", "status": SourceStatus.ACTIVE.value},
            )
        )
        k.apply_event(
            Event(
                "prf-1",
                EventKind.SUBMIT_PROOF,
                {
                    "proof_id": "proof-1",
                    "source_id": "src-1",
                    "verifier_id": "verifier-bob",
                    "action": "read",
                    "resource": "doc:1",
                    "verified": True,
                },
            )
        )
        k.apply_event(
            Event(
                "auth-1",
                EventKind.GRANT_AUTHORITY,
                {
                    "authority_id": "auth-1",
                    "actor_id": "actor-alice",
                    "issuer_id": "issuer-carol",
                    "action": "read",
                    "resource": "doc:1",
                },
            )
        )
        k.apply_event(
            Event(
                "perm-1",
                EventKind.GRANT_PERMISSION,
                {
                    "permission_id": "perm-1",
                    "actor_id": "actor-alice",
                    "action": "read",
                    "resource": "doc:1",
                },
            )
        )
        req = ActionRequest(
            request_id="req-retro",
            actor_id="actor-alice",
            action="read",
            resource="doc:1",
            proof_id="proof-1",
            authority_id="auth-1",
            permission_id="perm-1",
        )
        self.assertEqual(k.evaluate_gate(req).verdict, Verdict.ALLOW)

        # Retroactively register issuer-carol as AI -> Gate fails closed
        k.apply_event(
            Event(
                "taint-carol",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "issuer-carol", "key_fingerprint": "fp-carol-ai", "role": "ai"},
            )
        )
        dec = k.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.DENY)
        self.assertIn("AI_FORBIDDEN_AS_AUTHORITY_ISSUER", dec.reasons)

    def test_06_strict_attested_governance_blocks_omitting_ai_role_and_self_attestation(self) -> None:
        k = HardenedSupelaKernel(require_attested_governance=True)
        k.apply_event(
            Event(
                "src-1",
                EventKind.REGISTER_SOURCE,
                {"source_id": "src-1", "origin": "lab", "status": SourceStatus.ACTIVE.value},
            )
        )

        # Unregistered verifier omitting role="ai" is rejected immediately
        with self.assertRaises(ValueError) as ctx_unreg:
            k.apply_event(
                Event(
                    "prf-unreg",
                    EventKind.SUBMIT_PROOF,
                    {
                        "proof_id": "p-1",
                        "source_id": "src-1",
                        "verifier_id": "stealth-ai",
                        "action": "deploy",
                        "resource": "prod",
                        "verified": True,
                    },
                )
            )
        self.assertIn("GOVERNANCE_PRINCIPAL_UNREGISTERED:PROOF_VERIFIER", str(ctx_unreg.exception))

        # Registered principal omitting role="ai" AND omitting attested_by is STILL rejected
        k.apply_event(
            Event(
                "reg-stealth",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "stealth-ai", "key_fingerprint": "fp-stealth", "role": "generic"},
            )
        )
        with self.assertRaises(ValueError) as ctx_unatt:
            k.apply_event(
                Event(
                    "auth-unatt",
                    EventKind.GRANT_AUTHORITY,
                    {
                        "authority_id": "a-1",
                        "actor_id": "actor-alice",
                        "issuer_id": "stealth-ai",
                        "action": "deploy",
                        "resource": "prod",
                    },
                )
            )
        self.assertIn("UNATTESTED_GOVERNANCE_PRINCIPAL:AUTHORITY_ISSUER", str(ctx_unatt.exception))

        # Self-attestation is rejected at registration
        with self.assertRaises(ValueError) as ctx_self:
            k.apply_event(
                Event(
                    "reg-self-att",
                    EventKind.REGISTER_PRINCIPAL,
                    {
                        "principal_id": "stealth-2",
                        "key_fingerprint": "fp-s2",
                        "role": "human",
                        "attested_by": "stealth-2",
                    },
                )
            )
        self.assertIn("SELF_ATTESTATION_FORBIDDEN", str(ctx_self.exception))

    def test_07_strict_attested_governance_allows_externally_attested_human_chain_and_blocks_ai_attester(self) -> None:
        k = HardenedSupelaKernel(require_attested_governance=True)
        k.apply_event(
            Event(
                "reg-ai-att",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "ai:attester", "key_fingerprint": "fp-ai-att", "role": "ai"},
            )
        )
        with self.assertRaises(ValueError) as ctx_ai_att:
            k.apply_event(
                Event(
                    "reg-bad-att",
                    EventKind.REGISTER_PRINCIPAL,
                    {
                        "principal_id": "human:fake",
                        "key_fingerprint": "fp-fake",
                        "role": "human",
                        "attested_by": "ai:attester",
                    },
                )
            )
        self.assertIn("AI_ATTESTATION_FORBIDDEN", str(ctx_ai_att.exception))

        req = _seed_attested_human_context(k)
        dec = k.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.ALLOW)
        self.assertEqual(k.execute_action(req, dec), "EXECUTED:req-cto06:deploy")

    def test_08_inter_ai_collusion_signals_and_honest_unattested_independence(self) -> None:
        now_box = [1000.0]
        k = HardenedSupelaKernel(clock=lambda: now_box[0])
        k.apply_event(
            Event(
                "reg-src",
                EventKind.REGISTER_SOURCE,
                {"source_id": "src-1", "origin": "feed", "status": SourceStatus.ACTIVE.value},
            )
        )
        k.apply_event(
            Event(
                "reg-ai-1",
                EventKind.REGISTER_PRINCIPAL,
                {
                    "principal_id": "ai:alpha",
                    "key_fingerprint": "fp-ai-alpha",
                    "role": "ai",
                    "provider_id": "ProviderX",
                    "model_family": "ModelF",
                },
            )
        )
        k.apply_event(
            Event(
                "reg-ai-2",
                EventKind.REGISTER_PRINCIPAL,
                {
                    "principal_id": "ai:beta",
                    "key_fingerprint": "fp-ai-beta",
                    "role": "ai",
                    "provider_id": "ProviderX",
                    "model_family": "ModelF",
                },
            )
        )
        k.apply_event(
            Event(
                "reg-rel-ai",
                EventKind.REGISTER_RELATION,
                {"relation_id": "rel:ai-pair", "entity_a": "ai:alpha", "entity_b": "ai:beta"},
            )
        )
        cond = {"prompt_id": "p-1"}
        k.apply_event(
            Event(
                "test-rel-ai",
                EventKind.TEST_RELATIONAL_EMERGENCE,
                {
                    "relation_id": "rel:ai-pair",
                    "conditions_a": cond,
                    "conditions_b": cond,
                    "conditions_relation": cond,
                    "possibilities_a": ["out:1"],
                    "possibilities_b": ["out:1"],
                    "possibilities_relation": ["out:1", "out:emergent"],
                },
            )
        )

        # AI-AI relation MUST NEVER claim independence_attested=True
        rel = k.state_snapshot()["relations"]["rel:ai-pair"]
        self.assertFalse(rel["independence_attested"])

        # Synchronized AI opinion burst within <= 5s
        k.apply_event(
            Event(
                "op-1",
                EventKind.RECORD_AI_OPINION,
                {"ai_id": "ai:alpha", "stance": AIStance.SUPPORT.value, "source_id": "src-1"},
            )
        )
        now_box[0] = 1002.0
        k.apply_event(
            Event(
                "op-2",
                EventKind.RECORD_AI_OPINION,
                {"ai_id": "ai:beta", "stance": AIStance.SUPPORT.value, "source_id": "src-1"},
            )
        )

        kinds = {s.kind for s in k.collusion_signals_snapshot()}
        self.assertIn("SAME_PROVIDER_DECLARED", kinds)
        self.assertIn("SAME_MODEL_FAMILY_DECLARED", kinds)
        self.assertIn("IDENTICAL_POSSIBILITY_SPACE", kinds)
        self.assertIn("SYNCHRONIZED_AI_OPINION_BURST", kinds)
        for sig in k.collusion_signals_snapshot():
            self.assertEqual(sig.note, "SIGNAL_ONLY_NOT_INDEPENDENCE_PROOF")

        # Contrast: two externally attested non-AI principals -> independence_attested=True
        k.apply_event(
            Event(
                "reg-h1",
                EventKind.REGISTER_PRINCIPAL,
                {
                    "principal_id": "human:1",
                    "key_fingerprint": "fp-h1",
                    "role": "researcher",
                    "attested_by": "steward:org",
                },
            )
        )
        k.apply_event(
            Event(
                "reg-h2",
                EventKind.REGISTER_PRINCIPAL,
                {
                    "principal_id": "human:2",
                    "key_fingerprint": "fp-h2",
                    "role": "researcher",
                    "attested_by": "steward:org",
                },
            )
        )
        k.apply_event(
            Event(
                "reg-rel-hh",
                EventKind.REGISTER_RELATION,
                {"relation_id": "rel:hh", "entity_a": "human:1", "entity_b": "human:2"},
            )
        )
        self.assertTrue(k.state_snapshot()["relations"]["rel:hh"]["independence_attested"])

    def test_09_reflexive_ai_governance_rule_and_sqlite_persistence_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "kernel_cto06.db"
            k1 = HardenedSupelaKernel(storage_path=db_path, require_attested_governance=True)
            req = _seed_attested_human_context(k1)
            k1.apply_event(
                Event(
                    "reg-ai-1",
                    EventKind.REGISTER_PRINCIPAL,
                    {
                        "principal_id": "ai:1",
                        "key_fingerprint": "fp-ai-1",
                        "role": "ai",
                        "provider_id": "Prov",
                    },
                )
            )
            k1.apply_event(
                Event(
                    "reg-ai-2",
                    EventKind.REGISTER_PRINCIPAL,
                    {
                        "principal_id": "ai:2",
                        "key_fingerprint": "fp-ai-2",
                        "role": "ai",
                        "provider_id": "Prov",
                    },
                )
            )
            k1.apply_event(
                Event(
                    "rel-ai",
                    EventKind.REGISTER_RELATION,
                    {"relation_id": "rel:ai", "entity_a": "ai:1", "entity_b": "ai:2"},
                )
            )
            expected_hash = k1.state_hash()
            expected_signals = k1.collusion_signals_snapshot()
            k1.close()

            k2 = HardenedSupelaKernel(storage_path=db_path, require_attested_governance=True)
            self.assertEqual(k2.state_hash(), expected_hash)
            self.assertEqual(k2.collusion_signals_snapshot(), expected_signals)
            # Anti-laundering survives restart
            with self.assertRaises(ValueError):
                k2.apply_event(
                    Event(
                        "launder-restart",
                        EventKind.REGISTER_PRINCIPAL,
                        {"principal_id": "human:new", "key_fingerprint": "fp-ai-1", "role": "human"},
                    )
                )
            # Reflexive suspension of rule:ai_governance_boundary fails Gate closed
            k2.apply_event(
                Event(
                    "susp-ai-rule",
                    EventKind.SUSPEND_RULE,
                    {"rule_id": "rule:ai_governance_boundary", "reason": "meta_audit"},
                )
            )
            dec_susp = k2.evaluate_gate(req)
            self.assertEqual(dec_susp.verdict, Verdict.DENY)
            self.assertIn("REQUIRED_RULE_SUSPENDED:rule:ai_governance_boundary", dec_susp.reasons)
            k2.close()

            # Direct DB tamper on ai_tainted_fingerprints must raise PersistenceTamperError
            conn = sqlite3.connect(str(db_path))
            try:
                raw_json = conn.execute("SELECT payload_json FROM snapshot WHERE id = 1").fetchone()[0]
                payload = json.loads(raw_json)
                payload["ai_tainted_fingerprints"] = []
                conn.execute(
                    "UPDATE snapshot SET payload_json = ? WHERE id = 1",
                    (json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")),),
                )
                conn.commit()
            finally:
                conn.close()

            with self.assertRaises(PersistenceTamperError):
                HardenedSupelaKernel(storage_path=db_path, require_attested_governance=True)

    def test_10_bridge_forwards_kernel_collusion_signals_to_supela_engine_p3(self) -> None:
        if SupelaEngine is None:
            self.skipTest("Sibling repository supela_windows_boot is not present; SupelaEngine bridge is not executed.")
        k = HardenedSupelaKernel()
        k.apply_event(
            Event(
                "reg-ai-1",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "ai:1", "key_fingerprint": "fp-1", "role": "ai", "provider_id": "SameCo"},
            )
        )
        k.apply_event(
            Event(
                "reg-ai-2",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "ai:2", "key_fingerprint": "fp-2", "role": "ai", "provider_id": "SameCo"},
            )
        )
        k.apply_event(
            Event(
                "rel-1",
                EventKind.REGISTER_RELATION,
                {"relation_id": "rel:sameco", "entity_a": "ai:1", "entity_b": "ai:2"},
            )
        )
        engine = SupelaEngine()
        forwarded_1 = sync_collusion_signals_to_engine(k, engine)
        self.assertEqual(forwarded_1, 1)
        self.assertEqual(len(engine.blind_spot_signals), 1)
        self.assertEqual(engine.blind_spot_signals[0].source, "kernel_collusion:SAME_PROVIDER_DECLARED")

        # Idempotent forwarding
        forwarded_2 = sync_collusion_signals_to_engine(k, engine)
        self.assertEqual(forwarded_2, 0)
        self.assertEqual(len(engine.blind_spot_signals), 1)


if __name__ == "__main__":
    unittest.main()
