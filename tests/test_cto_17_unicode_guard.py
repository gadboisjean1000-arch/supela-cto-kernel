"""CTO-17 verification suite: deterministic Unicode boundary, Google variants, DLQ, and kernel/bus guards."""

from __future__ import annotations

import re
import unittest

from supela_kernel import (
    ActionRequest,
    AdversarialEvidenceBus,
    BusMessageKind,
    CanonicalEntityStore,
    CommandEvidence,
    Event,
    EventKind,
    FixedPointLimitError,
    HardenedSupelaKernel,
    Profile,
    UnicodeBoundaryError,
    UnicodeGuardEngine,
    UnicodeGuardedAdversarialBus,
    UnicodeGuardedSupelaKernel,
    Verdict,
    compute_skeleton,
    detect_scripts,
    sanitize_fixed_point,
    scan_text_lines,
)


class TestCTO17UnicodeGuard(unittest.TestCase):
    """Suites CTO-17 intégrées à run_cto_audit.py."""

    def _bootstrap_kernel(self) -> tuple[HardenedSupelaKernel, CanonicalEntityStore, UnicodeGuardedSupelaKernel]:
        kernel = HardenedSupelaKernel()
        store = CanonicalEntityStore(":memory:")
        self.addCleanup(store.close)
        guarded = UnicodeGuardedSupelaKernel(kernel, store=store)

        guarded.apply_event(
            Event(
                "evt:1",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "human:jef", "key_fingerprint": "fp_jef_01", "role": "human"},
            )
        )
        guarded.apply_event(
            Event(
                "evt:1b",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "human:verifier", "key_fingerprint": "fp_ver_01", "role": "human"},
            )
        )
        guarded.apply_event(
            Event(
                "evt:1c",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "human:operator", "key_fingerprint": "fp_op_01", "role": "human"},
            )
        )
        guarded.apply_event(
            Event(
                "evt:2",
                EventKind.REGISTER_SOURCE,
                {"source_id": "src:unicode_sensor", "origin": "local:surface"},
            )
        )
        guarded.apply_event(
            Event(
                "evt:3",
                EventKind.SUBMIT_PROOF,
                {
                    "proof_id": "prf:1",
                    "source_id": "src:unicode_sensor",
                    "verifier_id": "human:verifier",
                    "action": "read",
                    "resource": "doc:1",
                    "claim": "Validation nominale",
                    "verified": True,
                },
            )
        )
        guarded.apply_event(
            Event(
                "evt:4",
                EventKind.GRANT_AUTHORITY,
                {
                    "authority_id": "auth:1",
                    "actor_id": "human:operator",
                    "issuer_id": "human:jef",
                    "action": "read",
                    "resource": "doc:1",
                },
            )
        )
        guarded.apply_event(
            Event(
                "evt:5",
                EventKind.GRANT_PERMISSION,
                {
                    "permission_id": "perm:1",
                    "actor_id": "human:operator",
                    "action": "read",
                    "resource": "doc:1",
                },
            )
        )
        return kernel, store, guarded

    def test_profiles_vectors_and_legitimate_multilingual(self) -> None:
        engine = UnicodeGuardEngine()
        self.assertEqual(engine.evaluate("Google", Profile.TECHNICAL_ASCII).status, "ALLOW")
        self.assertEqual(engine.evaluate("G\u00bc\u2075\u00fef \u00b3oogle", Profile.TECHNICAL_ASCII).status, "REJECT")
        self.assertEqual(
            engine.evaluate("\U0001d406\U0001d428\U0001d428\U0001d420\U0001d425\U0001d41e", Profile.MULTILINGUAL_ID).status,
            "REJECT",
        )
        self.assertEqual(engine.evaluate("G\u043e\u03bfgle", Profile.MULTILINGUAL_ID).status, "REJECT")
        self.assertEqual(engine.evaluate("Goo\u200bgle", Profile.MULTILINGUAL_ID).status, "REJECT")
        self.assertEqual(engine.evaluate("Goo\u202egle", Profile.FREE_TEXT_SAFE).status, "REJECT")

        t6 = engine.evaluate("\u00bc\u2075", Profile.MATH_EXPRESSION)
        self.assertEqual(t6.status, "REJECT")
        self.assertIn("AMBIGUOUS_MATH_COMPAT_NO", t6.reason_codes)

        for word in ("Éléphant", "café", "Москва", "þorn"):
            dec = engine.evaluate(word, Profile.MULTILINGUAL_ID)
            self.assertEqual(dec.status, "ALLOW")
            self.assertTrue(dec.idempotent_verified)

        mixed = engine.evaluate("M\u043escow", Profile.MULTILINGUAL_ID)
        self.assertEqual(mixed.status, "REJECT")
        self.assertEqual(detect_scripts("M\u043escow"), {"LATIN", "CYRILLIC"})

        zalgo = engine.evaluate("a\u0301\u0302\u0303", Profile.MULTILINGUAL_ID)
        self.assertIn("EXCESSIVE_COMBINING_MARKS", zalgo.reason_codes)

        bad_utf8 = engine.evaluate(b"\xff\xfeGoogle", Profile.FREE_TEXT_SAFE)
        self.assertIn("INVALID_UTF8_STRICT", bad_utf8.reason_codes)

    def test_fixed_point_and_dlq_tamper_detection(self) -> None:
        pat = (re.compile(r"<script>", re.IGNORECASE),)
        cleaned, iters = sanitize_fixed_point("<scr<script>ipt>Google", pat)
        self.assertEqual(cleaned, "Google")
        self.assertEqual(iters, 3)

        with self.assertRaises(FixedPointLimitError):
            sanitize_fixed_point("<scr<scr<scr<script>ipt>ipt>ipt>", pat, max_iter=2)

        self.assertEqual(compute_skeleton("Google"), compute_skeleton("G\u043e\u03bfgle"))

        store = CanonicalEntityStore(":memory:")
        self.addCleanup(store.close)
        self.assertEqual(store.ingest("Google", Profile.MULTILINGUAL_ID).outcome, "INSERTED")
        self.assertEqual(store.ingest("G\u043e\u03bfgle", Profile.MULTILINGUAL_ID).outcome, "QUARANTINED")
        self.assertEqual(store.ingest("google", Profile.MULTILINGUAL_ID).outcome, "DUPLICATE_SKELETON")
        self.assertTrue(store.verify_quarantine_chain())

        store.conn.execute("UPDATE quarantine_dlq SET raw_sha256 = 'deadbeef' WHERE seq = 1")
        store.conn.commit()
        self.assertFalse(store.verify_quarantine_chain())

    def test_guarded_kernel_nominal_and_google_variants_and_attacks(self) -> None:
        kernel, store, guarded = self._bootstrap_kernel()
        req = ActionRequest("req:1", "human:operator", "read", "doc:1", "prf:1", "auth:1", "perm:1")
        dec = guarded.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.ALLOW)
        self.assertEqual(guarded.execute_action(req, dec), "EXECUTED:req:1:read")
        self.assertTrue(kernel.verify_trace_chain())

        guarded.apply_event(
            Event("evt:g0", EventKind.REGISTER_SOURCE, {"source_id": "Google", "origin": "local:surface"})
        )
        state_after_google = kernel.state_hash()

        for idx, variant in enumerate(
            (
                "G\u00bc\u2075\u00fef \u00b3oogle",
                "\U0001d406\U0001d428\U0001d428\U0001d420\U0001d425\U0001d41e",
                "G\u043e\u03bfgle",
                "Goo\u200bgle",
                "Goo\u202egle",
                "google",
            ),
            start=1,
        ):
            with self.assertRaises(UnicodeBoundaryError):
                guarded.apply_event(
                    Event(f"evt:g{idx}", EventKind.REGISTER_SOURCE, {"source_id": variant, "origin": "local:surface"})
                )
            self.assertEqual(kernel.state_hash(), state_after_google)

        with self.assertRaises(UnicodeBoundaryError):
            guarded.authorize_capability_call(
                actor_id="human:operator",
                domain="git",
                action="git:status",
                target="repo",
                argv=["git", "--\u200boutput=pwn"],
            )
        self.assertEqual(kernel.state_hash(), state_after_google)
        self.assertEqual(store.counts()["quarantine_dlq"], 7)
        self.assertTrue(store.verify_quarantine_chain())

    def test_guarded_adversarial_bus_and_line_scan(self) -> None:
        kernel, store, guarded = self._bootstrap_kernel()
        guarded.apply_event(
            Event(
                "evt:ai1",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "ai:proposer", "key_fingerprint": "fp_ai_prop", "role": "ai"},
            )
        )
        guarded.apply_event(
            Event(
                "evt:ai2",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "ai:challenger", "key_fingerprint": "fp_ai_chal", "role": "ai"},
            )
        )
        bus = AdversarialEvidenceBus(kernel)
        bus.register_mandate(
            mandate_id="mnd:1",
            challenger_id="ai:challenger",
            scope="cto17-audit",
            registered_by="human:jef",
        )
        guarded_bus = UnicodeGuardedAdversarialBus(bus, store=store)
        ev = CommandEvidence.from_raw(
            command="python -I run_cto_audit.py",
            exit_code=0,
            stdout="PASS",
            stderr="",
            ts=1700000000.0,
            raw_output_ref="local:stdout",
        )

        with self.assertRaises(UnicodeBoundaryError):
            guarded_bus.publish_claim(
                msg_id="msg:bad1",
                mandate_id="mnd:1",
                principal_id="ai:proposer",
                summary_claim="claim \u202eok",
                evidence=[ev],
            )
        with self.assertRaises(UnicodeBoundaryError):
            guarded_bus.publish_claim(
                msg_id="msg:bad2",
                mandate_id="mnd:1",
                principal_id="ai:proposer",
                summary_claim="<scr<script>ipt>ok",
                evidence=[ev],
            )

        msg = guarded_bus.publish_claim(
            msg_id="msg:ok1",
            mandate_id="mnd:1",
            principal_id="ai:proposer",
            summary_claim="Validation CTO-17 vérifiée",
            evidence=[ev],
        )
        self.assertEqual(msg.kind, BusMessageKind.CLAIM)
        self.assertTrue(bus.verify_chain())

        findings = scan_text_lines("x = 1\ny = 'a\u202eb'\n")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["line"], 2)


if __name__ == "__main__":
    unittest.main()
