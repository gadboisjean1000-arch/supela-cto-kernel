"""RIR identity-boundary characterization. No canon promotion.

Expected failures are documented security gaps, NOT successful controls.
"""
import unittest
from supela_kernel.kernel_v2_hardened import HardenedSupelaKernel
from supela_kernel.models import ActionRequest, Event, EventKind, Verdict, ExecutionRejectedError


def event(k, label, kind, **payload):
    return k.apply_event(Event(event_id=label, kind=kind, payload=payload))


def scenario(k, verified=True):
    event(k, 'src', EventKind.REGISTER_SOURCE, source_id='s', origin='fixture')
    event(k, 'proof', EventKind.SUBMIT_PROOF, proof_id='p', source_id='s', verifier_id='verifier', action='read', resource='demo', claim='fixture', verified=verified)
    event(k, 'authority', EventKind.GRANT_AUTHORITY, authority_id='a', actor_id='actor', issuer_id='issuer', action='read', resource='demo')
    event(k, 'permission', EventKind.GRANT_PERMISSION, permission_id='m', actor_id='actor', action='read', resource='demo')
    return ActionRequest(request_id='r', actor_id='actor', action='read', resource='demo', proof_id='p', authority_id='a', permission_id='m')


class IdentityBoundaryCI(unittest.TestCase):
    def test_trace_and_execution(self):
        k = HardenedSupelaKernel()
        req = scenario(k)
        dec = k.evaluate_gate(req)
        self.assertEqual(dec.verdict, Verdict.ALLOW, dec.reasons)
        self.assertTrue(k.verify_trace_chain())
        self.assertTrue(k.execute_action(req, dec).startswith('EXECUTED:'))
        self.assertTrue(k.verify_trace_chain())

    def test_replay_denied(self):
        k = HardenedSupelaKernel()
        req = scenario(k)
        dec = k.evaluate_gate(req)
        k.execute_action(req, dec)
        with self.assertRaisesRegex(ExecutionRejectedError, 'DECISION_REPLAYED'):
            k.execute_action(req, dec)

    def test_unverified_proof_denied(self):
        k = HardenedSupelaKernel()
        dec = k.evaluate_gate(scenario(k, verified=False))
        self.assertEqual(dec.verdict, Verdict.DENY)
        self.assertIn('PROOF_NOT_VERIFIED', dec.reasons)

    def test_unknown_principal_denied_in_strict_mode(self):
        k = HardenedSupelaKernel(require_registered_principals=True)
        dec = k.evaluate_gate(scenario(k))
        self.assertEqual(dec.verdict, Verdict.DENY)
        self.assertIn('PRINCIPAL_UNREGISTERED', dec.reasons)

    def test_pi0_denied_and_trace_preserved(self):
        k = HardenedSupelaKernel()
        req = scenario(k)
        k.apply_pi0(reason='test')
        self.assertEqual(k.evaluate_gate(req).verdict, Verdict.DENY)
        self.assertTrue(k.verify_trace_chain())

    @unittest.expectedFailure
    def test_requirement_actor_key_possession(self):
        k = HardenedSupelaKernel(require_registered_principals=True)
        for n, principal in enumerate(('actor', 'issuer', 'verifier')):
            event(k, f'principal-{n}', EventKind.REGISTER_PRINCIPAL, principal_id=principal, key_fingerprint=f'fp-{n}', role='human')
        self.assertEqual(k.evaluate_gate(scenario(k)).verdict, Verdict.DENY)

    @unittest.expectedFailure
    def test_requirement_missing_verified_defaults_false(self):
        k = HardenedSupelaKernel()
        event(k, 'src', EventKind.REGISTER_SOURCE, source_id='s', origin='fixture')
        event(k, 'proof', EventKind.SUBMIT_PROOF, proof_id='p', source_id='s', verifier_id='verifier', action='read', resource='demo', claim='fixture')
        self.assertFalse(k.state_snapshot()['proofs']['p']['verified'])

    @unittest.expectedFailure
    def test_requirement_attester_registered(self):
        k = HardenedSupelaKernel(require_attested_governance=True)
        event(k, 'principal', EventKind.REGISTER_PRINCIPAL, principal_id='issuer', key_fingerprint='fp-issuer', role='human', attested_by='unknown-attester')
        self.assertTrue(k.check_governance_principal('issuer', 'AUTHORITY_ISSUER'))


if __name__ == '__main__':
    unittest.main()
