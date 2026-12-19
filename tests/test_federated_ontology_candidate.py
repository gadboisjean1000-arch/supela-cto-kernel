import unittest
from supela_kernel.federated_ontology_candidate import (
    FederatedObject, AccessGrant, inspect_object)


class FederationTests(unittest.TestCase):
    def setUp(self):
        self.obj = FederatedObject('local-A', 'x1', 'resource', {'capacity': 3}, 'internal', 'evidence-1')
        self.grant = AccessGrant('jef', 'local-A', ('resource',), ('internal',), 'grant-1', True)

    def test_authorized_local_read(self):
        r = inspect_object(self.obj, self.grant, 'jef')
        self.assertEqual(r.status, 'CANDIDATE_READ')
        self.assertEqual(len(r.object_digest), 64)

    def test_wrong_principal_denied(self):
        self.assertEqual(inspect_object(self.obj, self.grant, 'other').status, 'DENY')

    def test_wrong_source_denied(self):
        other = FederatedObject('local-B', 'x1', 'resource', {}, 'internal', 'evidence-1')
        self.assertEqual(inspect_object(other, self.grant, 'jef').status, 'DENY')

    def test_classification_denied(self):
        other = FederatedObject('local-A', 'x1', 'resource', {}, 'secret', 'evidence-1')
        self.assertEqual(inspect_object(other, self.grant, 'jef').status, 'DENY')

    def test_revoked_denied(self):
        revoked = AccessGrant('jef', 'local-A', ('resource',), ('internal',), 'grant-1', False)
        self.assertEqual(inspect_object(self.obj, revoked, 'jef').status, 'DENY')

    def test_missing_provenance_denied(self):
        other = FederatedObject('local-A', 'x1', 'resource', {}, 'internal', '')
        self.assertEqual(inspect_object(other, self.grant, 'jef').status, 'DENY')


if __name__ == '__main__':
    unittest.main()
