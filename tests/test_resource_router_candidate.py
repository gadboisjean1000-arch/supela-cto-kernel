"""Tests du routage candidat, sans accès à un réseau réel."""
import unittest
from supela_kernel.resource_router_candidate import Resource, select_resource


class ResourceRouterTests(unittest.TestCase):
    def test_authorized_lowest_cost(self):
        r = select_resource([Resource('a', 5, 3, True, 'p1'), Resource('b', 5, 2, True, 'p2')], 4)
        self.assertEqual((r.selected, r.status), ('b', 'CANDIDATE'))

    def test_unauthorized_is_never_selected(self):
        r = select_resource([Resource('x', 100, 0, False, 'p')], 1)
        self.assertEqual(r.status, 'DENY')

    def test_no_capacity(self):
        self.assertEqual(select_resource([Resource('x', 1, 0, True, 'p')], 2).status, 'DENY')

    def test_no_evidence(self):
        self.assertEqual(select_resource([Resource('x', 2, 0, True, '')], 1).status, 'DENY')

    def test_invalid_demand(self):
        self.assertEqual(select_resource([], 0).status, 'DENY')


if __name__ == '__main__':
    unittest.main()
