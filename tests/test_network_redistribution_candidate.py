"""Tests unitaires du candidat; pas de certification énergétique."""
import unittest
from supela_kernel.network_redistribution_candidate import evaluate_redistribution


class RedistributionTests(unittest.TestCase):
    def test_decrease(self):
        r = evaluate_redistribution(baseline_energy=10, redistributed_energy=9,
            unit='kWh', source_id='synthetic-case', authorization_ref='synthetic-permission',
            evidence_ref='synthetic-evidence')
        self.assertEqual(r.energy_delta, -1)
        self.assertEqual(r.energy_saved, 1)
        self.assertEqual(r.gain_marker, 'MOINS_1_NON_DEFINI')
        self.assertEqual(r.status, 'CANDIDATE_NOT_CERTIFIED')

    def test_increase_remains_visible(self):
        r = evaluate_redistribution(baseline_energy=10, redistributed_energy=12,
            unit='kWh', source_id='synthetic-case', authorization_ref='synthetic-permission',
            evidence_ref='synthetic-evidence')
        self.assertEqual(r.energy_delta, 2)
        self.assertEqual(r.energy_saved, -2)

    def test_missing_permission_is_rejected(self):
        with self.assertRaises(ValueError):
            evaluate_redistribution(baseline_energy=10, redistributed_energy=9,
                unit='kWh', source_id='x', authorization_ref='', evidence_ref='y')

    def test_negative_energy_is_rejected(self):
        with self.assertRaises(ValueError):
            evaluate_redistribution(baseline_energy=-1, redistributed_energy=0,
                unit='kWh', source_id='x', authorization_ref='y', evidence_ref='z')


if __name__ == '__main__':
    unittest.main()
