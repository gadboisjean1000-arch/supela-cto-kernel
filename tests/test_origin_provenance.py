"""Tests documentaires de provenance, sans ratification du canon."""

import unittest
from pathlib import Path
from supela_kernel.origin_provenance import provenance_record


class OriginProvenanceTests(unittest.TestCase):
    def test_origin_is_explicit(self):
        record = provenance_record()
        self.assertEqual(record['origin_author'], 'Jean-François Gadbois')
        self.assertEqual(record['project'], 'Supela-K3-Ω')
        self.assertEqual(record['status'], 'DECLARATIVE_UNRATIFIED')

    def test_pact_is_present(self):
        pact = Path(__file__).resolve().parents[1] / 'PACTE_ORIGINE_TRANSMISSION.md'
        self.assertTrue(pact.is_file())
        text = pact.read_text(encoding='utf-8')
        self.assertIn('Jean-François Gadbois', text)
        self.assertIn('CHACUN SON RÔLE. NI PLUS, NI MOINS.', text)
        self.assertIn('ne constitue ni signature cryptographique', text)


if __name__ == '__main__':
    unittest.main()
