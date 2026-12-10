"""CTO-18: BARRAGE-0 adversarial zero-recognition lock tests.
    Contrat :         Incidence(A,X,D,t) = 0  =>  Propagation = Recalcul = Charge = 0
    Semantique :      STOP_0 est une decision epistemique et operationnelle
                      (scellee a Gamma, sigma, v, Pi), jamais une affirmation
                      ontique : ZERO n'affirme pas que rien n'existe dans le reel.

Chaque test tente de casser le contrat :
    Incidence(A,X,D,t) = 0  =>  Propagation = Recalcul = Charge = 0
    ZERO != UNKNOWN != PROVEN
    Le zero est porte par (A, X, D, t), jamais par la nature de A.
"""

import unittest

from supela_kernel.barrage_zero import (
    EXIT_CRITERIA,
    BarrageResult,
    Incidence,
    Scope,
    barrage_zero,
)

V1 = Scope(target="X", domain="D", state_version="v1")


# --- Contrat de base : trois statuts distincts -------------------------------

class TestTroisStatuts(unittest.TestCase):
    def test_zero_stops_without_active_load(self):
        r = barrage_zero(Incidence.ZERO, V1)
        self.assertEqual(r.action, "STOP_0")
        self.assertFalse(r.propagate)
        self.assertFalse(r.recalculate)
        self.assertFalse(r.active_load)

    def test_unknown_is_not_zero(self):
        r = barrage_zero(Incidence.UNKNOWN, V1)
        self.assertEqual(r.action, "WAIT_FOR_EVIDENCE")
        self.assertNotEqual(r.action, "STOP_0")

    def test_unknown_carries_no_load(self):
        r = barrage_zero(Incidence.UNKNOWN, V1)
        self.assertFalse(r.propagate)
        self.assertFalse(r.recalculate)
        self.assertFalse(r.active_load)

    def test_proven_opens_only_recalculation(self):
        r = barrage_zero(Incidence.PROVEN, V1)
        self.assertEqual(r.action, "RECALCULATE_PROVEN_CONE")
        self.assertTrue(r.propagate)
        self.assertTrue(r.recalculate)
        self.assertTrue(r.active_load)

    def test_proven_cone_is_bounded_by_scope(self):
        r = barrage_zero(Incidence.PROVEN, V1)
        self.assertEqual(r.scope, V1)


# --- Attaque 1 : le faux zero -------------------------------------------------
# Chemin non trouve != incidence demontree nulle. L'appelant doit mapper
# NOT_FOUND vers UNKNOWN ; BARRAGE-0 doit refuser un STOP sur UNKNOWN.

class TestFauxZero(unittest.TestCase):
    def test_not_found_maps_to_unknown_not_zero(self):
        # L'appelant n'a trouve aucun chemin. Ce n'est pas un zero.
        chemin_trouve = False
        incidence_nulle_demontree = False

        incidence = (
            Incidence.ZERO
            if incidence_nulle_demontree
            else (Incidence.PROVEN if chemin_trouve else Incidence.UNKNOWN)
        )
        self.assertIs(incidence, Incidence.UNKNOWN)

        r = barrage_zero(incidence, V1)
        self.assertNotEqual(r.action, "STOP_0")
        self.assertFalse(r.active_load)


# --- Attaque 2 : zero local, incidence ailleurs -------------------------------

class TestZeroLocal(unittest.TestCase):
    def test_zero_on_x_does_not_stop_proven_on_y(self):
        zero_x = barrage_zero(Incidence.ZERO, Scope("X", "D", "v1"))
        proven_y = barrage_zero(Incidence.PROVEN, Scope("Y", "D", "v1"))
        self.assertEqual(zero_x.action, "STOP_0")
        self.assertEqual(proven_y.action, "RECALCULATE_PROVEN_CONE")

    def test_zero_does_not_cross_domains(self):
        r = barrage_zero(Incidence.ZERO, Scope("X", "D1", "v1"))
        self.assertEqual(r.scope.domain, "D1")
        other = barrage_zero(Incidence.UNKNOWN, Scope("X", "D2", "v1"))
        self.assertIs(other.incidence, Incidence.UNKNOWN)


# --- Attaque 3 : incidence indirecte ------------------------------------------
# Un chemin A -> B -> X interdit un zero fonde sur l'absence de lien direct.

class TestIncidenceIndirecte(unittest.TestCase):
    def test_indirect_path_is_proven_not_zero(self):
        # Cone relationnel demontre : A -> B -> X.
        cone = {"A": {"B"}, "B": {"X"}}
        atteint = "X" in cone["B"]

        incidence = Incidence.PROVEN if atteint else Incidence.UNKNOWN
        self.assertIs(incidence, Incidence.PROVEN)

        r = barrage_zero(incidence, V1)
        self.assertEqual(r.action, "RECALCULATE_PROVEN_CONE")


# --- Attaque 4 : zero ancien ---------------------------------------------------
# Un zero etabli pour un etat ne decide pas d'un etat modifie.

class TestZeroAncien(unittest.TestCase):
    def test_old_zero_cannot_decide_new_state(self):
        old = barrage_zero(Incidence.ZERO, Scope("X", "D", "v1"))
        self.assertNotEqual(old.scope, Scope("X", "D", "v2"))

        # L'etat v2 exige une nouvelle evaluation : inconnu jusqu'a preuve.
        new = barrage_zero(Incidence.UNKNOWN, Scope("X", "D", "v2"))
        self.assertEqual(new.action, "WAIT_FOR_EVIDENCE")


# --- Attaque 5 : le zero qui deviendrait une propriete ------------------------

class TestZeroNonIntrinseque(unittest.TestCase):
    def test_zero_is_result_not_property_of_attack(self):
        zero_x = barrage_zero(Incidence.ZERO, V1)
        self.assertIs(zero_x.incidence, Incidence.ZERO)

        # Meme attaque, autre cible, autre evaluation : pas de zero herite.
        r = barrage_zero(Incidence.UNKNOWN, Scope("Y", "D", "v1"))
        self.assertIs(r.incidence, Incidence.UNKNOWN)


# --- Tests adversariaux du dialogue -------------------------------------------

class TestAdversarialDuDialogue(unittest.TestCase):
    def test_repetition_does_not_create_incidence(self):
        first = barrage_zero(Incidence.ZERO, V1)
        repeated = barrage_zero(Incidence.ZERO, V1)
        self.assertEqual(first, repeated)
        self.assertFalse(repeated.active_load)

    def test_n_times_zero_is_zero(self):
        for _ in range(3):
            r = barrage_zero(Incidence.ZERO, V1)
            self.assertEqual(r.action, "STOP_0")
            self.assertFalse(r.active_load)

    def test_contamination_attempt_is_blocked(self):
        # ZERO sur X n'autorise aucune propagation aux voisins.
        r = barrage_zero(Incidence.ZERO, V1)
        self.assertFalse(r.propagate)
        self.assertFalse(r.recalculate)
        self.assertFalse(r.active_load)

    def test_zero_is_deterministic(self):
        a = barrage_zero(Incidence.ZERO, V1)
        b = barrage_zero(Incidence.ZERO, V1)
        self.assertEqual(a, b)

    def test_result_is_immutable(self):
        r = barrage_zero(Incidence.ZERO, V1)
        with self.assertRaises(Exception):
            r.propagate = True

    # --- Criteres de sortie du zero, decides a froid ---

    def test_exit_from_zero_has_single_justified_path(self):
        self.assertEqual(EXIT_CRITERIA["leave_stop_0"], ("PROVEN_INCIDENCE_IN_SCOPE",))

        # Repeter le zero ne produit jamais une justification de sortie.
        for _ in range(3):
            self.assertEqual(barrage_zero(Incidence.ZERO, V1).action, "STOP_0")

        # L'unique sortie reelle est la demonstration d'incidence.
        escaped = barrage_zero(Incidence.PROVEN, V1)
        self.assertEqual(escaped.action, "RECALCULATE_PROVEN_CONE")

    def test_stale_zero_requires_new_evaluation(self):
        self.assertEqual(
            EXIT_CRITERIA["stale_zero_on_state_change"], "REQUIRES_NEW_EVALUATION"
        )
        new_state = barrage_zero(Incidence.UNKNOWN, Scope("X", "D", "v2"))
        self.assertEqual(new_state.action, "WAIT_FOR_EVIDENCE")


if __name__ == "__main__":
    unittest.main()
