"""Supela-K3-Ω: mesure candidate de redistribution de ressources réseau.

Auteur d'origine du projet : Jean-François Gadbois.
Formalisation technique proposée par Copilot, sans promotion canonique.
Le marqueur utilisateur « moins 1 » est conservé littéralement : sa
signification mathématique reste INCONNUE tant qu'elle n'est pas spécifiée.
Aucune découverte de réseau, accès externe ou consommation n'est effectuée.
"""

from dataclasses import dataclass
from math import isfinite


@dataclass(frozen=True)
class RedistributionEvaluation:
    baseline_energy: float
    redistributed_energy: float
    energy_delta: float
    energy_saved: float
    unit: str
    source_id: str
    authorization_ref: str
    evidence_ref: str
    gain_marker: str = "MOINS_1_NON_DEFINI"
    status: str = "CANDIDATE_NOT_CERTIFIED"


def evaluate_redistribution(*, baseline_energy: float,
                            redistributed_energy: float, unit: str,
                            source_id: str, authorization_ref: str,
                            evidence_ref: str) -> RedistributionEvaluation:
    """Comparer deux consommations mesurées, sans décider du sens de « -1 ».

    baseline et redistributed doivent représenter le même travail et
    la même unité, vérifiés en dehors de cette fonction.
    """
    for value in (baseline_energy, redistributed_energy):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not isfinite(value) or value < 0:
            raise ValueError("ENERGY_MUST_BE_FINITE_NONNEGATIVE")
    for value in (unit, source_id, authorization_ref, evidence_ref):
        if not isinstance(value, str) or not value.strip():
            raise ValueError("MISSING_PROVENANCE_OR_AUTHORIZATION")
    delta = float(redistributed_energy - baseline_energy)
    return RedistributionEvaluation(float(baseline_energy), float(redistributed_energy),
                                    delta, -delta, unit, source_id,
                                    authorization_ref, evidence_ref)
