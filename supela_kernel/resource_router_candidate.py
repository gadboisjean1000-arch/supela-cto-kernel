"""Routage candidat Supela sans accès aux réseaux externes.

Auteur d'origine du projet: Jean-François Gadbois.
Contribution technique Copilot: ordonnanceur local et contrôles de refus.
Aucune permission n'est créée par ce module. Aucun canon n'est modifié.
"""
from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class Resource:
    name: str
    capacity: int
    cost_units: int
    authorized: bool
    evidence_ref: str


@dataclass(frozen=True)
class RouteDecision:
    selected: str | None
    status: str
    reason: str
    evidence_ref: str | None = None


def select_resource(resources: Iterable[Resource], required_capacity: int) -> RouteDecision:
    """Sélection déterministe, fail-closed, sur ressources déclarées seulement."""
    if isinstance(required_capacity, bool) or not isinstance(required_capacity, int) or required_capacity <= 0:
        return RouteDecision(None, 'DENY', 'INVALID_DEMAND')
    eligible = []
    for r in resources:
        if not isinstance(r, Resource):
            return RouteDecision(None, 'DENY', 'INVALID_RESOURCE')
        if not r.name or not r.evidence_ref or r.capacity < 0 or r.cost_units < 0:
            return RouteDecision(None, 'DENY', 'MISSING_PROVENANCE_OR_INVALID_RESOURCE')
        if r.authorized and r.capacity >= required_capacity:
            eligible.append(r)
    if not eligible:
        return RouteDecision(None, 'DENY', 'NO_AUTHORIZED_CAPACITY')
    chosen = min(eligible, key=lambda r: (r.cost_units, r.name))
    return RouteDecision(chosen.name, 'CANDIDATE', 'AUTHORIZED_RESOURCE_SELECTED', chosen.evidence_ref)
