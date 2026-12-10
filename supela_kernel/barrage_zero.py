"""BARRAGE-0 : implementation fonctionnelle minimale.

Contrat fige :
    Incidence(A,X,D,t) = 0  =>  Propagation = Recalcul = Charge = 0

BARRAGE-0 ne produit pas le zero. Il reconnait que rien ne justifie
de quitter le zero.

Verrous :
    ZERO    != UNKNOWN
    UNKNOWN != PROVEN
    STOP    != WAIT  != RECALCULATE
"""

from dataclasses import dataclass
from enum import Enum


class Incidence(Enum):
    ZERO = "ZERO"
    UNKNOWN = "UNKNOWN"
    PROVEN = "PROVEN"


@dataclass(frozen=True)
class Scope:
    """Portee du zero : jamais global, jamais intrinseque a l'attaque."""

    target: str
    domain: str
    state_version: str


@dataclass(frozen=True)
class BarrageResult:
    incidence: Incidence
    scope: Scope
    propagate: bool
    recalculate: bool
    active_load: bool
    action: str


def barrage_zero(incidence: Incidence, scope: Scope) -> BarrageResult:
    # ZERO : incidence positivement etablie nulle dans cette portee.
    # Rien ne justifie de quitter le zero.
    if incidence is Incidence.ZERO:
        return BarrageResult(
            incidence=Incidence.ZERO,
            scope=scope,
            propagate=False,
            recalculate=False,
            active_load=False,
            action="STOP_0",
        )

    # UNKNOWN : ni incidence nulle ni incidence positive demontrees.
    # L'inconnu ne devient ni zero ni incidence. Pas de STOP, pas de recalcul.
    if incidence is Incidence.UNKNOWN:
        return BarrageResult(
            incidence=Incidence.UNKNOWN,
            scope=scope,
            propagate=False,
            recalculate=False,
            active_load=False,
            action="WAIT_FOR_EVIDENCE",
        )

    # PROVEN : incidence non nulle et son chemin de dependance demontres.
    # Seule la demonstration ouvre le recalcul du cone demontre.
    return BarrageResult(
        incidence=Incidence.PROVEN,
        scope=scope,
        propagate=True,
        recalculate=True,
        active_load=True,
        action="RECALCULATE_PROVEN_CONE",
    )
