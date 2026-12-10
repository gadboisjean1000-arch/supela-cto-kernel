"""BARRAGE-0 : implementation fonctionnelle minimale.

Contrat fige :
    Incidence(A,X,D,t) = 0  =>  Propagation = Recalcul = Charge = 0

BARRAGE-0 ne produit pas le zero. Il reconnait que rien ne justifie,
DANS LA BASE ET LA PORTEE COURANTES, de quitter le zero — et la
politique autorise d'y rester. Lecture strictement epistemique :
ZERO affirme qu'aucune justification admissible dans Gamma n'est
etablie, jamais qu'aucune justification reelle n'existe. Un changement
d'etat force une reevaluation ; l'ignorance reste UNKNOWN.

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


# Criteres de sortie du zero, decides a froid et figes ici.
# Lecture epistemique et operationnelle : STOP_0 est une decision prise
# sous la politique, jamais une affirmation ontique sur le reel.
# Unicite : la seule justification de quitter STOP_0 est une incidence
# non nulle positivement demontree dans la portee courante. Un changement
# d'etat n'autorise pas a recycler un zero ancien : il impose une nouvelle
# evaluation, dont le resultat par defaut est UNKNOWN.
EXIT_CRITERIA = {
    "leave_stop_0": ("PROVEN_INCIDENCE_IN_SCOPE",),
    "stale_zero_on_state_change": "REQUIRES_NEW_EVALUATION",
}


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
