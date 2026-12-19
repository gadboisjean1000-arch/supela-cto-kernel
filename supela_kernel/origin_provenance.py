"""Métadonnées déclaratives de provenance Supela-K3-Ω.

Auteur et bâtisseur d'origine : Jean-François Gadbois.
Cette déclaration ne vaut ni signature, ni attestation cryptographique,
ni preuve d'attribution de chaque ligne de code à cet auteur.
Les contributions ultérieures doivent conserver leurs auteurs propres.
Voir PACTE_ORIGINE_TRANSMISSION.md.
"""

ORIGIN_AUTHOR = "Jean-François Gadbois"
ORIGIN_PROJECT = "Supela-K3-Ω"
ORIGIN_ROLE = "bâtisseur et auteur d'origine"
TRANSMISSION_PRINCIPLE = "CHACUN SON RÔLE. NI PLUS, NI MOINS."
PROVENANCE_STATUS = "DECLARATIVE_UNRATIFIED"


def provenance_record():
    """Retourne une copie des métadonnées déclaratives sans attribuer les tiers."""
    return {
        "project": ORIGIN_PROJECT,
        "origin_author": ORIGIN_AUTHOR,
        "origin_role": ORIGIN_ROLE,
        "principle": TRANSMISSION_PRINCIPLE,
        "status": PROVENANCE_STATUS,
        "pact_document": "PACTE_ORIGINE_TRANSMISSION.md",
    }
