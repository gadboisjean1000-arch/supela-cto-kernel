"""Prototype local Supela, inspiré de concepts publics Foundry/Gotham.

Auteur d'origine de Supela : Jean-François Gadbois.
Contribution technique : Copilot. Aucune connexion Palantir, aucun code propriétaire.
Aucune autorité nouvelle, aucune modification du canon.
"""
from dataclasses import dataclass
from hashlib import sha256
import json


@dataclass(frozen=True)
class FederatedObject:
    source: str
    object_id: str
    kind: str
    attributes: dict
    classification: str
    provenance_ref: str


@dataclass(frozen=True)
class AccessGrant:
    principal: str
    source: str
    permitted_kinds: tuple[str, ...]
    permitted_classifications: tuple[str, ...]
    evidence_ref: str
    active: bool


@dataclass(frozen=True)
class FederationDecision:
    status: str
    reason: str
    object_digest: str | None = None
    source: str | None = None
    provenance_ref: str | None = None


def inspect_object(obj: FederatedObject, grant: AccessGrant, principal: str) -> FederationDecision:
    """Vérifie un objet fourni localement; ne contacte aucun réseau.

    Le digest atteste seulement les octets sérialisés de cet objet local,
    pas son authenticité ni sa vérité.
    """
    if not isinstance(obj, FederatedObject) or not isinstance(grant, AccessGrant):
        return FederationDecision('DENY', 'INVALID_INPUT')
    if not all(isinstance(x, str) and x.strip() for x in
               (obj.source, obj.object_id, obj.kind, obj.classification,
                obj.provenance_ref, principal, grant.principal, grant.source, grant.evidence_ref)):
        return FederationDecision('DENY', 'MISSING_IDENTITY_OR_PROVENANCE')
    if not isinstance(obj.attributes, dict):
        return FederationDecision('DENY', 'INVALID_ATTRIBUTES')
    if not grant.active or principal != grant.principal or obj.source != grant.source:
        return FederationDecision('DENY', 'NO_VALID_GRANT')
    if obj.kind not in grant.permitted_kinds or obj.classification not in grant.permitted_classifications:
        return FederationDecision('DENY', 'SCOPE_OR_CLASSIFICATION_DENIED')
    try:
        payload = json.dumps({'source': obj.source, 'id': obj.object_id,
            'kind': obj.kind, 'attributes': obj.attributes,
            'classification': obj.classification, 'provenance': obj.provenance_ref},
            sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError):
        return FederationDecision('DENY', 'UNSERIALIZABLE_OBJECT')
    return FederationDecision('CANDIDATE_READ', 'AUTHORIZED_LOCAL_INSPECTION',
                              sha256(payload.encode('utf-8')).hexdigest(),
                              obj.source, obj.provenance_ref)
