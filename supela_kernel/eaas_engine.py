"""EaaS (Evidence as a Service) formal engine for Supela CTO-16 (v1.13.0).

Implements:
- Four formal relations: DEPENDENCY, JUSTIFICATION, ALTERNATIVE_PATH, INVALIDATION
- Weighted AND/OR justification clauses with threshold and require_all modes
- Strict separation between epistemic Reset and structural Reset (zero erasure)
- Deterministic Tarjan SCC cycle detection forbidding unanchored self-validation
- Genealogical path independence checking (shared lineage detection + honest scope limit)
- Kernel-verified external anchor lock (bound to HardenedSupelaKernel sources/proofs/authorities/Pi0)
- Fundamental rights supremacy (Fundamental Rights > EaaS Rules > Operational Permissions)
- Plural jurisdictions and SHA-256 hash-chained 4D audit history + JSON/Markdown exports
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Iterable

from .models import canonical_json, sha256_hex


class EaaSRelationType(str, Enum):
    """Four formal relations of the EaaS engine."""

    DEPENDENCY = "DEPENDENCY"
    JUSTIFICATION = "JUSTIFICATION"
    ALTERNATIVE_PATH = "ALTERNATIVE_PATH"
    INVALIDATION = "INVALIDATION"


class EaaSStatus(str, Enum):
    """Effective epistemic/structural status of an EaaS node."""

    ESTABLISHED = "ETABLI"
    UNKNOWN = "INCONNU"
    CONTRADICTORY = "CONTRADICTOIRE"
    STRUCTURALLY_UNAVAILABLE = "STRUCTURELLEMENT_INDISPONIBLE"


class EaaSNodeKind(str, Enum):
    """Role of a node in the EaaS graph."""

    SOURCE = "SOURCE"
    DERIVED = "DERIVED"


class GovernanceLayer(str, Enum):
    """Normative precedence hierarchy: FUNDAMENTAL_RIGHTS > EAAS_RULES > OPERATIONAL_PERMISSIONS."""

    FUNDAMENTAL_RIGHTS = "FUNDAMENTAL_RIGHTS"
    EAAS_RULES = "EAAS_RULES"
    OPERATIONAL_PERMISSIONS = "OPERATIONAL_PERMISSIONS"


class FundamentalRightInviolableError(Exception):
    """Raised when an operation attempts to revoke or diminish an inviolable fundamental right."""


@dataclass
class EaaSNode:
    """State of a node in the EaaS graph (preserving provenance, resets, and jurisdiction)."""

    node_id: str
    kind: EaaSNodeKind = EaaSNodeKind.SOURCE
    declared_status: EaaSStatus = EaaSStatus.ESTABLISHED
    effective_status: EaaSStatus = EaaSStatus.UNKNOWN
    structurally_available: bool = True
    usable_as_proof: bool = False
    epistemic_reset_active: bool = False
    structural_reset_active: bool = False
    provenance: tuple[str, ...] = ()
    jurisdiction: str = "local"
    is_fundamental_right: bool = False
    layer: GovernanceLayer = GovernanceLayer.EAAS_RULES


@dataclass(frozen=True)
class EaaSRelation:
    """Immutable typed edge between two nodes."""

    relation_type: EaaSRelationType
    source_id: str
    target_id: str
    clause_id: str | None = None
    weight: float = 1.0


@dataclass
class EaaSClause:
    """Conjunctive weighted clause supporting threshold and require_all semantics."""

    clause_id: str
    target_id: str
    threshold: float = 0.5
    require_all: bool = False
    members: dict[str, float] = field(default_factory=dict)

    def evaluate(self, admissible_weights: dict[str, float]) -> tuple[bool, float, bool]:
        """Evaluate clause satisfaction against currently admissible premise nodes."""
        if not self.members:
            return False, 0.0, False
        present = {src: w for src, w in self.members.items() if src in admissible_weights}
        total_weight = sum(present.values())
        all_present = len(present) == len(self.members)
        if total_weight + 1e-12 < self.threshold:
            return False, total_weight, all_present
        if self.require_all and not all_present:
            return False, total_weight, False
        return True, total_weight, all_present


@dataclass(frozen=True)
class ExternalAnchor:
    """External anchor breaking cyclic self-validation only when admissible."""

    anchor_id: str
    target_id: str
    status: EaaSStatus = EaaSStatus.ESTABLISHED
    weight: float = 1.0
    provenance: str = ""
    scope: str = ""
    verified: bool = False
    source_id: str | None = None
    proof_id: str | None = None
    authority_id: str | None = None
    origin_lineage: tuple[str, ...] = ()
    jurisdiction: str = "external"


@dataclass(frozen=True)
class AnchorVerificationResult:
    """Result of verifying an ExternalAnchor against cycle independence and optional CTO kernel."""

    anchor_id: str
    admissible: bool
    verification_mode: str
    effective_weight: float
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class CycleComponentReport:
    """Tarjan SCC analysis report with visual color semantics and anchor authority bound."""

    nodes: tuple[str, ...]
    is_cyclic: bool
    anchored: bool
    anchor_ids: tuple[str, ...]
    effective_authority_bound: float
    color_code: str
    anchor_results: tuple[AnchorVerificationResult, ...]


@dataclass(frozen=True)
class PathIndependenceReport:
    """Genealogical independence comparison between two justification clauses."""

    clause_a: str
    clause_b: str
    lineage_a: tuple[str, ...]
    lineage_b: tuple[str, ...]
    shared_lineage: tuple[str, ...]
    independent: bool
    honest_scope_limit: str


@dataclass(frozen=True)
class History4DEntry:
    """Immutable hash-chained 4D transition entry (previous, transition, provenance, next)."""

    seq: int
    utc_timestamp: str
    event: str
    target_id: str
    prev_status: str
    next_status: str
    provenance: tuple[str, ...]
    reason: str
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str


class EaaSEngine:
    """Formal EaaS engine with 4 relations, weighted clauses, Tarjan SCC, and 4D audit."""

    def __init__(
        self,
        *,
        kernel: Any | None = None,
        default_cycle_threshold: float = 0.7,
    ) -> None:
        if default_cycle_threshold <= 0.0:
            raise ValueError("default_cycle_threshold must be > 0.")
        self._kernel = kernel
        self._default_cycle_threshold = float(default_cycle_threshold)
        self._nodes: dict[str, EaaSNode] = {}
        self._relations: list[EaaSRelation] = []
        self._clauses: dict[str, EaaSClause] = {}
        self._anchors: dict[str, ExternalAnchor] = {}
        self._revoked_permissions: list[dict[str, Any]] = []
        self._history_4d: list[History4DEntry] = []

    def _ensure_node(self, node_id: str) -> EaaSNode:
        if node_id not in self._nodes:
            self._nodes[node_id] = EaaSNode(
                node_id=node_id,
                kind=EaaSNodeKind.SOURCE,
                declared_status=EaaSStatus.ESTABLISHED,
                effective_status=EaaSStatus.ESTABLISHED,
                structurally_available=True,
                usable_as_proof=True,
                provenance=(f"auto:{node_id}",),
            )
        return self._nodes[node_id]

    def _append_history(
        self,
        *,
        event: str,
        target_id: str,
        prev_status: str,
        next_status: str,
        provenance: tuple[str, ...],
        reason: str,
        details: dict[str, Any] | None = None,
    ) -> History4DEntry:
        seq = len(self._history_4d) + 1
        prev_hash = self._history_4d[-1].entry_hash if self._history_4d else "0" * 64
        utc_ts = datetime.now(timezone.utc).isoformat()
        safe_details = dict(details or {})
        entry_hash = sha256_hex(
            canonical_json(
                {
                    "seq": seq,
                    "utc_timestamp": utc_ts,
                    "event": event,
                    "target_id": target_id,
                    "prev_status": prev_status,
                    "next_status": next_status,
                    "provenance": list(provenance),
                    "reason": reason,
                    "details": safe_details,
                    "prev_hash": prev_hash,
                }
            )
        )
        entry = History4DEntry(
            seq=seq,
            utc_timestamp=utc_ts,
            event=event,
            target_id=target_id,
            prev_status=prev_status,
            next_status=next_status,
            provenance=tuple(provenance),
            reason=reason,
            details=safe_details,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        self._history_4d.append(entry)
        return entry

    def verify_history_chain(self) -> bool:
        """Verify SHA-256 hash chaining across the full 4D history."""
        prev = "0" * 64
        for entry in self._history_4d:
            if entry.prev_hash != prev:
                return False
            expected = sha256_hex(
                canonical_json(
                    {
                        "seq": entry.seq,
                        "utc_timestamp": entry.utc_timestamp,
                        "event": entry.event,
                        "target_id": entry.target_id,
                        "prev_status": entry.prev_status,
                        "next_status": entry.next_status,
                        "provenance": list(entry.provenance),
                        "reason": entry.reason,
                        "details": entry.details,
                        "prev_hash": entry.prev_hash,
                    }
                )
            )
            if not hmac.compare_digest(entry.entry_hash, expected):
                return False
            prev = entry.entry_hash
        return True

    def register_node(
        self,
        node_id: str,
        *,
        kind: EaaSNodeKind = EaaSNodeKind.SOURCE,
        declared_status: EaaSStatus = EaaSStatus.ESTABLISHED,
        provenance: Iterable[str] = (),
        jurisdiction: str = "local",
        is_fundamental_right: bool = False,
        layer: GovernanceLayer = GovernanceLayer.EAAS_RULES,
    ) -> EaaSNode:
        """Register an explicit node without silent overwrite."""
        if node_id in self._nodes:
            raise ValueError(f"Duplicate node_id (silent overwrite forbidden): {node_id}")
        prov = tuple(str(p).strip() for p in provenance if str(p).strip()) or (f"origin:{node_id}",)
        eff_layer = GovernanceLayer.FUNDAMENTAL_RIGHTS if is_fundamental_right else layer
        eff_declared = EaaSStatus.ESTABLISHED if is_fundamental_right else declared_status
        node = EaaSNode(
            node_id=node_id,
            kind=kind,
            declared_status=eff_declared,
            effective_status=eff_declared,
            structurally_available=True,
            usable_as_proof=(eff_declared == EaaSStatus.ESTABLISHED),
            provenance=prov,
            jurisdiction=jurisdiction,
            is_fundamental_right=is_fundamental_right,
            layer=eff_layer,
        )
        self._nodes[node_id] = node
        self._append_history(
            event="REGISTER_NODE",
            target_id=node_id,
            prev_status="NONE",
            next_status=eff_declared.value,
            provenance=prov,
            reason="explicit_node_registration",
            details={"kind": kind.value, "jurisdiction": jurisdiction, "fundamental_right": is_fundamental_right},
        )
        self.recalculate(trigger_ids=(node_id,), reason="register_node")
        return self._nodes[node_id]

    def set_declared_status(self, node_id: str, status: EaaSStatus, reason: str = "status_update") -> dict[str, tuple[str, str]]:
        """Update declared status of a non-fundamental node and recalculate its incidence cone."""
        node = self._ensure_node(node_id)
        if node.is_fundamental_right and status != EaaSStatus.ESTABLISHED:
            raise FundamentalRightInviolableError(
                f"Cannot downgrade fundamental right '{node_id}' to {status.value}."
            )
        prev = node.declared_status.value
        node.declared_status = status
        self._append_history(
            event="SET_DECLARED_STATUS",
            target_id=node_id,
            prev_status=prev,
            next_status=status.value,
            provenance=node.provenance,
            reason=reason,
        )
        return self.recalculate(trigger_ids=(node_id,), reason=reason)

    def add_dependency(self, required_id: str, target_id: str) -> EaaSRelation:
        """Add structural DEPENDENCY(required_id -> target_id): target_id cannot function without required_id."""
        self._ensure_node(required_id)
        self._ensure_node(target_id)
        rel = EaaSRelation(
            relation_type=EaaSRelationType.DEPENDENCY,
            source_id=required_id,
            target_id=target_id,
        )
        self._relations.append(rel)
        self._append_history(
            event="ADD_DEPENDENCY",
            target_id=target_id,
            prev_status=self._nodes[target_id].effective_status.value,
            next_status=self._nodes[target_id].effective_status.value,
            provenance=(required_id, target_id),
            reason="structural_dependency_added",
        )
        self.recalculate(trigger_ids=(required_id, target_id), reason="add_dependency")
        return rel

    def define_clause(
        self,
        clause_id: str,
        target_id: str,
        *,
        threshold: float = 0.5,
        require_all: bool = False,
    ) -> EaaSClause:
        """Define or configure a weighted justification clause targeting target_id."""
        if threshold <= 0.0:
            raise ValueError("Clause threshold must be > 0.")
        target_node = self._ensure_node(target_id)
        target_node.kind = EaaSNodeKind.DERIVED
        if clause_id in self._clauses:
            clause = self._clauses[clause_id]
            if clause.target_id != target_id:
                raise ValueError(f"Clause '{clause_id}' already bound to '{clause.target_id}', not '{target_id}'.")
            clause.threshold = float(threshold)
            clause.require_all = bool(require_all)
        else:
            clause = EaaSClause(
                clause_id=clause_id,
                target_id=target_id,
                threshold=float(threshold),
                require_all=bool(require_all),
            )
            self._clauses[clause_id] = clause
        self.recalculate(trigger_ids=(target_id,), reason="define_clause")
        return clause

    def add_justification(
        self,
        source_id: str,
        target_id: str,
        *,
        clause_id: str,
        weight: float = 1.0,
        threshold: float | None = None,
        require_all: bool | None = None,
        is_alternative: bool = False,
    ) -> EaaSRelation:
        """Add JUSTIFICATION or ALTERNATIVE_PATH relation into a weighted clause."""
        if weight <= 0.0:
            raise ValueError("Justification weight must be > 0.")
        self._ensure_node(source_id)
        target_node = self._ensure_node(target_id)
        target_node.kind = EaaSNodeKind.DERIVED
        if clause_id not in self._clauses:
            self._clauses[clause_id] = EaaSClause(
                clause_id=clause_id,
                target_id=target_id,
                threshold=float(threshold if threshold is not None else 0.5),
                require_all=bool(require_all if require_all is not None else False),
            )
        else:
            clause = self._clauses[clause_id]
            if clause.target_id != target_id:
                raise ValueError(f"Clause '{clause_id}' targets '{clause.target_id}', not '{target_id}'.")
            if threshold is not None:
                if threshold <= 0.0:
                    raise ValueError("Clause threshold must be > 0.")
                clause.threshold = float(threshold)
            if require_all is not None:
                clause.require_all = bool(require_all)

        self._clauses[clause_id].members[source_id] = float(weight)
        rel_type = EaaSRelationType.ALTERNATIVE_PATH if is_alternative else EaaSRelationType.JUSTIFICATION
        rel = EaaSRelation(
            relation_type=rel_type,
            source_id=source_id,
            target_id=target_id,
            clause_id=clause_id,
            weight=float(weight),
        )
        self._relations.append(rel)
        self.recalculate(trigger_ids=(source_id, target_id), reason=f"add_{rel_type.value.lower()}")
        return rel

    def add_alternative_path(
        self,
        source_id: str,
        target_id: str,
        *,
        clause_id: str,
        weight: float = 1.0,
        threshold: float | None = None,
        require_all: bool | None = None,
    ) -> EaaSRelation:
        """Add an independent ALTERNATIVE_PATH relation into a clause."""
        return self.add_justification(
            source_id,
            target_id,
            clause_id=clause_id,
            weight=weight,
            threshold=threshold,
            require_all=require_all,
            is_alternative=True,
        )

    def add_invalidation(self, invalidator_id: str, target_id: str) -> EaaSRelation:
        """Add INVALIDATION(invalidator_id -> target_id)."""
        self._ensure_node(invalidator_id)
        self._ensure_node(target_id)
        rel = EaaSRelation(
            relation_type=EaaSRelationType.INVALIDATION,
            source_id=invalidator_id,
            target_id=target_id,
        )
        self._relations.append(rel)
        self.recalculate(trigger_ids=(invalidator_id, target_id), reason="add_invalidation")
        return rel

    def add_external_anchor(self, anchor: ExternalAnchor) -> ExternalAnchor:
        """Register an external anchor for cyclic component validation."""
        if anchor.anchor_id in self._anchors:
            raise ValueError(f"Duplicate anchor_id: {anchor.anchor_id}")
        self._ensure_node(anchor.target_id)
        self._anchors[anchor.anchor_id] = anchor
        self._append_history(
            event="ADD_EXTERNAL_ANCHOR",
            target_id=anchor.target_id,
            prev_status=self._nodes[anchor.target_id].effective_status.value,
            next_status=self._nodes[anchor.target_id].effective_status.value,
            provenance=(anchor.provenance or f"anchor:{anchor.anchor_id}",),
            reason="external_anchor_registered",
            details={"anchor_id": anchor.anchor_id, "weight": anchor.weight, "jurisdiction": anchor.jurisdiction},
        )
        self.recalculate(trigger_ids=(anchor.target_id,), reason="add_external_anchor")
        return anchor

    def revoke_operational_permission(self, permission_id: str, target_id: str, reason: str = "") -> dict[str, Any]:
        """Enforce Fundamental Rights > EaaS Rules > Operational Permissions."""
        node = self._ensure_node(target_id)
        if node.is_fundamental_right or node.layer == GovernanceLayer.FUNDAMENTAL_RIGHTS:
            raise FundamentalRightInviolableError(
                f"Operational permission revocation '{permission_id}' cannot touch fundamental right '{target_id}'."
            )
        record = {
            "permission_id": permission_id,
            "target_id": target_id,
            "reason": reason,
            "fundamental_rights_intact": [
                nid for nid, n in sorted(self._nodes.items()) if n.is_fundamental_right
            ],
        }
        self._revoked_permissions.append(record)
        self._append_history(
            event="REVOKE_OPERATIONAL_PERMISSION",
            target_id=target_id,
            prev_status=node.effective_status.value,
            next_status=node.effective_status.value,
            provenance=node.provenance,
            reason=reason or "operational_permission_revoked",
            details={"permission_id": permission_id},
        )
        return record

    def epistemic_reset(self, entity_id: str, reason: str = "") -> dict[str, Any]:
        """Withdraw proof-usability of entity_id without deleting structure, relations, or 4D history."""
        node = self._ensure_node(entity_id)
        if node.is_fundamental_right:
            raise FundamentalRightInviolableError(
                f"Epistemic reset forbidden on fundamental right '{entity_id}'."
            )
        prev_status = node.effective_status.value
        node.epistemic_reset_active = True
        changes = self.recalculate(trigger_ids=(entity_id,), reason=f"epistemic_reset:{reason}")
        self._append_history(
            event="RESET_EPISTEMIQUE",
            target_id=entity_id,
            prev_status=prev_status,
            next_status=self._nodes[entity_id].effective_status.value,
            provenance=node.provenance,
            reason=reason or "epistemic_proof_right_withdrawn",
            details={"changes": {k: list(v) for k, v in sorted(changes.items())}},
        )
        return {
            "entity_id": entity_id,
            "reset_type": "epistemic",
            "reason": reason,
            "prev_status": prev_status,
            "new_status": self._nodes[entity_id].effective_status.value,
            "structurally_available": self._nodes[entity_id].structurally_available,
            "usable_as_proof": self._nodes[entity_id].usable_as_proof,
            "cone_changes": changes,
        }

    def structural_reset(self, entity_id: str, reason: str = "") -> dict[str, Any]:
        """Mark entity_id structurally unavailable and propagate over DEPENDENCY without erasing history."""
        node = self._ensure_node(entity_id)
        if node.is_fundamental_right:
            raise FundamentalRightInviolableError(
                f"Structural reset forbidden on fundamental right '{entity_id}'."
            )
        prev_status = node.effective_status.value
        node.structural_reset_active = True
        changes = self.recalculate(trigger_ids=(entity_id,), reason=f"structural_reset:{reason}")
        self._append_history(
            event="RESET_STRUCTUREL",
            target_id=entity_id,
            prev_status=prev_status,
            next_status=self._nodes[entity_id].effective_status.value,
            provenance=node.provenance,
            reason=reason or "structural_unavailability",
            details={"changes": {k: list(v) for k, v in sorted(changes.items())}},
        )
        return {
            "entity_id": entity_id,
            "reset_type": "structural",
            "reason": reason,
            "prev_status": prev_status,
            "new_status": self._nodes[entity_id].effective_status.value,
            "structurally_available": self._nodes[entity_id].structurally_available,
            "usable_as_proof": self._nodes[entity_id].usable_as_proof,
            "cone_changes": changes,
        }

    def restore_epistemic(self, entity_id: str, reason: str = "") -> dict[str, tuple[str, str]]:
        """Reopen an entity after an epistemic reset and recalculate its cone."""
        node = self._ensure_node(entity_id)
        prev_status = node.effective_status.value
        node.epistemic_reset_active = False
        changes = self.recalculate(trigger_ids=(entity_id,), reason=f"restore_epistemic:{reason}")
        self._append_history(
            event="RESTORE_EPISTEMIC",
            target_id=entity_id,
            prev_status=prev_status,
            next_status=self._nodes[entity_id].effective_status.value,
            provenance=node.provenance,
            reason=reason or "epistemic_reopening",
        )
        return changes

    def restore_structural(self, entity_id: str, reason: str = "") -> dict[str, tuple[str, str]]:
        """Restore structural availability of an entity and recalculate its cone."""
        node = self._ensure_node(entity_id)
        prev_status = node.effective_status.value
        node.structural_reset_active = False
        changes = self.recalculate(trigger_ids=(entity_id,), reason=f"restore_structural:{reason}")
        self._append_history(
            event="RESTORE_STRUCTURAL",
            target_id=entity_id,
            prev_status=prev_status,
            next_status=self._nodes[entity_id].effective_status.value,
            provenance=node.provenance,
            reason=reason or "structural_restoration",
        )
        return changes

    def cone_of_incidence(self, start_ids: Iterable[str]) -> set[str]:
        """Compute forward incidence cone over all relation types."""
        adj: dict[str, set[str]] = defaultdict(set)
        for rel in self._relations:
            adj[rel.source_id].add(rel.target_id)
        visited: set[str] = set()
        queue: deque[str] = deque(start_ids)
        while queue:
            cur = queue.popleft()
            if cur in visited:
                continue
            visited.add(cur)
            for nxt in sorted(adj.get(cur, ())):
                if nxt not in visited:
                    queue.append(nxt)
        return visited

    def _justification_adjacency(self) -> dict[str, set[str]]:
        adj: dict[str, set[str]] = {nid: set() for nid in self._nodes}
        for rel in self._relations:
            if rel.relation_type in (EaaSRelationType.JUSTIFICATION, EaaSRelationType.ALTERNATIVE_PATH):
                adj.setdefault(rel.source_id, set()).add(rel.target_id)
                adj.setdefault(rel.target_id, set())
        return adj

    def tarjan_scc(self) -> list[tuple[str, ...]]:
        """Deterministic Tarjan strongly connected components on the justification subgraph."""
        adj = self._justification_adjacency()
        index_counter = 0
        indices: dict[str, int] = {}
        lowlink: dict[str, int] = {}
        stack: list[str] = []
        on_stack: set[str] = set()
        sccs: list[tuple[str, ...]] = []

        def strongconnect(v: str) -> None:
            nonlocal index_counter
            indices[v] = index_counter
            lowlink[v] = index_counter
            index_counter += 1
            stack.append(v)
            on_stack.add(v)
            for w in sorted(adj.get(v, ())):
                if w not in indices:
                    strongconnect(w)
                    lowlink[v] = min(lowlink[v], lowlink[w])
                elif w in on_stack:
                    lowlink[v] = min(lowlink[v], indices[w])
            if lowlink[v] == indices[v]:
                comp: list[str] = []
                while True:
                    w = stack.pop()
                    on_stack.discard(w)
                    comp.append(w)
                    if w == v:
                        break
                sccs.append(tuple(sorted(comp)))

        for node_id in sorted(adj.keys()):
            if node_id not in indices:
                strongconnect(node_id)
        sccs.sort()
        return sccs

    def _collect_ancestors(self, seed_ids: Iterable[str]) -> set[str]:
        rev: dict[str, set[str]] = defaultdict(set)
        for rel in self._relations:
            if rel.relation_type in (
                EaaSRelationType.JUSTIFICATION,
                EaaSRelationType.ALTERNATIVE_PATH,
                EaaSRelationType.DEPENDENCY,
            ):
                rev[rel.target_id].add(rel.source_id)
        visited: set[str] = set()
        queue: deque[str] = deque(seed_ids)
        while queue:
            cur = queue.popleft()
            if cur in visited:
                continue
            visited.add(cur)
            for parent in sorted(rev.get(cur, ())):
                if parent not in visited:
                    queue.append(parent)
        return visited

    def check_path_independence(self, clause_a: str, clause_b: str) -> PathIndependenceReport:
        """Verify genealogical independence between two justification clauses."""
        if clause_a not in self._clauses:
            raise KeyError(f"Unknown clause: {clause_a}")
        if clause_b not in self._clauses:
            raise KeyError(f"Unknown clause: {clause_b}")
        lin_a = self._collect_ancestors(self._clauses[clause_a].members.keys())
        lin_b = self._collect_ancestors(self._clauses[clause_b].members.keys())
        shared = tuple(sorted(lin_a & lin_b))
        return PathIndependenceReport(
            clause_a=clause_a,
            clause_b=clause_b,
            lineage_a=tuple(sorted(lin_a)),
            lineage_b=tuple(sorted(lin_b)),
            shared_lineage=shared,
            independent=(len(shared) == 0),
            honest_scope_limit=(
                "Verifies genealogical independence within declared graph edges; "
                "cannot prove absence of undeclared common origins outside the model."
            ),
        )

    def verify_external_anchor(
        self,
        anchor: ExternalAnchor,
        cycle_nodes: set[str],
        required_threshold: float | None = None,
    ) -> AnchorVerificationResult:
        """Verify external anchor admissibility, threshold, cycle independence, and CTO kernel binding."""
        threshold = float(required_threshold if required_threshold is not None else self._default_cycle_threshold)
        reasons: list[str] = []

        if anchor.target_id not in cycle_nodes:
            reasons.append("ANCHOR_TARGET_NOT_IN_CYCLE")
        if anchor.status != EaaSStatus.ESTABLISHED:
            reasons.append("ANCHOR_STATUS_NOT_ESTABLISHED")
        if anchor.weight + 1e-12 < threshold:
            reasons.append("ANCHOR_WEIGHT_BELOW_THRESHOLD")
        if not anchor.provenance.strip():
            reasons.append("ANCHOR_PROVENANCE_EMPTY")

        # Genealogical independence from the cycle itself (and its external origin declarations)
        cycle_ancestors = self._collect_ancestors(cycle_nodes)
        anchor_origins = set(anchor.origin_lineage)
        if anchor.source_id:
            anchor_origins.add(anchor.source_id)
        if anchor_origins & (cycle_nodes | cycle_ancestors):
            reasons.append("ANCHOR_NOT_INDEPENDENT_OF_CYCLE")

        if self._kernel is not None:
            mode = "KERNEL_VERIFIED_STRICT"
            if self._kernel.suspended:
                reasons.append("KERNEL_PI0_SUSPENDED")
            snap = self._kernel.state_snapshot()
            principals = snap.get("principals", {})
            sources = snap.get("sources", {})
            proofs = snap.get("proofs", {})
            authorities = snap.get("authorities", {})

            src = sources.get(anchor.source_id) if anchor.source_id else None
            if src is None or src.get("status") != "ACTIVE":
                reasons.append("ANCHOR_SOURCE_NOT_ACTIVE")

            prf = proofs.get(anchor.proof_id) if anchor.proof_id else None
            now_ts = float(self._kernel._clock()) if hasattr(self._kernel, "_clock") else time.time()
            if (
                prf is None
                or not bool(prf.get("verified"))
                or prf.get("source_id") != anchor.source_id
                or (prf.get("expires_at") is not None and now_ts > float(prf["expires_at"]))
            ):
                reasons.append("ANCHOR_PROOF_INVALID_OR_EXPIRED")

            auth = authorities.get(anchor.authority_id) if anchor.authority_id else None
            if auth is None or not bool(auth.get("active")):
                reasons.append("ANCHOR_AUTHORITY_INACTIVE_OR_MISSING")
            elif prf is not None:
                issuer_id = auth.get("issuer_id")
                verifier_id = prf.get("verifier_id")
                if issuer_id == verifier_id:
                    reasons.append("ANCHOR_ISSUER_VERIFIER_COLLUSION")
                if verifier_id in (cycle_nodes | cycle_ancestors):
                    reasons.append("ANCHOR_NOT_INDEPENDENT_OF_CYCLE")
                for pid in (issuer_id, verifier_id):
                    prec = principals.get(pid)
                    if prec is not None and (not prec.get("active") or prec.get("role") == "ai"):
                        reasons.append("ANCHOR_AI_OR_INACTIVE_PRINCIPAL_FORBIDDEN")
                        break
        else:
            mode = "DECLARATIVE_ONLY_UNVERIFIED_EXTERNAL_ORIGIN"
            if not anchor.verified:
                reasons.append("ANCHOR_NOT_DECLARED_VERIFIED")

        dedup_reasons = tuple(dict.fromkeys(reasons))
        admissible = len(dedup_reasons) == 0
        return AnchorVerificationResult(
            anchor_id=anchor.anchor_id,
            admissible=admissible,
            verification_mode=mode,
            effective_weight=anchor.weight if admissible else 0.0,
            reasons=dedup_reasons if dedup_reasons else ("OK",),
        )

    def analyze_cycles(self) -> list[CycleComponentReport]:
        """Compute Tarjan SCCs and verify external anchors for every cyclic component."""
        adj = self._justification_adjacency()
        reports: list[CycleComponentReport] = []
        for scc in self.tarjan_scc():
            scc_set = set(scc)
            is_cyclic = len(scc) > 1 or (len(scc) == 1 and scc[0] in adj.get(scc[0], set()))
            if not is_cyclic:
                reports.append(
                    CycleComponentReport(
                        nodes=scc,
                        is_cyclic=False,
                        anchored=False,
                        anchor_ids=(),
                        effective_authority_bound=0.0,
                        color_code="gray",
                        anchor_results=(),
                    )
                )
                continue

            # Determine threshold from clauses inside this cycle if configured, else default_cycle_threshold
            cycle_thresholds = [
                c.threshold
                for c in self._clauses.values()
                if c.target_id in scc_set and any(m in scc_set for m in c.members)
            ]
            req_threshold = max(cycle_thresholds) if cycle_thresholds else self._default_cycle_threshold

            anchor_results: list[AnchorVerificationResult] = []
            admissible_ids: list[str] = []
            max_weight = 0.0
            for anchor in sorted(self._anchors.values(), key=lambda a: a.anchor_id):
                if anchor.target_id in scc_set:
                    res = self.verify_external_anchor(anchor, scc_set, required_threshold=req_threshold)
                    anchor_results.append(res)
                    if res.admissible:
                        admissible_ids.append(anchor.anchor_id)
                        max_weight = max(max_weight, res.effective_weight)

            anchored = len(admissible_ids) > 0
            reports.append(
                CycleComponentReport(
                    nodes=scc,
                    is_cyclic=True,
                    anchored=anchored,
                    anchor_ids=tuple(admissible_ids),
                    effective_authority_bound=max_weight,
                    color_code="green" if anchored else "red",
                    anchor_results=tuple(anchor_results),
                )
            )
        return reports

    def recalculate(
        self,
        *,
        trigger_ids: Iterable[str] | None = None,
        reason: str = "recalculate",
    ) -> dict[str, tuple[str, str]]:
        """Bounded fixed-point recalculation of structural availability and epistemic status."""
        if not self._nodes:
            return {}

        prev_statuses = {nid: n.effective_status.value for nid, n in self._nodes.items()}

        # 1. Structural availability fixed-point over DEPENDENCY edges
        for node in self._nodes.values():
            node.structurally_available = True if node.is_fundamental_right else (not node.structural_reset_active)

        dep_edges = [r for r in self._relations if r.relation_type == EaaSRelationType.DEPENDENCY]
        for _ in range(max(len(self._nodes) + 2, 4)):
            dep_changed = False
            for rel in dep_edges:
                target = self._nodes[rel.target_id]
                if target.is_fundamental_right:
                    continue
                if not self._nodes[rel.source_id].structurally_available and target.structurally_available:
                    target.structurally_available = False
                    dep_changed = True
            if not dep_changed:
                break

        # 2. Cycle and external anchor analysis
        cycle_reports = self.analyze_cycles()
        unanchored_cyclic_nodes: set[str] = set()
        anchored_cyclic_nodes: set[str] = set()
        directly_anchored_targets: set[str] = set()
        for rep in cycle_reports:
            if not rep.is_cyclic:
                continue
            if rep.anchored:
                anchored_cyclic_nodes.update(rep.nodes)
                admissible_set = set(rep.anchor_ids)
                for aid in admissible_set:
                    directly_anchored_targets.add(self._anchors[aid].target_id)
            else:
                unanchored_cyclic_nodes.update(rep.nodes)

        clauses_by_target: dict[str, list[EaaSClause]] = defaultdict(list)
        for clause in self._clauses.values():
            clauses_by_target[clause.target_id].append(clause)

        invalidators_by_target: dict[str, list[str]] = defaultdict(list)
        for rel in self._relations:
            if rel.relation_type == EaaSRelationType.INVALIDATION:
                invalidators_by_target[rel.target_id].append(rel.source_id)

        # 3. Initial optimistic/base state before fixed-point convergence
        cur_state: dict[str, tuple[EaaSStatus, bool]] = {}
        for nid, node in self._nodes.items():
            if node.is_fundamental_right:
                cur_state[nid] = (EaaSStatus.ESTABLISHED, True)
            elif not node.structurally_available:
                cur_state[nid] = (EaaSStatus.STRUCTURALLY_UNAVAILABLE, False)
            elif node.epistemic_reset_active:
                cur_state[nid] = (EaaSStatus.UNKNOWN, False)
            elif nid in unanchored_cyclic_nodes:
                cur_state[nid] = (EaaSStatus.UNKNOWN, False)
            elif nid in directly_anchored_targets:
                cur_state[nid] = (EaaSStatus.ESTABLISHED, True)
            elif nid not in clauses_by_target:
                if node.declared_status == EaaSStatus.ESTABLISHED:
                    cur_state[nid] = (EaaSStatus.ESTABLISHED, True)
                else:
                    cur_state[nid] = (node.declared_status, False)
            else:
                cur_state[nid] = (EaaSStatus.UNKNOWN, False)

        # 4. Bounded fixed-point evaluation
        max_iters = max(len(self._nodes) * 4, 16)
        for _ in range(max_iters):
            next_state: dict[str, tuple[EaaSStatus, bool]] = {}
            admissible_nodes = {nid for nid, (st, usable) in cur_state.items() if st == EaaSStatus.ESTABLISHED and usable}
            for nid, node in self._nodes.items():
                if node.is_fundamental_right:
                    next_state[nid] = (EaaSStatus.ESTABLISHED, True)
                    continue
                if not node.structurally_available:
                    next_state[nid] = (EaaSStatus.STRUCTURALLY_UNAVAILABLE, False)
                    continue
                # Active established invalidator turns target CONTRADICTORY
                has_active_invalidation = any(inv_id in admissible_nodes for inv_id in invalidators_by_target.get(nid, ()))
                if has_active_invalidation:
                    next_state[nid] = (EaaSStatus.CONTRADICTORY, False)
                    continue
                if node.epistemic_reset_active:
                    next_state[nid] = (EaaSStatus.UNKNOWN, False)
                    continue
                if nid in unanchored_cyclic_nodes:
                    next_state[nid] = (EaaSStatus.UNKNOWN, False)
                    continue
                if nid in directly_anchored_targets:
                    next_state[nid] = (EaaSStatus.ESTABLISHED, True)
                    continue

                t_clauses = clauses_by_target.get(nid, [])
                if t_clauses:
                    any_satisfied = False
                    for clause in t_clauses:
                        present_weights = {m: w for m, w in clause.members.items() if m in admissible_nodes}
                        ok, _, _ = clause.evaluate(present_weights)
                        if ok:
                            any_satisfied = True
                            break
                    next_state[nid] = (EaaSStatus.ESTABLISHED, True) if any_satisfied else (EaaSStatus.UNKNOWN, False)
                else:
                    if node.declared_status == EaaSStatus.ESTABLISHED:
                        next_state[nid] = (EaaSStatus.ESTABLISHED, True)
                    else:
                        next_state[nid] = (node.declared_status, False)

            if next_state == cur_state:
                cur_state = next_state
                break
            cur_state = next_state

        changed: dict[str, tuple[str, str]] = {}
        for nid, (st, usable) in sorted(cur_state.items()):
            node = self._nodes[nid]
            node.effective_status = st
            node.usable_as_proof = usable
            if prev_statuses[nid] != st.value:
                changed[nid] = (prev_statuses[nid], st.value)
        return changed

    def get_node(self, node_id: str) -> EaaSNode:
        """Return node state by ID."""
        return self._nodes[node_id]

    def history_snapshot(self) -> tuple[History4DEntry, ...]:
        """Return immutable snapshot of the 4D hash-chained history."""
        return tuple(self._history_4d)

    def export_audit_dict(self) -> dict[str, Any]:
        """Export structured JSON-compatible audit report including cycle, independence, and limits."""
        cycles = self.analyze_cycles()
        return {
            "schema": "SUPELA:EaaSAudit:v1",
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "kernel_bound": self._kernel is not None,
            "history_chain_valid": self.verify_history_chain(),
            "history_entries_count": len(self._history_4d),
            "nodes": {
                nid: {
                    "kind": n.kind.value,
                    "declared_status": n.declared_status.value,
                    "effective_status": n.effective_status.value,
                    "structurally_available": n.structurally_available,
                    "usable_as_proof": n.usable_as_proof,
                    "epistemic_reset_active": n.epistemic_reset_active,
                    "structural_reset_active": n.structural_reset_active,
                    "provenance": list(n.provenance),
                    "jurisdiction": n.jurisdiction,
                    "is_fundamental_right": n.is_fundamental_right,
                    "layer": n.layer.value,
                }
                for nid, n in sorted(self._nodes.items())
            },
            "cycles": [
                {
                    "nodes": list(c.nodes),
                    "is_cyclic": c.is_cyclic,
                    "anchored": c.anchored,
                    "anchor_ids": list(c.anchor_ids),
                    "effective_authority_bound": c.effective_authority_bound,
                    "color_code": c.color_code,
                    "anchor_results": [
                        {
                            "anchor_id": r.anchor_id,
                            "admissible": r.admissible,
                            "verification_mode": r.verification_mode,
                            "effective_weight": r.effective_weight,
                            "reasons": list(r.reasons),
                        }
                        for r in c.anchor_results
                    ],
                }
                for c in cycles
            ],
            "honest_limits": [
                "Genealogical path independence detects overlap declared in graph edges; it cannot prove absence of undeclared external common causes.",
                "Without a bound HardenedSupelaKernel, ExternalAnchor.verified=True is declarative only (DECLARATIVE_ONLY_UNVERIFIED_EXTERNAL_ORIGIN).",
                "Clause weights and thresholds are domain parameters to be justified per domain, never universal scientific constants.",
            ],
        }

    def export_audit_markdown(self) -> str:
        """Export human-readable Markdown audit report."""
        data = self.export_audit_dict()
        lines = [
            "# Rapport d'audit EaaS (CTO-16)",
            "",
            f"- **Horodatage UTC** : `{data['generated_utc']}`",
            f"- **Noyau CTO raccordé** : `{data['kernel_bound']}`",
            f"- **Chaîne historique 4D valide** : `{data['history_chain_valid']}` (`{data['history_entries_count']}` entrées)",
            "",
            "## Nœuds",
            "",
            "| Nœud | Statut effectif | Disponible | Utilisable comme preuve | Juridiction | Couche |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for nid, nd in data["nodes"].items():
            lines.append(
                f"| `{nid}` | `{nd['effective_status']}` | `{nd['structurally_available']}` | "
                f"`{nd['usable_as_proof']}` | `{nd['jurisdiction']}` | `{nd['layer']}` |"
            )
        lines.extend(["", "## Composantes Tarjan (Cycles)", ""])
        for comp in data["cycles"]:
            lines.append(
                f"- `{comp['nodes']}` — cyclique=`{comp['is_cyclic']}`, ancré=`{comp['anchored']}`, "
                f"couleur=`{comp['color_code']}`, borne=`{comp['effective_authority_bound']}`"
            )
        lines.extend(["", "## Limites honnêtes", ""])
        for lim in data["honest_limits"]:
            lines.append(f"- {lim}")
        lines.append("")
        return "\n".join(lines)


def run_eaas_self_demo(output_dir: Path | None = None) -> dict[str, Any]:
    """Execute self-contained EaaS demonstration covering 4 relations, Tarjan cycles, anchors, and resets."""
    engine = EaaSEngine(default_cycle_threshold=0.7)
    engine.register_node("dignity:human", is_fundamental_right=True, jurisdiction="plural:universal")
    engine.register_node("R", provenance=("infra:sensor_bus",), jurisdiction="qc:ca")
    engine.register_node("A", provenance=("lab:alpha",), jurisdiction="qc:ca")
    engine.register_node("B", provenance=("lab:beta",), jurisdiction="eu:fr")
    engine.register_node("C", provenance=("lab:gamma",), jurisdiction="qc:ca")
    engine.register_node("X", declared_status=EaaSStatus.UNKNOWN, provenance=("counter:x",))
    engine.register_node("CYC_A", provenance=("cyc:a",))
    engine.register_node("CYC_B", provenance=("cyc:b",))
    engine.register_node("CYC_C", provenance=("cyc:c",))
    engine.register_node("CYC_D", provenance=("cyc:d",))

    engine.add_dependency("R", "Z")
    engine.add_justification("A", "Z", clause_id="CL_AB", weight=0.6, threshold=0.7, require_all=True)
    engine.add_justification("B", "Z", clause_id="CL_AB", weight=0.4, threshold=0.7, require_all=True)
    engine.add_alternative_path("C", "Z", clause_id="CL_C_ALT", weight=1.0, threshold=0.7)
    engine.add_invalidation("X", "Z")

    engine.add_justification("CYC_A", "CYC_B", clause_id="CL_CYC_AB", weight=1.0, threshold=0.7)
    engine.add_justification("CYC_B", "CYC_A", clause_id="CL_CYC_BA", weight=1.0, threshold=0.7)
    engine.add_justification("CYC_C", "CYC_D", clause_id="CL_CYC_CD", weight=1.0, threshold=0.7)
    engine.add_justification("CYC_D", "CYC_C", clause_id="CL_CYC_DC", weight=1.0, threshold=0.7)

    engine.add_external_anchor(
        ExternalAnchor(
            anchor_id="EXT-DEMO-1",
            target_id="CYC_A",
            status=EaaSStatus.ESTABLISHED,
            weight=1.0,
            provenance="demo-external-evidence",
            scope="cycle CYC_A <-> CYC_B",
            verified=True,
        )
    )

    engine.epistemic_reset("A", "demo_epistemic_reset")
    z_after_a_reset = engine.get_node("Z").effective_status.value
    if z_after_a_reset != EaaSStatus.ESTABLISHED.value:
        raise RuntimeError(f"Expected Z to remain ETABLI via C, got {z_after_a_reset}")

    report = engine.export_audit_dict()
    if not report["history_chain_valid"]:
        raise RuntimeError("EaaS 4D history hash chain invalid.")

    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "eaas_audit.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        (output_dir / "eaas_audit.md").write_text(engine.export_audit_markdown(), encoding="utf-8")

    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Supela CTO-16 EaaS Engine CLI.")
    parser.add_argument("--self-demo", action="store_true", help="Run EaaS self-demo and export audit files.")
    parser.add_argument("--output-dir", default=".", help="Directory for audit JSON/Markdown outputs.")
    args = parser.parse_args(argv)
    if args.self_demo:
        rep = run_eaas_self_demo(Path(args.output_dir))
        cyc_count = sum(1 for c in rep["cycles"] if c["is_cyclic"])
        anchored_count = sum(1 for c in rep["cycles"] if c["is_cyclic"] and c["anchored"])
        print(
            f"EAAS_DEMO_OK: nodes={len(rep['nodes'])} cyclic_sccs={cyc_count} "
            f"anchored_sccs={anchored_count} history_entries={rep['history_entries_count']} "
            f"chain_valid={rep['history_chain_valid']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
