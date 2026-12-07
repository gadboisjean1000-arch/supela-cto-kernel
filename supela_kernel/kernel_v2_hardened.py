"""Hardened Supela kernel v1.0: closes CTO-02 and CTO-03 inside the minimal pipeline."""

from __future__ import annotations

import copy
import hashlib
import hmac
import secrets
import threading
import time
import urllib.parse
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Callable

from .execution_boundary import (
    SHELL_META_TOKENS,
    check_dynamic_exec_flags,
    fs_target_within_scope,
    normalize_cmd_target,
    normalize_fs_target,
)
from .information_gain import (
    bayesian_information_update,
    evaluate_relational_information_gain,
)
from .models import (
    ActionRequest,
    AIOpinion,
    AIStance,
    AuthorityDecision,
    AuthorityOriginBreach,
    AuthorityRecord,
    AuthorityVerdict,
    CapabilityGrantRecord,
    CollusionSignal,
    Delta,
    EmergenceStatus,
    EpistemicStatus,
    Event,
    EventKind,
    ExecutionRejectedError,
    GateDecision,
    GrantRecord,
    InformationGainRecord,
    PermissionRecord,
    PrincipalRecord,
    ProofRecord,
    PropositionRecord,
    RelationRecord,
    RuleRecord,
    SourceRecord,
    SourceStatus,
    TraceEntry,
    Verdict,
    canonical_json,
    sha256_hex,
)
from .persistence import SQLiteKernelStore
from .relational_emergence import evaluate_possibility_difference


def _dedup_nonempty_strings(items: Any) -> list[str]:
    """Return ordered unique non-empty strings from an iterable."""
    if not isinstance(items, (list, tuple, set)):
        return []
    seen: set[str] = set()
    result: list[str] = []
    for raw in items:
        s = str(raw).strip()
        if s and s not in seen:
            seen.add(s)
            result.append(s)
    return result


class HardenedSupelaKernel:
    """Hardened minimal kernel: Événement -> État -> Δ -> Γ -> Π₀ -> Gate -> Décision -> Trace."""

    REQUIRED_RULES: tuple[str, ...] = (
        "rule:independent_proof",
        "rule:separation_of_duties",
        "rule:scope_binding",
        "rule:pi0_non_resurrection",
        "rule:epistemic_boundary",
        "rule:relational_emergence",
        "rule:ai_governance_boundary",
        "rule:capability_not_permission",
    )

    def __init__(
        self,
        *,
        storage_path: str | Path | None = None,
        clock: Callable[[], float] | None = None,
        decision_ttl_seconds: float | None = 60.0,
        require_registered_principals: bool = False,
        require_attested_governance: bool = False,
        require_dpapi: bool = True,
        hmac_secret: bytes | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._clock: Callable[[], float] = clock or time.time
        self._decision_ttl_seconds: float | None = decision_ttl_seconds
        self._require_registered_principals: bool = require_registered_principals
        self._require_attested_governance: bool = require_attested_governance
        if hmac_secret is not None:
            if not isinstance(hmac_secret, (bytes, bytearray)) or len(hmac_secret) < 16:
                raise ValueError("External hmac_secret must be bytes of length >= 16.")
            resolved_hmac = bytes(hmac_secret)
            external_secret: bytes | None = resolved_hmac
        else:
            resolved_hmac = secrets.token_bytes(32)
            external_secret = None
        self._store: SQLiteKernelStore | None = (
            SQLiteKernelStore(
                storage_path,
                require_dpapi=require_dpapi,
                external_hmac_secret=external_secret,
            )
            if storage_path is not None
            else None
        )

        self._hmac_secret: bytes = resolved_hmac
        self._epoch: int = 0
        self._suspended: bool = False
        self._sources: dict[str, SourceRecord] = {}
        self._proofs: dict[str, ProofRecord] = {}
        self._authorities: dict[str, AuthorityRecord] = {}
        self._delegated_authorities: dict[str, AuthorityRecord] = {}
        self._permissions: dict[str, PermissionRecord] = {}
        self._ai_opinions: list[AIOpinion] = []
        self._principals: dict[str, PrincipalRecord] = {}
        self._propositions: dict[str, PropositionRecord] = {}
        self._relations: dict[str, RelationRecord] = {}
        self._grants: dict[str, GrantRecord] = {}
        self._capability_grants: dict[str, CapabilityGrantRecord] = {}
        self._information_evaluations: dict[str, InformationGainRecord] = {}
        self._ai_tainted_principals: set[str] = set()
        self._ai_tainted_fingerprints: set[str] = set()
        self._collusion_signals: list[CollusionSignal] = []
        self._rules: dict[str, RuleRecord] = {
            "rule:independent_proof": RuleRecord(
                rule_id="rule:independent_proof",
                version=1,
                description="Source != Verite != Preuve; AI consensus cannot replace verified proof.",
            ),
            "rule:separation_of_duties": RuleRecord(
                rule_id="rule:separation_of_duties",
                version=1,
                description="Actor, Authority issuer, and Proof verifier must be pairwise distinct.",
            ),
            "rule:scope_binding": RuleRecord(
                rule_id="rule:scope_binding",
                version=1,
                description="Authority, Permission, and Proof must all bind to request (action, resource).",
            ),
            "rule:pi0_non_resurrection": RuleRecord(
                rule_id="rule:pi0_non_resurrection",
                version=1,
                description="Pi0 suspends root and delegated power; ordinary grants cannot lift Pi0.",
            ),
            "rule:epistemic_boundary": RuleRecord(
                rule_id="rule:epistemic_boundary",
                version=1,
                description="Ouverture maximale des possibles + frontiere stricte sur l'etabli; provenance conservee sans propriete du devenir.",
            ),
            "rule:relational_emergence": RuleRecord(
                rule_id="rule:relational_emergence",
                version=1,
                description="Emergence relationnelle != insuffisance individuelle; P(A,B,R|C) \\ (P(A|C) U P(B|C)) != vide sans diminution ni heritage silencieux.",
            ),
            "rule:ai_governance_boundary": RuleRecord(
                rule_id="rule:ai_governance_boundary",
                version=1,
                description="AI forbidden as authority issuer, final proof verifier, Pi0 lifter, or attester; anti-laundering and P-3 collusion signals.",
            ),
            "rule:capability_not_permission": RuleRecord(
                rule_id="rule:capability_not_permission",
                version=1,
                description="Capacite d'executer != Permission d'executer; verifiable grant origin and exact scope required fail-closed.",
            ),
        }
        self._history: list[dict[str, Any]] = []
        self._trace: list[TraceEntry] = []
        self._consumed_decisions: set[str] = set()
        self._executed_actions: list[str] = []

        if self._store is not None:
            try:
                loaded = self._store.load_and_verify()
                if loaded is not None:
                    self._restore_from_loaded(loaded)
                else:
                    self._persist_unlocked()
            except Exception:
                self._store.close()
                self._store = None
                raise

    def _restore_from_loaded(self, loaded: dict[str, Any]) -> None:
        eff = loaded["effective_state"]
        self._hmac_secret = loaded["hmac_secret"]
        self._epoch = loaded["epoch"]
        self._suspended = loaded["suspended"]
        self._sources = {
            k: SourceRecord(
                source_id=v["source_id"],
                origin=v["origin"],
                status=SourceStatus(v["status"]),
            )
            for k, v in eff["sources"].items()
        }
        self._proofs = {
            k: ProofRecord(
                proof_id=v["proof_id"],
                source_id=v["source_id"],
                verifier_id=v["verifier_id"],
                action=v["action"],
                resource=v["resource"],
                claim=v["claim"],
                verified=bool(v["verified"]),
                expires_at=v.get("expires_at"),
            )
            for k, v in eff["proofs"].items()
        }
        self._authorities = {
            k: AuthorityRecord(**v) for k, v in eff["authorities"].items()
        }
        self._delegated_authorities = {
            k: AuthorityRecord(**v) for k, v in eff["delegated_authorities"].items()
        }
        self._permissions = {
            k: PermissionRecord(**v) for k, v in eff["permissions"].items()
        }
        self._ai_opinions = [
            AIOpinion(
                ai_id=op["ai_id"],
                stance=AIStance(op["stance"]),
                source_id=op["source_id"],
                timestamp=op.get("timestamp"),
            )
            for op in eff["ai_opinions"]
        ]
        self._principals = {
            k: PrincipalRecord(
                principal_id=v["principal_id"],
                key_fingerprint=v["key_fingerprint"],
                role=v["role"],
                active=bool(v.get("active", True)),
                attested_by=v.get("attested_by"),
                provider_id=v.get("provider_id"),
                model_family=v.get("model_family"),
            )
            for k, v in eff.get("principals", {}).items()
        }
        self._propositions = {
            k: PropositionRecord(
                proposition_id=v["proposition_id"],
                statement=v["statement"],
                status=EpistemicStatus(v["status"]),
                provenance=list(v["provenance"]),
                origin_ids=list(v["origin_ids"]),
                parent_proposition_ids=list(v.get("parent_proposition_ids", [])),
                linked_proof_id=v.get("linked_proof_id"),
                history=copy.deepcopy(v.get("history", [])),
            )
            for k, v in eff.get("propositions", {}).items()
        }
        self._relations = {
            k: RelationRecord(
                relation_id=v["relation_id"],
                entity_a=v["entity_a"],
                entity_b=v["entity_b"],
                relation_type=v["relation_type"],
                description=v["description"],
                status=EmergenceStatus(v["status"]),
                conditions_hash=v.get("conditions_hash"),
                conditions=copy.deepcopy(v.get("conditions")),
                possibilities_a=list(v.get("possibilities_a", [])),
                possibilities_b=list(v.get("possibilities_b", [])),
                possibilities_relation=list(v.get("possibilities_relation", [])),
                emergent_witnesses=list(v.get("emergent_witnesses", [])),
                linked_proposition_id=v.get("linked_proposition_id"),
                independence_attested=bool(v.get("independence_attested", False)),
                history=copy.deepcopy(v.get("history", [])),
            )
            for k, v in eff.get("relations", {}).items()
        }
        self._ai_tainted_principals = set(eff.get("ai_tainted_principals", []))
        self._ai_tainted_fingerprints = set(eff.get("ai_tainted_fingerprints", []))
        self._grants = {
            k: GrantRecord(**v) for k, v in eff.get("grants", {}).items()
        }
        self._capability_grants = {
            k: CapabilityGrantRecord(**v) for k, v in eff.get("capability_grants", {}).items()
        }
        self._information_evaluations = {
            k: InformationGainRecord(**v) for k, v in eff.get("information_evaluations", {}).items()
        }
        self._collusion_signals = [
            CollusionSignal(
                signal_id=s["signal_id"],
                kind=s["kind"],
                severity=s["severity"],
                entity_ids=tuple(s["entity_ids"]),
                evidence=copy.deepcopy(s.get("evidence", {})),
                note=s.get("note", "SIGNAL_ONLY_NOT_INDEPENDENCE_PROOF"),
            )
            for s in eff.get("collusion_signals", [])
        ]
        self._rules = {
            k: RuleRecord(**v) for k, v in eff["rules"].items()
        }
        self._history = loaded["history"]
        self._trace = loaded["trace"]
        self._consumed_decisions = loaded["consumed_decisions"]
        self._executed_actions = loaded["executed_actions"]

    def _persist_unlocked(self) -> None:
        if self._store is None:
            return
        eff = self._effective_state_dict()
        self._store.save_full_state(
            epoch=self._epoch,
            suspended=self._suspended,
            hmac_secret=self._hmac_secret,
            state_hash=sha256_hex(canonical_json(eff)),
            effective_state=eff,
            history=self._history,
            trace=self._trace,
            consumed_decisions=self._consumed_decisions,
            executed_actions=self._executed_actions,
        )

    def close(self) -> None:
        """Close backing persistent store if configured."""
        with self._lock:
            if self._store is not None:
                self._store.close()
                self._store = None

    def _effective_state_dict(self) -> dict[str, Any]:
        return {
            "suspended": self._suspended,
            "sources": {k: vars(v) for k, v in sorted(self._sources.items())},
            "proofs": {k: vars(v) for k, v in sorted(self._proofs.items())},
            "authorities": {k: vars(v) for k, v in sorted(self._authorities.items())},
            "delegated_authorities": {
                k: vars(v) for k, v in sorted(self._delegated_authorities.items())
            },
            "permissions": {k: vars(v) for k, v in sorted(self._permissions.items())},
            "ai_opinions": [vars(op) for op in self._ai_opinions],
            "principals": {k: vars(v) for k, v in sorted(self._principals.items())},
            "propositions": {
                k: {
                    "proposition_id": pr.proposition_id,
                    "statement": pr.statement,
                    "status": pr.status.value,
                    "provenance": list(pr.provenance),
                    "origin_ids": list(pr.origin_ids),
                    "parent_proposition_ids": list(pr.parent_proposition_ids),
                    "linked_proof_id": pr.linked_proof_id,
                    "history": pr.history,
                }
                for k, pr in sorted(self._propositions.items())
            },
            "relations": {
                k: {
                    "relation_id": rel.relation_id,
                    "entity_a": rel.entity_a,
                    "entity_b": rel.entity_b,
                    "relation_type": rel.relation_type,
                    "description": rel.description,
                    "status": rel.status.value,
                    "conditions_hash": rel.conditions_hash,
                    "conditions": copy.deepcopy(rel.conditions),
                    "possibilities_a": list(rel.possibilities_a),
                    "possibilities_b": list(rel.possibilities_b),
                    "possibilities_relation": list(rel.possibilities_relation),
                    "emergent_witnesses": list(rel.emergent_witnesses),
                    "linked_proposition_id": rel.linked_proposition_id,
                    "independence_attested": rel.independence_attested,
                    "history": rel.history,
                }
                for k, rel in sorted(self._relations.items())
            },
            "ai_tainted_principals": sorted(self._ai_tainted_principals),
            "ai_tainted_fingerprints": sorted(self._ai_tainted_fingerprints),
            "grants": {k: vars(v) for k, v in sorted(self._grants.items())},
            "capability_grants": {k: vars(v) for k, v in sorted(self._capability_grants.items())},
            "information_evaluations": {
                k: vars(v) for k, v in sorted(self._information_evaluations.items())
            },
            "collusion_signals": [
                {
                    "signal_id": s.signal_id,
                    "kind": s.kind,
                    "severity": s.severity,
                    "entity_ids": list(s.entity_ids),
                    "evidence": copy.deepcopy(s.evidence),
                    "note": s.note,
                }
                for s in self._collusion_signals
            ],
            "rules": {
                k: {
                    "rule_id": r.rule_id,
                    "version": r.version,
                    "description": r.description,
                    "status": r.status,
                    "history": r.history,
                }
                for k, r in sorted(self._rules.items())
            },
        }

    def state_hash(self) -> str:
        """Compute canonical SHA-256 hash of current internal effective state."""
        with self._lock:
            return sha256_hex(canonical_json(self._effective_state_dict()))

    @property
    def epoch(self) -> int:
        with self._lock:
            return self._epoch

    @property
    def suspended(self) -> bool:
        with self._lock:
            return self._suspended

    def state_snapshot(self) -> dict[str, Any]:
        """Return an isolated deep copy of internal state (prevents aliasing/mutation bypass)."""
        with self._lock:
            return copy.deepcopy(self._effective_state_dict())

    def history_snapshot(self) -> list[dict[str, Any]]:
        """Return an isolated deep copy of the monotonic event history."""
        with self._lock:
            return copy.deepcopy(self._history)

    def trace_snapshot(self) -> list[TraceEntry]:
        """Return an isolated copy of the hash-chained trace."""
        with self._lock:
            return list(self._trace)

    def executed_actions_snapshot(self) -> list[str]:
        """Return a copy of executed action IDs."""
        with self._lock:
            return list(self._executed_actions)

    def collusion_signals_snapshot(self) -> list[CollusionSignal]:
        """Return an isolated copy of recorded P-3 collusion/correlation signals."""
        with self._lock:
            return list(self._collusion_signals)

    def verify_trace_chain(self) -> bool:
        """Verify cryptographic hash chaining across the entire trace."""
        with self._lock:
            prev = "0" * 64
            for entry in self._trace:
                if entry.prev_trace_hash != prev:
                    return False
                expected = sha256_hex(
                    canonical_json(
                        {
                            "seq": entry.seq,
                            "stage": entry.stage,
                            "ref_id": entry.event_or_request_id,
                            "outcome": entry.outcome,
                            "state_hash": entry.state_hash,
                            "prev_trace_hash": entry.prev_trace_hash,
                            "details": entry.details,
                        }
                    )
                )
                if not hmac.compare_digest(entry.trace_hash, expected):
                    return False
                prev = entry.trace_hash
            return True

    def _sign_decision(
        self,
        decision_id: str,
        request_hash: str,
        verdict: Verdict,
        reasons: tuple[str, ...],
        state_epoch: int,
        state_hash: str,
        issued_at: float,
        expires_at: float | None,
    ) -> str:
        msg = canonical_json(
            {
                "decision_id": decision_id,
                "request_hash": request_hash,
                "verdict": verdict.value,
                "reasons": list(reasons),
                "state_epoch": state_epoch,
                "state_hash": state_hash,
                "issued_at": issued_at,
                "expires_at": expires_at,
            }
        ).encode("utf-8")
        return hmac.new(self._hmac_secret, msg, hashlib.sha256).hexdigest()

    def _append_trace(self, stage: str, ref_id: str, outcome: str, details: dict[str, Any]) -> None:
        prev_hash = self._trace[-1].trace_hash if self._trace else "0" * 64
        s_hash = sha256_hex(canonical_json(self._effective_state_dict()))
        seq = len(self._trace) + 1
        safe_details = copy.deepcopy(details)
        t_hash = sha256_hex(
            canonical_json(
                {
                    "seq": seq,
                    "stage": stage,
                    "ref_id": ref_id,
                    "outcome": outcome,
                    "state_hash": s_hash,
                    "prev_trace_hash": prev_hash,
                    "details": safe_details,
                }
            )
        )
        self._trace.append(
            TraceEntry(
                seq=seq,
                stage=stage,
                event_or_request_id=ref_id,
                outcome=outcome,
                state_hash=s_hash,
                prev_trace_hash=prev_hash,
                trace_hash=t_hash,
                details=safe_details,
            )
        )

    def apply_event(self, event: Event) -> Delta:
        """Process an immutable Event -> État -> Δ -> Trace with strict history preservation."""
        with self._lock:
            p = copy.deepcopy(event.payload)
            if event.kind == EventKind.APPLY_PI0:
                return self.apply_pi0(reason=str(p.get("reason", "operational_zero")))

            before_hash = sha256_hex(canonical_json(self._effective_state_dict()))
            before_history = copy.deepcopy(self._history)
            changed: list[str] = []

            if event.kind == EventKind.REGISTER_SOURCE:
                status = SourceStatus(p.get("status", SourceStatus.ACTIVE.value))
                self._sources[p["source_id"]] = SourceRecord(
                    source_id=p["source_id"],
                    origin=p.get("origin", "unknown"),
                    status=status,
                )
                changed.append("Source")

            elif event.kind == EventKind.REFUTE_SOURCE:
                sid = p["source_id"]
                if sid not in self._sources:
                    raise KeyError(f"Unknown source: {sid}")
                self._sources[sid].status = SourceStatus.REFUTED
                changed.append("Source")
                reopened_any = False
                for prop in self._propositions.values():
                    if prop.status == EpistemicStatus.ESTABLISHED and prop.linked_proof_id is not None:
                        linked_proof = self._proofs.get(prop.linked_proof_id)
                        if linked_proof is not None and linked_proof.source_id == sid:
                            prop.history.append(
                                {
                                    "event_id": event.event_id,
                                    "action": "REOPENED_SOURCE_REFUTED",
                                    "from_status": EpistemicStatus.ESTABLISHED.value,
                                    "to_status": EpistemicStatus.HYPOTHETICAL.value,
                                    "refuted_source_id": sid,
                                    "previous_proof_id": prop.linked_proof_id,
                                }
                            )
                            prop.status = EpistemicStatus.HYPOTHETICAL
                            prop.linked_proof_id = None
                            reopened_any = True
                if reopened_any:
                    changed.append("Proposition")

            elif event.kind == EventKind.SUBMIT_PROOF:
                verifier_id = str(p["verifier_id"])
                gov_reasons = self._governance_principal_reasons(verifier_id, "PROOF_VERIFIER")
                if gov_reasons:
                    raise ValueError(f"SUBMIT_PROOF rejected: {', '.join(gov_reasons)}")
                expires_at = p.get("expires_at")
                self._proofs[p["proof_id"]] = ProofRecord(
                    proof_id=p["proof_id"],
                    source_id=p["source_id"],
                    verifier_id=verifier_id,
                    action=p["action"],
                    resource=p["resource"],
                    claim=p.get("claim", ""),
                    verified=bool(p.get("verified", True)),
                    expires_at=float(expires_at) if expires_at is not None else None,
                )
                changed.append("Preuve")

            elif event.kind == EventKind.GRANT_AUTHORITY:
                issuer_id = str(p["issuer_id"])
                gov_reasons = self._governance_principal_reasons(issuer_id, "AUTHORITY_ISSUER")
                if gov_reasons:
                    raise ValueError(f"GRANT_AUTHORITY rejected: {', '.join(gov_reasons)}")
                self._authorities[p["authority_id"]] = AuthorityRecord(
                    authority_id=p["authority_id"],
                    actor_id=p["actor_id"],
                    issuer_id=issuer_id,
                    action=p["action"],
                    resource=p["resource"],
                    active=True,
                    parent_authority_id=p.get("parent_authority_id"),
                )
                changed.append("Autorite")

            elif event.kind == EventKind.DELEGATE_AUTHORITY:
                issuer_id = str(p["issuer_id"])
                gov_reasons = self._governance_principal_reasons(issuer_id, "AUTHORITY_ISSUER")
                if gov_reasons:
                    raise ValueError(f"DELEGATE_AUTHORITY rejected: {', '.join(gov_reasons)}")
                parent_id = p["parent_authority_id"]
                if parent_id not in self._authorities and parent_id not in self._delegated_authorities:
                    raise KeyError(f"Parent authority not found: {parent_id}")
                self._delegated_authorities[p["authority_id"]] = AuthorityRecord(
                    authority_id=p["authority_id"],
                    actor_id=p["actor_id"],
                    issuer_id=issuer_id,
                    action=p["action"],
                    resource=p["resource"],
                    active=True,
                    parent_authority_id=parent_id,
                )
                changed.append("AutoriteDeleguee")

            elif event.kind == EventKind.GRANT_PERMISSION:
                self._permissions[p["permission_id"]] = PermissionRecord(
                    permission_id=p["permission_id"],
                    actor_id=p["actor_id"],
                    action=p["action"],
                    resource=p["resource"],
                    granted=True,
                )
                changed.append("Permission")

            elif event.kind == EventKind.REVOKE_PERMISSION:
                pid = p["permission_id"]
                if pid not in self._permissions:
                    raise KeyError(f"Unknown permission: {pid}")
                self._permissions[pid].granted = False
                changed.append("Permission")

            elif event.kind == EventKind.RECORD_AI_OPINION:
                ai_id = str(p["ai_id"])
                stance = AIStance(p["stance"])
                source_id = str(p["source_id"])
                ts = float(p["timestamp"]) if p.get("timestamp") is not None else float(self._clock())
                prior_opinions = list(self._ai_opinions)
                self._ai_opinions.append(
                    AIOpinion(
                        ai_id=ai_id,
                        stance=stance,
                        source_id=source_id,
                        timestamp=ts,
                    )
                )
                changed.append("IA")

                burst_peers = [
                    op.ai_id
                    for op in prior_opinions
                    if op.source_id == source_id
                    and op.stance == stance
                    and op.ai_id != ai_id
                    and op.timestamp is not None
                    and abs(ts - op.timestamp) <= 5.0
                ]
                if burst_peers:
                    self._emit_collusion_signal(
                        kind="SYNCHRONIZED_AI_OPINION_BURST",
                        severity="WARNING",
                        entity_ids=tuple(sorted({ai_id, *burst_peers})),
                        evidence={
                            "source_id": source_id,
                            "stance": stance.value,
                            "window_seconds": 5.0,
                        },
                    )
                cur_prec = self._principals.get(ai_id)
                if cur_prec is not None:
                    for op in prior_opinions:
                        if op.source_id != source_id or op.stance != stance or op.ai_id == ai_id:
                            continue
                        peer_prec = self._principals.get(op.ai_id)
                        if peer_prec is None:
                            continue
                        if (
                            cur_prec.provider_id
                            and peer_prec.provider_id
                            and cur_prec.provider_id.strip().lower() == peer_prec.provider_id.strip().lower()
                        ):
                            self._emit_collusion_signal(
                                kind="SAME_PROVIDER_DECLARED",
                                severity="HIGH",
                                entity_ids=tuple(sorted((ai_id, op.ai_id))),
                                evidence={"provider_id": cur_prec.provider_id, "source_id": source_id},
                            )
                        if (
                            cur_prec.model_family
                            and peer_prec.model_family
                            and cur_prec.model_family.strip().lower() == peer_prec.model_family.strip().lower()
                        ):
                            self._emit_collusion_signal(
                                kind="SAME_MODEL_FAMILY_DECLARED",
                                severity="HIGH",
                                entity_ids=tuple(sorted((ai_id, op.ai_id))),
                                evidence={"model_family": cur_prec.model_family, "source_id": source_id},
                            )

            elif event.kind == EventKind.REGISTER_PRINCIPAL:
                pid = str(p["principal_id"]).strip()
                key_fp = str(p["key_fingerprint"]).strip()
                role = str(p.get("role", "generic")).strip()
                attested_raw = p.get("attested_by")
                attested_by = str(attested_raw).strip() if attested_raw is not None and str(attested_raw).strip() else None
                provider_raw = p.get("provider_id")
                provider_id = str(provider_raw).strip() if provider_raw is not None and str(provider_raw).strip() else None
                family_raw = p.get("model_family")
                model_family = str(family_raw).strip() if family_raw is not None and str(family_raw).strip() else None

                if role.lower() != "ai" and (
                    pid in self._ai_tainted_principals or key_fp in self._ai_tainted_fingerprints
                ):
                    raise ValueError(
                        f"AI_ROLE_LAUNDERING_FORBIDDEN: principal '{pid}' or key_fingerprint is permanently AI-tainted."
                    )

                if attested_by is not None:
                    if attested_by == pid:
                        raise ValueError("SELF_ATTESTATION_FORBIDDEN: principal cannot attest itself.")
                    if self._is_ai_principal(attested_by):
                        raise ValueError("AI_ATTESTATION_FORBIDDEN: AI principal cannot attest governance identity.")
                    att_prec = self._principals.get(attested_by)
                    if att_prec is not None:
                        if not att_prec.active:
                            raise ValueError("ATTESTER_INACTIVE: attester principal is inactive.")
                        if att_prec.key_fingerprint == key_fp:
                            raise ValueError("SYBIL_ATTESTATION_COLLUSION: attester shares key fingerprint.")

                if role.lower() == "ai":
                    self._ai_tainted_principals.add(pid)
                    self._ai_tainted_fingerprints.add(key_fp)

                self._principals[pid] = PrincipalRecord(
                    principal_id=pid,
                    key_fingerprint=key_fp,
                    role=role,
                    active=bool(p.get("active", True)),
                    attested_by=attested_by,
                    provider_id=provider_id,
                    model_family=model_family,
                )
                changed.append("Principal")

            elif event.kind == EventKind.REVOKE_PRINCIPAL:
                pid = p["principal_id"]
                if pid not in self._principals:
                    raise KeyError(f"Unknown principal: {pid}")
                self._principals[pid].active = False
                changed.append("Principal")

            elif event.kind == EventKind.LIFT_PI0:
                auth_id = p.get("authority_id", "")
                proof_id = p.get("proof_id", "")
                auth = self._authorities.get(auth_id)
                proof = self._proofs.get(proof_id)
                src = self._sources.get(proof.source_id) if proof is not None else None
                valid_lift = (
                    auth is not None
                    and auth.active
                    and auth.action == "lift_pi0"
                    and proof is not None
                    and proof.verified
                    and proof.action == "lift_pi0"
                    and src is not None
                    and src.status == SourceStatus.ACTIVE
                    and len({auth.actor_id, auth.issuer_id, proof.verifier_id}) == 3
                )
                if not valid_lift:
                    raise ValueError(
                        "LIFT_PI0 rejected: requires active lift authority, verified proof, and 3-party separation."
                    )
                assert auth is not None and proof is not None
                lift_gov_reasons = (
                    self._governance_principal_reasons(auth.actor_id, "PI0_LIFTER")
                    + self._governance_principal_reasons(auth.issuer_id, "AUTHORITY_ISSUER")
                    + self._governance_principal_reasons(proof.verifier_id, "PROOF_VERIFIER")
                )
                if lift_gov_reasons:
                    raise ValueError(f"LIFT_PI0 rejected: {', '.join(dict.fromkeys(lift_gov_reasons))}")
                if self._suspended:
                    self._suspended = False
                    changed.append("Suspension")

            elif event.kind == EventKind.SUSPEND_RULE:
                rid = p["rule_id"]
                if rid not in self._rules:
                    raise KeyError(f"Unknown rule: {rid}")
                rule = self._rules[rid]
                rule.history.append(
                    {
                        "version": rule.version,
                        "description": rule.description,
                        "status": rule.status,
                        "event_id": event.event_id,
                        "reason": p.get("reason", "rule_suspended"),
                    }
                )
                rule.status = "SUSPENDED"
                changed.append("Regle")

            elif event.kind == EventKind.REVISE_RULE:
                rid = p["rule_id"]
                if rid not in self._rules:
                    raise KeyError(f"Unknown rule: {rid}")
                rule = self._rules[rid]
                rule.history.append(
                    {
                        "version": rule.version,
                        "description": rule.description,
                        "status": rule.status,
                        "event_id": event.event_id,
                        "reason": p.get("reason", "rule_revised"),
                    }
                )
                rule.version += 1
                rule.description = str(p["new_description"])
                rule.status = "ACTIVE"
                changed.append("Regle")

            elif event.kind == EventKind.RECORD_PROPOSITION:
                prop_id = str(p["proposition_id"])
                if prop_id in self._propositions:
                    raise ValueError(f"Proposition already exists (immutable provenance): {prop_id}")
                status = EpistemicStatus(p.get("status", EpistemicStatus.POSITED.value))
                if status == EpistemicStatus.ESTABLISHED:
                    raise ValueError(
                        "Cannot record proposition directly as ESTABLISHED; must cross verification boundary via PROMOTE_PROPOSITION."
                    )
                provenance = _dedup_nonempty_strings(p.get("provenance"))
                origin_ids = _dedup_nonempty_strings(p.get("origin_ids"))
                if not provenance:
                    raise ValueError("RECORD_PROPOSITION requires non-empty provenance.")
                if not origin_ids:
                    raise ValueError("RECORD_PROPOSITION requires non-empty origin_ids.")
                self._propositions[prop_id] = PropositionRecord(
                    proposition_id=prop_id,
                    statement=str(p["statement"]),
                    status=status,
                    provenance=provenance,
                    origin_ids=origin_ids,
                    parent_proposition_ids=[],
                    linked_proof_id=None,
                    history=[
                        {
                            "event_id": event.event_id,
                            "action": "RECORDED",
                            "status": status.value,
                            "provenance": list(provenance),
                            "origin_ids": list(origin_ids),
                        }
                    ],
                )
                changed.append("Proposition")

            elif event.kind == EventKind.DERIVE_PROPOSITION:
                prop_id = str(p["proposition_id"])
                if prop_id in self._propositions:
                    raise ValueError(f"Proposition already exists (immutable provenance): {prop_id}")
                parent_ids = _dedup_nonempty_strings(p.get("parent_proposition_ids"))
                if not parent_ids:
                    raise ValueError("DERIVE_PROPOSITION requires non-empty parent_proposition_ids.")
                for parent_id in parent_ids:
                    if parent_id not in self._propositions:
                        raise KeyError(f"Unknown parent proposition: {parent_id}")
                status = EpistemicStatus(p.get("status", EpistemicStatus.EMERGENT.value))
                if status == EpistemicStatus.ESTABLISHED:
                    raise ValueError(
                        "Cannot derive proposition directly as ESTABLISHED; must cross verification boundary via PROMOTE_PROPOSITION."
                    )
                origin_ids = _dedup_nonempty_strings(p.get("origin_ids"))
                if not origin_ids:
                    raise ValueError("DERIVE_PROPOSITION requires non-empty origin_ids.")
                inherited: list[str] = []
                for parent_id in parent_ids:
                    inherited.extend(self._propositions[parent_id].provenance)
                inherited.extend(_dedup_nonempty_strings(p.get("provenance")))
                combined_provenance = _dedup_nonempty_strings(inherited)
                self._propositions[prop_id] = PropositionRecord(
                    proposition_id=prop_id,
                    statement=str(p["statement"]),
                    status=status,
                    provenance=combined_provenance,
                    origin_ids=origin_ids,
                    parent_proposition_ids=parent_ids,
                    linked_proof_id=None,
                    history=[
                        {
                            "event_id": event.event_id,
                            "action": "DERIVED",
                            "status": status.value,
                            "parent_proposition_ids": list(parent_ids),
                            "provenance": list(combined_provenance),
                            "origin_ids": list(origin_ids),
                        }
                    ],
                )
                changed.append("Proposition")

            elif event.kind == EventKind.PROMOTE_PROPOSITION:
                prop_id = str(p["proposition_id"])
                if prop_id not in self._propositions:
                    raise KeyError(f"Unknown proposition: {prop_id}")
                prop = self._propositions[prop_id]
                proof_id = str(p.get("proof_id", ""))
                proof = self._proofs.get(proof_id)
                now = float(self._clock())
                if proof is None or not proof.verified:
                    raise ValueError("PROMOTE_PROPOSITION rejected: requires an existing verified proof.")
                if proof.expires_at is not None and now > proof.expires_at:
                    raise ValueError("PROMOTE_PROPOSITION rejected: proof has expired.")
                src = self._sources.get(proof.source_id)
                if src is None or src.status != SourceStatus.ACTIVE:
                    raise ValueError("PROMOTE_PROPOSITION rejected: proof source must exist and be ACTIVE.")
                if proof.verifier_id in prop.origin_ids:
                    raise ValueError("PROMOTE_PROPOSITION rejected: origin cannot self-certify its own proposition.")
                gov_reasons = self._governance_principal_reasons(proof.verifier_id, "PROOF_VERIFIER")
                if gov_reasons:
                    raise ValueError(f"PROMOTE_PROPOSITION rejected: {', '.join(gov_reasons)}")
                verifier_prec = self._principals.get(proof.verifier_id)
                if verifier_prec is not None:
                    if not verifier_prec.active:
                        raise ValueError("PROMOTE_PROPOSITION rejected: verifier principal is inactive.")
                    for oid in prop.origin_ids:
                        origin_prec = self._principals.get(oid)
                        if (
                            origin_prec is not None
                            and origin_prec.key_fingerprint == verifier_prec.key_fingerprint
                        ):
                            raise ValueError(
                                "PROMOTE_PROPOSITION rejected: Sybil key collision between origin and verifier."
                            )
                prev_status = prop.status.value
                prop.history.append(
                    {
                        "event_id": event.event_id,
                        "action": "PROMOTED",
                        "from_status": prev_status,
                        "to_status": EpistemicStatus.ESTABLISHED.value,
                        "proof_id": proof.proof_id,
                        "verifier_id": proof.verifier_id,
                    }
                )
                prop.status = EpistemicStatus.ESTABLISHED
                prop.linked_proof_id = proof.proof_id
                changed.append("Proposition")

            elif event.kind == EventKind.CONTEST_PROPOSITION:
                prop_id = str(p["proposition_id"])
                if prop_id not in self._propositions:
                    raise KeyError(f"Unknown proposition: {prop_id}")
                prop = self._propositions[prop_id]
                prev_status = prop.status.value
                prop.history.append(
                    {
                        "event_id": event.event_id,
                        "action": "CONTESTED",
                        "from_status": prev_status,
                        "to_status": EpistemicStatus.HYPOTHETICAL.value,
                        "contester_id": str(p.get("contester_id", "unknown")),
                        "reason": str(p.get("reason", "proposition_contested")),
                    }
                )
                prop.status = EpistemicStatus.HYPOTHETICAL
                prop.linked_proof_id = None
                changed.append("Proposition")

            elif event.kind == EventKind.REGISTER_RELATION:
                rel_id = str(p["relation_id"]).strip()
                if not rel_id:
                    raise ValueError("REGISTER_RELATION requires non-empty relation_id.")
                if rel_id in self._relations:
                    raise ValueError(f"Relation already exists: {rel_id}")
                entity_a = str(p["entity_a"]).strip()
                entity_b = str(p["entity_b"]).strip()
                if not entity_a or not entity_b:
                    raise ValueError("REGISTER_RELATION requires non-empty entity_a and entity_b.")
                self._check_pair_independence(entity_a, entity_b)
                relation_type = str(p.get("relation_type", "autonomous_relation")).strip() or "autonomous_relation"
                description = str(p.get("description", ""))
                self._relations[rel_id] = RelationRecord(
                    relation_id=rel_id,
                    entity_a=entity_a,
                    entity_b=entity_b,
                    relation_type=relation_type,
                    description=description,
                    status=EmergenceStatus.CANDIDATE,
                    independence_attested=self._compute_relation_independence_attested(entity_a, entity_b),
                    history=[
                        {
                            "event_id": event.event_id,
                            "action": "REGISTERED",
                            "status": EmergenceStatus.CANDIDATE.value,
                            "entity_a": entity_a,
                            "entity_b": entity_b,
                            "relation_type": relation_type,
                        }
                    ],
                )
                self._detect_pair_collusion_signals(rel_id, entity_a, entity_b)
                changed.append("Relation")

            elif event.kind == EventKind.TEST_RELATIONAL_EMERGENCE:
                rel_id = str(p["relation_id"]).strip()
                if rel_id not in self._relations:
                    raise KeyError(f"Unknown relation: {rel_id}")
                rel = self._relations[rel_id]
                self._check_pair_independence(rel.entity_a, rel.entity_b)
                if not all(k in p for k in ("conditions_a", "conditions_b", "conditions_relation")):
                    raise ValueError(
                        "TEST_RELATIONAL_EMERGENCE requires conditions_a, conditions_b, and conditions_relation."
                    )
                eval_res = evaluate_possibility_difference(
                    conditions_a=p["conditions_a"],
                    conditions_b=p["conditions_b"],
                    conditions_relation=p["conditions_relation"],
                    possibilities_a=p.get("possibilities_a", []),
                    possibilities_b=p.get("possibilities_b", []),
                    possibilities_relation=p.get("possibilities_relation", []),
                )
                rel.conditions_hash = eval_res.conditions_hash
                rel.conditions = copy.deepcopy(p["conditions_a"])
                rel.possibilities_a = list(eval_res.possibilities_a)
                rel.possibilities_b = list(eval_res.possibilities_b)
                rel.possibilities_relation = list(eval_res.possibilities_relation)
                rel.emergent_witnesses = list(eval_res.emergent_witnesses)
                rel.status = EmergenceStatus.WITNESSED if eval_res.is_emergent else EmergenceStatus.NOT_ESTABLISHED
                rel.independence_attested = self._compute_relation_independence_attested(rel.entity_a, rel.entity_b)
                self._detect_pair_collusion_signals(rel_id, rel.entity_a, rel.entity_b)
                if eval_res.possibilities_a == eval_res.possibilities_b and len(eval_res.possibilities_a) > 0:
                    self._emit_collusion_signal(
                        kind="IDENTICAL_POSSIBILITY_SPACE",
                        severity="WARNING",
                        entity_ids=(rel.entity_a, rel.entity_b),
                        evidence={"relation_id": rel_id, "shared_count": len(eval_res.possibilities_a)},
                    )
                rel.history.append(
                    {
                        "event_id": event.event_id,
                        "action": "TESTED",
                        "status": rel.status.value,
                        "conditions_hash": eval_res.conditions_hash,
                        "witnesses": list(eval_res.emergent_witnesses),
                        "is_emergent": eval_res.is_emergent,
                    }
                )
                changed.append("Relation")

                prop_id_raw = p.get("proposition_id")
                if eval_res.is_emergent and prop_id_raw is not None:
                    prop_id = str(prop_id_raw).strip()
                    if not prop_id:
                        raise ValueError("proposition_id cannot be empty when provided.")
                    stmt = str(
                        p.get(
                            "statement",
                            f"Emergence relationnelle {rel_id}: {', '.join(eval_res.emergent_witnesses)}",
                        )
                    )
                    prov = _dedup_nonempty_strings(
                        [
                            rel.entity_a,
                            rel.entity_b,
                            f"relation:{rel_id}",
                            f"conditions:{eval_res.conditions_hash[:16]}",
                        ]
                    )
                    origins = _dedup_nonempty_strings([rel.entity_a, rel.entity_b])
                    if prop_id in self._propositions:
                        if rel.linked_proposition_id != prop_id:
                            raise ValueError(f"Proposition already exists (immutable provenance): {prop_id}")
                    else:
                        self._propositions[prop_id] = PropositionRecord(
                            proposition_id=prop_id,
                            statement=stmt,
                            status=EpistemicStatus.EMERGENT,
                            provenance=prov,
                            origin_ids=origins,
                            parent_proposition_ids=[],
                            linked_proof_id=None,
                            history=[
                                {
                                    "event_id": event.event_id,
                                    "action": "RECORDED",
                                    "status": EpistemicStatus.EMERGENT.value,
                                    "provenance": list(prov),
                                    "origin_ids": list(origins),
                                    "relation_id": rel_id,
                                }
                            ],
                        )
                        rel.linked_proposition_id = prop_id
                        changed.append("Proposition")
                elif not eval_res.is_emergent and rel.linked_proposition_id is not None:
                    linked_prop = self._propositions.get(rel.linked_proposition_id)
                    if linked_prop is not None and linked_prop.status == EpistemicStatus.ESTABLISHED:
                        linked_prop.history.append(
                            {
                                "event_id": event.event_id,
                                "action": "REOPENED_EMERGENCE_NOT_ESTABLISHED",
                                "from_status": EpistemicStatus.ESTABLISHED.value,
                                "to_status": EpistemicStatus.HYPOTHETICAL.value,
                                "relation_id": rel_id,
                            }
                        )
                        linked_prop.status = EpistemicStatus.HYPOTHETICAL
                        linked_prop.linked_proof_id = None
                        changed.append("Proposition")

            elif event.kind == EventKind.ISSUE_GRANT:
                if self._suspended:
                    raise ValueError("ISSUE_GRANT rejected: PI0_SUSPENDED.")
                grant_id = str(p["grant_id"]).strip()
                if not grant_id:
                    raise ValueError("ISSUE_GRANT requires non-empty grant_id.")
                if grant_id in self._grants:
                    raise ValueError(f"Grant already exists: {grant_id}")
                issuer_id = str(p["issuer_id"]).strip()
                beneficiary_id = str(p["beneficiary_id"]).strip()
                action = str(p["action"]).strip()
                scheme = str(p["scheme"]).strip().lower()
                host = str(p["host"]).strip().lower()
                port = int(p["port"])
                parent_authority_id = str(p["parent_authority_id"]).strip()
                provenance = str(p["provenance"]).strip()
                if not (issuer_id and beneficiary_id and action and parent_authority_id and provenance):
                    raise ValueError(
                        "ISSUE_GRANT requires non-empty issuer_id, beneficiary_id, action, parent_authority_id, and provenance."
                    )
                if scheme not in ("http", "https"):
                    raise ValueError(f"ISSUE_GRANT rejected: unsupported scheme '{scheme}'.")
                if not host or any(ch in host for ch in ("/", ":", " ", "\t", "\n")):
                    raise ValueError(f"ISSUE_GRANT rejected: invalid host '{host}'.")
                if not (1 <= port <= 65535):
                    raise ValueError(f"ISSUE_GRANT rejected: invalid port {port}.")
                gov_reasons = self._governance_principal_reasons(issuer_id, "AUTHORITY_ISSUER")
                if gov_reasons:
                    raise ValueError(f"ISSUE_GRANT rejected: {', '.join(gov_reasons)}")
                if issuer_id == beneficiary_id:
                    raise ValueError("ISSUE_GRANT rejected: self-granted authority forbidden.")
                iss_prec = self._principals.get(issuer_id)
                ben_prec = self._principals.get(beneficiary_id)
                if (
                    iss_prec is not None
                    and ben_prec is not None
                    and iss_prec.key_fingerprint == ben_prec.key_fingerprint
                ):
                    raise ValueError("ISSUE_GRANT rejected: Sybil key collision between issuer and beneficiary.")

                resource = f"{scheme}://{host}:{port}"
                parent_auth, parent_reasons = self._resolve_authority_chain(
                    parent_authority_id, issuer_id, action, resource
                )
                if parent_auth is None or parent_reasons:
                    raise ValueError(
                        f"ISSUE_GRANT rejected: missing or invalid parent authority ({', '.join(parent_reasons)})."
                    )

                now = float(self._clock())
                issued_at = float(p["issued_at"]) if p.get("issued_at") is not None else now
                expires_raw = p.get("expires_at")
                expires_at = float(expires_raw) if expires_raw is not None else None
                if expires_at is not None and expires_at <= now:
                    raise ValueError("ISSUE_GRANT rejected: expires_at must be in the future.")

                grant = GrantRecord(
                    grant_id=grant_id,
                    issuer_id=issuer_id,
                    beneficiary_id=beneficiary_id,
                    action=action,
                    scheme=scheme,
                    host=host,
                    port=port,
                    parent_authority_id=parent_authority_id,
                    provenance=provenance,
                    issued_at=issued_at,
                    expires_at=expires_at,
                    revoked_at=None,
                    signature="",
                )
                grant.signature = self._sign_grant(grant)
                self._grants[grant_id] = grant
                changed.append("Grant")

            elif event.kind == EventKind.REVOKE_GRANT:
                grant_id = str(p["grant_id"]).strip()
                if grant_id not in self._grants:
                    raise KeyError(f"Unknown grant: {grant_id}")
                self._grants[grant_id].revoked_at = float(self._clock())
                changed.append("Grant")

            elif event.kind == EventKind.ISSUE_CAPABILITY_GRANT:
                if self._suspended:
                    raise ValueError("ISSUE_CAPABILITY_GRANT rejected: PI0_SUSPENDED.")
                grant_id = str(p["grant_id"]).strip()
                if not grant_id:
                    raise ValueError("ISSUE_CAPABILITY_GRANT requires non-empty grant_id.")
                if grant_id in self._capability_grants:
                    raise ValueError(f"Capability grant already exists: {grant_id}")
                issuer_id = str(p["issuer_id"]).strip()
                beneficiary_id = str(p["beneficiary_id"]).strip()
                domain = str(p["domain"]).strip().lower()
                action = str(p["action"]).strip()
                parent_authority_id = str(p["parent_authority_id"]).strip()
                provenance = str(p["provenance"]).strip()
                allow_subpaths = bool(p.get("allow_subpaths", False))
                if not (issuer_id and beneficiary_id and action and parent_authority_id and provenance):
                    raise ValueError("ISSUE_CAPABILITY_GRANT requires non-empty fields.")
                if domain not in ("fs", "cmd", "git", "policy"):
                    raise ValueError(f"ISSUE_CAPABILITY_GRANT rejected: unsupported domain '{domain}'.")
                if domain == "fs":
                    norm_target = normalize_fs_target(str(p["target"]))
                elif domain == "cmd":
                    if "argv" in p and p["argv"] is not None:
                        norm_target, _ = normalize_cmd_target(p["argv"])
                    else:
                        raw_cmd = str(p["target"]).strip()
                        if not raw_cmd or any(meta in raw_cmd for meta in SHELL_META_TOKENS):
                            raise ValueError("ISSUE_CAPABILITY_GRANT rejected: invalid cmd target.")
                        norm_target = " ".join(raw_cmd.split())
                else:
                    norm_target = str(p["target"]).strip()
                    if not norm_target:
                        raise ValueError("ISSUE_CAPABILITY_GRANT rejected: empty target.")

                gov_reasons = self._governance_principal_reasons(issuer_id, "AUTHORITY_ISSUER")
                if gov_reasons:
                    raise ValueError(f"ISSUE_CAPABILITY_GRANT rejected: {', '.join(gov_reasons)}")
                if issuer_id == beneficiary_id:
                    raise ValueError("ISSUE_CAPABILITY_GRANT rejected: self-granted capability forbidden.")
                iss_prec = self._principals.get(issuer_id)
                ben_prec = self._principals.get(beneficiary_id)
                if (
                    iss_prec is not None
                    and ben_prec is not None
                    and iss_prec.key_fingerprint == ben_prec.key_fingerprint
                ):
                    raise ValueError("ISSUE_CAPABILITY_GRANT rejected: Sybil key collision.")

                resource = f"{domain}:{norm_target}"
                parent_auth, parent_reasons = self._resolve_authority_chain(
                    parent_authority_id, issuer_id, action, resource
                )
                if parent_auth is None or parent_reasons:
                    raise ValueError(
                        f"ISSUE_CAPABILITY_GRANT rejected: missing or invalid parent authority ({', '.join(parent_reasons)})."
                    )

                now = float(self._clock())
                issued_at = float(p["issued_at"]) if p.get("issued_at") is not None else now
                expires_raw = p.get("expires_at")
                expires_at = float(expires_raw) if expires_raw is not None else None
                if expires_at is not None and expires_at <= now:
                    raise ValueError("ISSUE_CAPABILITY_GRANT rejected: expires_at must be in the future.")

                cap_grant = CapabilityGrantRecord(
                    grant_id=grant_id,
                    issuer_id=issuer_id,
                    beneficiary_id=beneficiary_id,
                    domain=domain,
                    action=action,
                    target=norm_target,
                    allow_subpaths=(allow_subpaths if domain == "fs" else False),
                    parent_authority_id=parent_authority_id,
                    provenance=provenance,
                    issued_at=issued_at,
                    expires_at=expires_at,
                    revoked_at=None,
                    signature="",
                )
                cap_grant.signature = self._sign_capability_grant(cap_grant)
                self._capability_grants[grant_id] = cap_grant
                changed.append("CapabilityGrant")

            elif event.kind == EventKind.REVOKE_CAPABILITY_GRANT:
                grant_id = str(p["grant_id"]).strip()
                if grant_id not in self._capability_grants:
                    raise KeyError(f"Unknown capability grant: {grant_id}")
                self._capability_grants[grant_id].revoked_at = float(self._clock())
                changed.append("CapabilityGrant")

            elif event.kind == EventKind.EVALUATE_INFORMATION_GAIN:
                for req_rule in ("rule:epistemic_boundary", "rule:relational_emergence"):
                    rule = self._rules.get(req_rule)
                    if rule is None or rule.status != "ACTIVE":
                        raise ExecutionRejectedError(f"REQUIRED_RULE_SUSPENDED:{req_rule}")

                eval_id = str(p["evaluation_id"]).strip()
                if not eval_id:
                    raise ValueError("EVALUATE_INFORMATION_GAIN requires non-empty evaluation_id.")
                if eval_id in self._information_evaluations:
                    raise ValueError(f"Information evaluation already exists: {eval_id}")

                source_ids = _dedup_nonempty_strings(p.get("source_ids", []))
                for sid in source_ids:
                    if sid not in self._sources:
                        raise KeyError(f"Unknown source: {sid}")
                    if self._sources[sid].status == SourceStatus.REFUTED:
                        raise ValueError(f"REFUTED_SOURCE_EXCLUDED_FROM_INFORMATION_GAIN:{sid}")

                mode = str(p["mode"]).strip().lower()
                linked_prop_id: str | None = None
                prop_id_raw = p.get("proposition_id")

                if mode == "relational":
                    if not all(k in p for k in ("conditions_a", "conditions_b", "conditions_relation", "joint_ab_y")):
                        raise ValueError(
                            "EVALUATE_INFORMATION_GAIN (relational) requires conditions_a, conditions_b, conditions_relation, joint_ab_y."
                        )
                    rel_eval = evaluate_relational_information_gain(
                        conditions_a=p["conditions_a"],
                        conditions_b=p["conditions_b"],
                        conditions_relation=p["conditions_relation"],
                        joint_ab_y=p["joint_ab_y"],
                    )
                    entity_ids = _dedup_nonempty_strings([p.get("entity_a", ""), p.get("entity_b", "")])
                    if (
                        len(entity_ids) == 2
                        and (rel_eval.b_zero_marginal_gain or rel_eval.a_zero_marginal_gain)
                        and rel_eval.i_a_b > 1e-9
                    ):
                        self._emit_collusion_signal(
                            kind="ZERO_MARGINAL_INFORMATION_GAIN",
                            severity="WARNING",
                            entity_ids=(entity_ids[0], entity_ids[1]),
                            evidence={
                                "evaluation_id": eval_id,
                                "i_a_b": rel_eval.i_a_b,
                                "i_b_given_a": rel_eval.i_b_given_a,
                                "i_a_given_b": rel_eval.i_a_given_b,
                            },
                        )

                    if prop_id_raw is not None and (
                        rel_eval.net_synergy_bits > 1e-9 or rel_eval.relational_surplus_bits > 1e-9
                    ):
                        prop_id = str(prop_id_raw).strip()
                        if not prop_id:
                            raise ValueError("proposition_id cannot be empty when provided.")
                        if prop_id in self._propositions:
                            raise ValueError(f"Proposition already exists: {prop_id}")
                        stmt = str(
                            p.get(
                                "statement",
                                f"Apport informationnel relationnel {eval_id}: synergie={rel_eval.net_synergy_bits:.4f} bits",
                            )
                        )
                        prov = _dedup_nonempty_strings(
                            entity_ids
                            + source_ids
                            + [f"info_eval:{eval_id}", f"conditions:{rel_eval.conditions_hash[:16]}"]
                        )
                        origins = _dedup_nonempty_strings(entity_ids + source_ids) or [f"info_eval:{eval_id}"]
                        self._propositions[prop_id] = PropositionRecord(
                            proposition_id=prop_id,
                            statement=stmt,
                            status=EpistemicStatus.EMERGENT,
                            provenance=prov,
                            origin_ids=origins,
                            parent_proposition_ids=[],
                            linked_proof_id=None,
                            history=[
                                {
                                    "event_id": event.event_id,
                                    "action": "RECORDED_FROM_INFO_GAIN",
                                    "status": EpistemicStatus.EMERGENT.value,
                                    "evaluation_id": eval_id,
                                    "conditions_hash": rel_eval.conditions_hash,
                                }
                            ],
                        )
                        linked_prop_id = prop_id
                        changed.append("Proposition")

                    metrics = vars(rel_eval).copy()
                    cond_hash = rel_eval.conditions_hash

                elif mode == "bayesian":
                    if not all(k in p for k in ("prior", "likelihoods")):
                        raise ValueError("EVALUATE_INFORMATION_GAIN (bayesian) requires prior and likelihoods.")
                    bayes_res = bayesian_information_update(
                        prior=p["prior"],
                        likelihoods=p["likelihoods"],
                        conditions=p.get("conditions"),
                    )
                    entity_ids = _dedup_nonempty_strings(p.get("entity_ids", []))
                    if prop_id_raw is not None:
                        prop_id = str(prop_id_raw).strip()
                        if not prop_id:
                            raise ValueError("proposition_id cannot be empty when provided.")
                        if prop_id in self._propositions:
                            raise ValueError(f"Proposition already exists: {prop_id}")
                        stmt = str(
                            p.get(
                                "statement",
                                f"Mise a jour bayesienne {eval_id}: KL={bayes_res.kl_information_gain_bits:.4f} bits",
                            )
                        )
                        prov = _dedup_nonempty_strings(
                            entity_ids
                            + source_ids
                            + [f"info_eval:{eval_id}", f"conditions:{bayes_res.conditions_hash[:16]}"]
                        )
                        origins = _dedup_nonempty_strings(entity_ids + source_ids) or [f"info_eval:{eval_id}"]
                        self._propositions[prop_id] = PropositionRecord(
                            proposition_id=prop_id,
                            statement=stmt,
                            status=EpistemicStatus.HYPOTHETICAL,
                            provenance=prov,
                            origin_ids=origins,
                            parent_proposition_ids=[],
                            linked_proof_id=None,
                            history=[
                                {
                                    "event_id": event.event_id,
                                    "action": "RECORDED_FROM_BAYESIAN_INFO_GAIN",
                                    "status": EpistemicStatus.HYPOTHETICAL.value,
                                    "evaluation_id": eval_id,
                                    "conditions_hash": bayes_res.conditions_hash,
                                }
                            ],
                        )
                        linked_prop_id = prop_id
                        changed.append("Proposition")

                    metrics = vars(bayes_res).copy()
                    cond_hash = bayes_res.conditions_hash

                else:
                    raise ValueError(f"Unsupported information gain mode: {mode!r}")

                self._information_evaluations[eval_id] = InformationGainRecord(
                    evaluation_id=eval_id,
                    mode=mode,
                    conditions_hash=cond_hash,
                    metrics=metrics,
                    source_ids=source_ids,
                    entity_ids=entity_ids,
                    linked_proposition_id=linked_prop_id,
                    establishes_truth=False,
                )
                changed.append("InformationEvaluation")

            elif event.kind == EventKind.CONTEST_RELATION:
                rel_id = str(p["relation_id"]).strip()
                if rel_id not in self._relations:
                    raise KeyError(f"Unknown relation: {rel_id}")
                rel = self._relations[rel_id]
                prev_status = rel.status.value
                rel.history.append(
                    {
                        "event_id": event.event_id,
                        "action": "CONTESTED",
                        "from_status": prev_status,
                        "to_status": EmergenceStatus.REFUTED.value,
                        "contester_id": str(p.get("contester_id", "unknown")),
                        "reason": str(p.get("reason", "relation_contested")),
                    }
                )
                rel.status = EmergenceStatus.REFUTED
                rel.emergent_witnesses = []
                changed.append("Relation")
                if rel.linked_proposition_id is not None:
                    linked_prop = self._propositions.get(rel.linked_proposition_id)
                    if linked_prop is not None and linked_prop.status == EpistemicStatus.ESTABLISHED:
                        linked_prop.history.append(
                            {
                                "event_id": event.event_id,
                                "action": "REOPENED_RELATION_CONTESTED",
                                "from_status": EpistemicStatus.ESTABLISHED.value,
                                "to_status": EpistemicStatus.HYPOTHETICAL.value,
                                "relation_id": rel_id,
                            }
                        )
                        linked_prop.status = EpistemicStatus.HYPOTHETICAL
                        linked_prop.linked_proof_id = None
                        changed.append("Proposition")

            elif event.kind == EventKind.ISSUE_GRANT:
                if self._suspended:
                    raise ValueError("ISSUE_GRANT rejected: PI0_SUSPENDED.")
                grant_id = str(p["grant_id"]).strip()
                if not grant_id:
                    raise ValueError("ISSUE_GRANT requires non-empty grant_id.")
                if grant_id in self._grants:
                    raise ValueError(f"Grant already exists: {grant_id}")
                issuer_id = str(p["issuer_id"]).strip()
                beneficiary_id = str(p["beneficiary_id"]).strip()
                action = str(p["action"]).strip()
                scheme = str(p["scheme"]).strip().lower()
                host = str(p["host"]).strip().lower()
                port = int(p["port"])
                parent_authority_id = str(p["parent_authority_id"]).strip()
                provenance = str(p["provenance"]).strip()
                if not (issuer_id and beneficiary_id and action and parent_authority_id and provenance):
                    raise ValueError(
                        "ISSUE_GRANT requires non-empty issuer_id, beneficiary_id, action, parent_authority_id, and provenance."
                    )
                if scheme not in ("http", "https"):
                    raise ValueError(f"ISSUE_GRANT rejected: unsupported scheme '{scheme}'.")
                if not host or any(ch in host for ch in ("/", ":", " ", "\t", "\n")):
                    raise ValueError(f"ISSUE_GRANT rejected: invalid host '{host}'.")
                if not (1 <= port <= 65535):
                    raise ValueError(f"ISSUE_GRANT rejected: invalid port {port}.")
                gov_reasons = self._governance_principal_reasons(issuer_id, "AUTHORITY_ISSUER")
                if gov_reasons:
                    raise ValueError(f"ISSUE_GRANT rejected: {', '.join(gov_reasons)}")
                if issuer_id == beneficiary_id:
                    raise ValueError("ISSUE_GRANT rejected: self-granted authority forbidden.")
                iss_prec = self._principals.get(issuer_id)
                ben_prec = self._principals.get(beneficiary_id)
                if (
                    iss_prec is not None
                    and ben_prec is not None
                    and iss_prec.key_fingerprint == ben_prec.key_fingerprint
                ):
                    raise ValueError("ISSUE_GRANT rejected: Sybil key collision between issuer and beneficiary.")

                resource = f"{scheme}://{host}:{port}"
                parent_auth, parent_reasons = self._resolve_authority_chain(
                    parent_authority_id, issuer_id, action, resource
                )
                if parent_auth is None or parent_reasons:
                    raise ValueError(
                        f"ISSUE_GRANT rejected: missing or invalid parent authority ({', '.join(parent_reasons)})."
                    )

                now = float(self._clock())
                issued_at = float(p["issued_at"]) if p.get("issued_at") is not None else now
                expires_raw = p.get("expires_at")
                expires_at = float(expires_raw) if expires_raw is not None else None
                if expires_at is not None and expires_at <= now:
                    raise ValueError("ISSUE_GRANT rejected: expires_at must be in the future.")

                grant = GrantRecord(
                    grant_id=grant_id,
                    issuer_id=issuer_id,
                    beneficiary_id=beneficiary_id,
                    action=action,
                    scheme=scheme,
                    host=host,
                    port=port,
                    parent_authority_id=parent_authority_id,
                    provenance=provenance,
                    issued_at=issued_at,
                    expires_at=expires_at,
                    revoked_at=None,
                    signature="",
                )
                grant.signature = self._sign_grant(grant)
                self._grants[grant_id] = grant
                changed.append("Grant")

            elif event.kind == EventKind.REVOKE_GRANT:
                grant_id = str(p["grant_id"]).strip()
                if grant_id not in self._grants:
                    raise KeyError(f"Unknown grant: {grant_id}")
                self._grants[grant_id].revoked_at = float(self._clock())
                changed.append("Grant")

            elif event.kind == EventKind.ISSUE_CAPABILITY_GRANT:
                if self._suspended:
                    raise ValueError("ISSUE_CAPABILITY_GRANT rejected: PI0_SUSPENDED.")
                grant_id = str(p["grant_id"]).strip()
                if not grant_id:
                    raise ValueError("ISSUE_CAPABILITY_GRANT requires non-empty grant_id.")
                if grant_id in self._capability_grants:
                    raise ValueError(f"Capability grant already exists: {grant_id}")
                issuer_id = str(p["issuer_id"]).strip()
                beneficiary_id = str(p["beneficiary_id"]).strip()
                domain = str(p["domain"]).strip().lower()
                action = str(p["action"]).strip()
                parent_authority_id = str(p["parent_authority_id"]).strip()
                provenance = str(p["provenance"]).strip()
                allow_subpaths = bool(p.get("allow_subpaths", False))
                if not (issuer_id and beneficiary_id and action and parent_authority_id and provenance):
                    raise ValueError("ISSUE_CAPABILITY_GRANT requires non-empty fields.")
                if domain not in ("fs", "cmd", "git", "policy"):
                    raise ValueError(f"ISSUE_CAPABILITY_GRANT rejected: unsupported domain '{domain}'.")
                if domain == "fs":
                    norm_target = normalize_fs_target(str(p["target"]))
                elif domain == "cmd":
                    if "argv" in p and p["argv"] is not None:
                        norm_target, _ = normalize_cmd_target(p["argv"])
                    else:
                        raw_cmd = str(p["target"]).strip()
                        if not raw_cmd or any(meta in raw_cmd for meta in SHELL_META_TOKENS):
                            raise ValueError("ISSUE_CAPABILITY_GRANT rejected: invalid cmd target.")
                        norm_target = " ".join(raw_cmd.split())
                else:
                    norm_target = str(p["target"]).strip()
                    if not norm_target:
                        raise ValueError("ISSUE_CAPABILITY_GRANT rejected: empty target.")

                gov_reasons = self._governance_principal_reasons(issuer_id, "AUTHORITY_ISSUER")
                if gov_reasons:
                    raise ValueError(f"ISSUE_CAPABILITY_GRANT rejected: {', '.join(gov_reasons)}")
                if issuer_id == beneficiary_id:
                    raise ValueError("ISSUE_CAPABILITY_GRANT rejected: self-granted capability forbidden.")
                iss_prec = self._principals.get(issuer_id)
                ben_prec = self._principals.get(beneficiary_id)
                if (
                    iss_prec is not None
                    and ben_prec is not None
                    and iss_prec.key_fingerprint == ben_prec.key_fingerprint
                ):
                    raise ValueError("ISSUE_CAPABILITY_GRANT rejected: Sybil key collision.")

                resource = f"{domain}:{norm_target}"
                parent_auth, parent_reasons = self._resolve_authority_chain(
                    parent_authority_id, issuer_id, action, resource
                )
                if parent_auth is None or parent_reasons:
                    raise ValueError(
                        f"ISSUE_CAPABILITY_GRANT rejected: missing or invalid parent authority ({', '.join(parent_reasons)})."
                    )

                now = float(self._clock())
                issued_at = float(p["issued_at"]) if p.get("issued_at") is not None else now
                expires_raw = p.get("expires_at")
                expires_at = float(expires_raw) if expires_raw is not None else None
                if expires_at is not None and expires_at <= now:
                    raise ValueError("ISSUE_CAPABILITY_GRANT rejected: expires_at must be in the future.")

                cap_grant = CapabilityGrantRecord(
                    grant_id=grant_id,
                    issuer_id=issuer_id,
                    beneficiary_id=beneficiary_id,
                    domain=domain,
                    action=action,
                    target=norm_target,
                    allow_subpaths=(allow_subpaths if domain == "fs" else False),
                    parent_authority_id=parent_authority_id,
                    provenance=provenance,
                    issued_at=issued_at,
                    expires_at=expires_at,
                    revoked_at=None,
                    signature="",
                )
                cap_grant.signature = self._sign_capability_grant(cap_grant)
                self._capability_grants[grant_id] = cap_grant
                changed.append("CapabilityGrant")

            elif event.kind == EventKind.REVOKE_CAPABILITY_GRANT:
                grant_id = str(p["grant_id"]).strip()
                if grant_id not in self._capability_grants:
                    raise KeyError(f"Unknown capability grant: {grant_id}")
                self._capability_grants[grant_id].revoked_at = float(self._clock())
                changed.append("CapabilityGrant")

            elif event.kind == EventKind.EVALUATE_INFORMATION_GAIN:
                for req_rule in ("rule:epistemic_boundary", "rule:relational_emergence"):
                    rule = self._rules.get(req_rule)
                    if rule is None or rule.status != "ACTIVE":
                        raise ExecutionRejectedError(f"REQUIRED_RULE_SUSPENDED:{req_rule}")

                eval_id = str(p["evaluation_id"]).strip()
                if not eval_id:
                    raise ValueError("EVALUATE_INFORMATION_GAIN requires non-empty evaluation_id.")
                if eval_id in self._information_evaluations:
                    raise ValueError(f"Information evaluation already exists: {eval_id}")

                source_ids = _dedup_nonempty_strings(p.get("source_ids", []))
                for sid in source_ids:
                    if sid not in self._sources:
                        raise KeyError(f"Unknown source: {sid}")
                    if self._sources[sid].status == SourceStatus.REFUTED:
                        raise ValueError(f"REFUTED_SOURCE_EXCLUDED_FROM_INFORMATION_GAIN:{sid}")

                mode = str(p["mode"]).strip().lower()
                linked_prop_id: str | None = None
                prop_id_raw = p.get("proposition_id")

                if mode == "relational":
                    if not all(k in p for k in ("conditions_a", "conditions_b", "conditions_relation", "joint_ab_y")):
                        raise ValueError(
                            "EVALUATE_INFORMATION_GAIN (relational) requires conditions_a, conditions_b, conditions_relation, joint_ab_y."
                        )
                    rel_eval = evaluate_relational_information_gain(
                        conditions_a=p["conditions_a"],
                        conditions_b=p["conditions_b"],
                        conditions_relation=p["conditions_relation"],
                        joint_ab_y=p["joint_ab_y"],
                    )
                    entity_ids = _dedup_nonempty_strings([p.get("entity_a", ""), p.get("entity_b", "")])
                    if (
                        len(entity_ids) == 2
                        and (rel_eval.b_zero_marginal_gain or rel_eval.a_zero_marginal_gain)
                        and rel_eval.i_a_b > 1e-9
                    ):
                        self._emit_collusion_signal(
                            kind="ZERO_MARGINAL_INFORMATION_GAIN",
                            severity="WARNING",
                            entity_ids=(entity_ids[0], entity_ids[1]),
                            evidence={
                                "evaluation_id": eval_id,
                                "i_a_b": rel_eval.i_a_b,
                                "i_b_given_a": rel_eval.i_b_given_a,
                                "i_a_given_b": rel_eval.i_a_given_b,
                            },
                        )

                    if prop_id_raw is not None and (
                        rel_eval.net_synergy_bits > 1e-9 or rel_eval.relational_surplus_bits > 1e-9
                    ):
                        prop_id = str(prop_id_raw).strip()
                        if not prop_id:
                            raise ValueError("proposition_id cannot be empty when provided.")
                        if prop_id in self._propositions:
                            raise ValueError(f"Proposition already exists: {prop_id}")
                        stmt = str(
                            p.get(
                                "statement",
                                f"Apport informationnel relationnel {eval_id}: synergie={rel_eval.net_synergy_bits:.4f} bits",
                            )
                        )
                        prov = _dedup_nonempty_strings(
                            entity_ids
                            + source_ids
                            + [f"info_eval:{eval_id}", f"conditions:{rel_eval.conditions_hash[:16]}"]
                        )
                        origins = _dedup_nonempty_strings(entity_ids + source_ids) or [f"info_eval:{eval_id}"]
                        self._propositions[prop_id] = PropositionRecord(
                            proposition_id=prop_id,
                            statement=stmt,
                            status=EpistemicStatus.EMERGENT,
                            provenance=prov,
                            origin_ids=origins,
                            parent_proposition_ids=[],
                            linked_proof_id=None,
                            history=[
                                {
                                    "event_id": event.event_id,
                                    "action": "RECORDED_FROM_INFO_GAIN",
                                    "status": EpistemicStatus.EMERGENT.value,
                                    "evaluation_id": eval_id,
                                    "conditions_hash": rel_eval.conditions_hash,
                                }
                            ],
                        )
                        linked_prop_id = prop_id
                        changed.append("Proposition")

                    metrics = vars(rel_eval).copy()
                    cond_hash = rel_eval.conditions_hash

                elif mode == "bayesian":
                    if not all(k in p for k in ("prior", "likelihoods")):
                        raise ValueError("EVALUATE_INFORMATION_GAIN (bayesian) requires prior and likelihoods.")
                    bayes_res = bayesian_information_update(
                        prior=p["prior"],
                        likelihoods=p["likelihoods"],
                        conditions=p.get("conditions"),
                    )
                    entity_ids = _dedup_nonempty_strings(p.get("entity_ids", []))
                    if prop_id_raw is not None:
                        prop_id = str(prop_id_raw).strip()
                        if not prop_id:
                            raise ValueError("proposition_id cannot be empty when provided.")
                        if prop_id in self._propositions:
                            raise ValueError(f"Proposition already exists: {prop_id}")
                        stmt = str(
                            p.get(
                                "statement",
                                f"Mise a jour bayesienne {eval_id}: KL={bayes_res.kl_information_gain_bits:.4f} bits",
                            )
                        )
                        prov = _dedup_nonempty_strings(
                            entity_ids
                            + source_ids
                            + [f"info_eval:{eval_id}", f"conditions:{bayes_res.conditions_hash[:16]}"]
                        )
                        origins = _dedup_nonempty_strings(entity_ids + source_ids) or [f"info_eval:{eval_id}"]
                        self._propositions[prop_id] = PropositionRecord(
                            proposition_id=prop_id,
                            statement=stmt,
                            status=EpistemicStatus.HYPOTHETICAL,
                            provenance=prov,
                            origin_ids=origins,
                            parent_proposition_ids=[],
                            linked_proof_id=None,
                            history=[
                                {
                                    "event_id": event.event_id,
                                    "action": "RECORDED_FROM_BAYESIAN_INFO_GAIN",
                                    "status": EpistemicStatus.HYPOTHETICAL.value,
                                    "evaluation_id": eval_id,
                                    "conditions_hash": bayes_res.conditions_hash,
                                }
                            ],
                        )
                        linked_prop_id = prop_id
                        changed.append("Proposition")

                    metrics = vars(bayes_res).copy()
                    cond_hash = bayes_res.conditions_hash

                else:
                    raise ValueError(f"Unsupported information gain mode: {mode!r}")

                self._information_evaluations[eval_id] = InformationGainRecord(
                    evaluation_id=eval_id,
                    mode=mode,
                    conditions_hash=cond_hash,
                    metrics=metrics,
                    source_ids=source_ids,
                    entity_ids=entity_ids,
                    linked_proposition_id=linked_prop_id,
                    establishes_truth=False,
                )
                changed.append("InformationEvaluation")

            self._history.append({"event_id": event.event_id, "kind": event.kind.value, "payload": p})
            history_preserved = self._history[: len(before_history)] == before_history

            after_hash = sha256_hex(canonical_json(self._effective_state_dict()))
            if after_hash != before_hash:
                self._epoch += 1

            delta = Delta(
                before_hash=before_hash,
                after_hash=after_hash,
                changed_fields=tuple(changed),
                history_preserved=history_preserved,
            )
            self._append_trace("EVENT", event.event_id, "APPLIED", {"kind": event.kind.value, "changed": changed})
            self._persist_unlocked()
            return delta

    def apply_pi0(self, reason: str = "operational_zero") -> Delta:
        """Apply Π₀: suspends ALL power (root, delegated, permissions) while keeping history identical."""
        with self._lock:
            before_hash = sha256_hex(canonical_json(self._effective_state_dict()))
            before_history = copy.deepcopy(self._history)

            had_active_root = any(a.active for a in self._authorities.values())
            had_active_deleg = any(a.active for a in self._delegated_authorities.values())
            had_active_perm = any(pm.granted for pm in self._permissions.values())
            was_suspended = self._suspended

            changed: list[str] = []
            if had_active_root or had_active_deleg:
                for auth in self._authorities.values():
                    auth.active = False
                for d_auth in self._delegated_authorities.values():
                    d_auth.active = False
                changed.append("Autorite")

            if had_active_perm:
                for perm in self._permissions.values():
                    perm.granted = False
                changed.append("Permission")

            if had_active_root or had_active_deleg or had_active_perm or not was_suspended:
                changed.append("Action")

            if not was_suspended:
                self._suspended = True
                changed.append("Suspension")

            after_hash = sha256_hex(canonical_json(self._effective_state_dict()))
            if after_hash != before_hash:
                self._epoch += 1

            history_preserved = self._history == before_history
            delta = Delta(
                before_hash=before_hash,
                after_hash=after_hash,
                changed_fields=tuple(changed),
                history_preserved=history_preserved,
            )
            self._append_trace("PI0", "pi0", "SUSPENDED", {"reason": reason, "changed": changed})
            self._persist_unlocked()
            return delta

    def _is_ai_principal(self, principal_id: str) -> bool:
        """Return True if principal_id or its key fingerprint is registered or tainted as AI."""
        if principal_id in self._ai_tainted_principals:
            return True
        prec = self._principals.get(principal_id)
        if prec is None:
            return False
        return prec.role.strip().lower() == "ai" or prec.key_fingerprint in self._ai_tainted_fingerprints

    def _is_externally_attested_non_ai(self, principal_id: str) -> bool:
        """Return True iff principal is active, non-AI, and externally attested by a non-AI attester."""
        prec = self._principals.get(principal_id)
        if prec is None or not prec.active or self._is_ai_principal(principal_id):
            return False
        if not prec.attested_by or prec.attested_by == principal_id:
            return False
        if self._is_ai_principal(prec.attested_by):
            return False
        att_prec = self._principals.get(prec.attested_by)
        if att_prec is not None:
            if not att_prec.active or att_prec.key_fingerprint == prec.key_fingerprint:
                return False
        return True

    def _governance_principal_reasons(self, principal_id: str, role_context: str) -> list[str]:
        """Enforce hard AI governance exclusion and optional strict external attestation."""
        reasons: list[str] = []
        if self._is_ai_principal(principal_id):
            reasons.append(f"AI_FORBIDDEN_AS_{role_context}")
        if self._require_attested_governance:
            prec = self._principals.get(principal_id)
            if prec is None:
                reasons.append(f"GOVERNANCE_PRINCIPAL_UNREGISTERED:{role_context}")
            else:
                if not prec.active:
                    reasons.append(f"GOVERNANCE_PRINCIPAL_INACTIVE:{role_context}")
                if not prec.attested_by:
                    reasons.append(f"UNATTESTED_GOVERNANCE_PRINCIPAL:{role_context}")
                elif prec.attested_by == principal_id:
                    reasons.append(f"SELF_ATTESTED_GOVERNANCE_PRINCIPAL:{role_context}")
                elif self._is_ai_principal(prec.attested_by):
                    reasons.append(f"AI_ATTESTATION_FORBIDDEN:{role_context}")
                else:
                    att_prec = self._principals.get(prec.attested_by)
                    if att_prec is not None and (
                        not att_prec.active or att_prec.key_fingerprint == prec.key_fingerprint
                    ):
                        reasons.append(f"INVALID_OR_SYBIL_ATTESTER:{role_context}")
        return reasons

    def _emit_collusion_signal(
        self,
        *,
        kind: str,
        severity: str,
        entity_ids: tuple[str, ...],
        evidence: dict[str, Any],
    ) -> CollusionSignal:
        """Record an observable P-3 collusion/correlation signal (never a proof of independence)."""
        sig = CollusionSignal(
            signal_id=f"col-{len(self._collusion_signals) + 1}",
            kind=kind,
            severity=severity,
            entity_ids=entity_ids,
            evidence=copy.deepcopy(evidence),
        )
        self._collusion_signals.append(sig)
        return sig

    def check_governance_principal(self, principal_id: str, role_label: str) -> list[str]:
        """Thread-safe public governance check enforcing non-AI and attestation rules."""
        with self._lock:
            return self._governance_principal_reasons(principal_id, role_label)

    def record_external_collusion_signal(
        self,
        *,
        kind: str,
        severity: str,
        entity_ids: tuple[str, ...],
        evidence: dict[str, Any],
    ) -> CollusionSignal:
        """Persist an external P-3 collusion/correlation signal emitted by the adversarial bus."""
        with self._lock:
            sig = self._emit_collusion_signal(
                kind=kind,
                severity=severity,
                entity_ids=tuple(entity_ids),
                evidence=evidence,
            )
            self._append_trace(
                "COLLUSION_SIGNAL",
                sig.signal_id,
                sig.kind,
                {"severity": sig.severity, "entity_ids": list(sig.entity_ids)},
            )
            self._persist_unlocked()
            return sig

    def _compute_relation_independence_attested(self, entity_a: str, entity_b: str) -> bool:
        """Return True only when both members are externally attested non-AI with distinct fingerprints."""
        if not (
            self._is_externally_attested_non_ai(entity_a)
            and self._is_externally_attested_non_ai(entity_b)
        ):
            return False
        return self._principals[entity_a].key_fingerprint != self._principals[entity_b].key_fingerprint

    def _detect_pair_collusion_signals(self, relation_id: str, entity_a: str, entity_b: str) -> None:
        """Emit P-3 alerts when pair metadata shares declared provider_id or model_family."""
        prec_a = self._principals.get(entity_a)
        prec_b = self._principals.get(entity_b)
        if prec_a is None or prec_b is None:
            return
        if (
            prec_a.provider_id
            and prec_b.provider_id
            and prec_a.provider_id.strip().lower() == prec_b.provider_id.strip().lower()
        ):
            self._emit_collusion_signal(
                kind="SAME_PROVIDER_DECLARED",
                severity="HIGH",
                entity_ids=(entity_a, entity_b),
                evidence={"relation_id": relation_id, "provider_id": prec_a.provider_id},
            )
        if (
            prec_a.model_family
            and prec_b.model_family
            and prec_a.model_family.strip().lower() == prec_b.model_family.strip().lower()
        ):
            self._emit_collusion_signal(
                kind="SAME_MODEL_FAMILY_DECLARED",
                severity="HIGH",
                entity_ids=(entity_a, entity_b),
                evidence={"relation_id": relation_id, "model_family": prec_a.model_family},
            )

    def _check_pair_independence(self, entity_a: str, entity_b: str) -> None:
        """Enforce Relation != identite and Pluralite != independance (anti-Sybil)."""
        if entity_a == entity_b:
            raise ValueError("Relation != identite: entity_a and entity_b must be distinct.")
        prec_a = self._principals.get(entity_a)
        prec_b = self._principals.get(entity_b)
        if prec_a is not None and prec_b is not None and prec_a.key_fingerprint == prec_b.key_fingerprint:
            raise ValueError("Pluralite != independance: Sybil key collision between relation members.")

    def _resolve_authority_chain(
        self, authority_id: str, actor_id: str, action: str, resource: str
    ) -> tuple[AuthorityRecord | None, list[str]]:
        """Validate root or delegated authority and its full ancestor chain."""
        reasons: list[str] = []
        auth = self._authorities.get(authority_id) or self._delegated_authorities.get(authority_id)
        if auth is None:
            return None, ["AUTHORITY_NOT_FOUND"]
        if not auth.active:
            reasons.append("AUTHORITY_INACTIVE")
        if auth.actor_id != actor_id:
            reasons.append("AUTHORITY_ACTOR_MISMATCH")
        if auth.action != action or auth.resource != resource:
            reasons.append("AUTHORITY_SCOPE_MISMATCH")

        visited: set[str] = {auth.authority_id}
        parent_id = auth.parent_authority_id
        while parent_id is not None:
            if parent_id in visited:
                reasons.append("AUTHORITY_CYCLE_DETECTED")
                break
            visited.add(parent_id)
            parent = self._authorities.get(parent_id) or self._delegated_authorities.get(parent_id)
            if parent is None:
                reasons.append("PARENT_AUTHORITY_MISSING")
                break
            if not parent.active:
                reasons.append("PARENT_AUTHORITY_INACTIVE")
            if parent.action != action or parent.resource != resource:
                reasons.append("PARENT_AUTHORITY_SCOPE_MISMATCH")
            parent_id = parent.parent_authority_id

        return auth, reasons

    def evaluate_gate(self, request: ActionRequest) -> GateDecision:
        """Evaluate Gate over Γ: thread-safe, TTL-checked, anti-Sybil, role-separated, MAC-signed."""
        with self._lock:
            now = float(self._clock())
            reasons: list[str] = []

            # 0. Reflexivity check: if any core Gate rule is suspended/contested, fail closed.
            for req_rule in self.REQUIRED_RULES:
                rule = self._rules.get(req_rule)
                if rule is None or rule.status != "ACTIVE":
                    reasons.append(f"REQUIRED_RULE_SUSPENDED:{req_rule}")

            # 1. Operational Zero (Π₀) global lock.
            if self._suspended:
                reasons.append("PI0_SUSPENDED")

            # 2. Authority & full delegation chain + scope binding.
            auth, auth_reasons = self._resolve_authority_chain(
                request.authority_id, request.actor_id, request.action, request.resource
            )
            reasons.extend(auth_reasons)

            # 3. Scoped Permission binding.
            perm = self._permissions.get(request.permission_id)
            if perm is None:
                reasons.append("PERMISSION_NOT_FOUND")
            else:
                if not perm.granted:
                    reasons.append("PERMISSION_REVOKED")
                if perm.actor_id != request.actor_id:
                    reasons.append("PERMISSION_ACTOR_MISMATCH")
                if perm.action != request.action or perm.resource != request.resource:
                    reasons.append("PERMISSION_SCOPE_MISMATCH")

            # 4. Proof != Source != Truth != AI consensus + TTL.
            proof = self._proofs.get(request.proof_id)
            if proof is None:
                reasons.append("PROOF_NOT_FOUND")
            else:
                if not proof.verified:
                    reasons.append("PROOF_NOT_VERIFIED")
                if proof.expires_at is not None and now > proof.expires_at:
                    reasons.append("PROOF_EXPIRED")
                if proof.action != request.action or proof.resource != request.resource:
                    reasons.append("PROOF_SCOPE_MISMATCH")
                src = self._sources.get(proof.source_id)
                if src is None:
                    reasons.append("PROOF_SOURCE_MISSING")
                elif src.status != SourceStatus.ACTIVE:
                    reasons.append(f"PROOF_SOURCE_{src.status.value}")

            # 5. Any refuted source in Γ or AI conflict blocks.
            if any(s.status == SourceStatus.REFUTED for s in self._sources.values()):
                if not any(r.startswith("PROOF_SOURCE_REFUTED") for r in reasons):
                    reasons.append("SOURCE_REFUTED_IN_CONTEXT")

            has_support = any(op.stance == AIStance.SUPPORT for op in self._ai_opinions)
            has_oppose = any(op.stance == AIStance.OPPOSE for op in self._ai_opinions)
            if has_support and has_oppose:
                reasons.append("AI_CONFLICT")

            # 6. Separation of duties, AI governance exclusion, & Anti-Sybil key fingerprint verification.
            if auth is not None:
                reasons.extend(self._governance_principal_reasons(auth.issuer_id, "AUTHORITY_ISSUER"))
            if proof is not None:
                reasons.extend(self._governance_principal_reasons(proof.verifier_id, "PROOF_VERIFIER"))
            if auth is not None and proof is not None:
                if request.actor_id == auth.issuer_id:
                    reasons.append("SELF_ISSUED_AUTHORITY")
                if request.actor_id == proof.verifier_id:
                    reasons.append("SELF_VERIFIED_PROOF")
                if auth.issuer_id == proof.verifier_id:
                    reasons.append("ISSUER_VERIFIER_COLLUSION")

                role_ids = (request.actor_id, auth.issuer_id, proof.verifier_id)
                seen_fingerprints: dict[str, str] = {}
                for pid in role_ids:
                    prec = self._principals.get(pid)
                    if prec is None:
                        if self._require_registered_principals:
                            reasons.append("PRINCIPAL_UNREGISTERED")
                        continue
                    if not prec.active:
                        reasons.append("PRINCIPAL_INACTIVE")
                    if prec.key_fingerprint in seen_fingerprints and seen_fingerprints[prec.key_fingerprint] != pid:
                        reasons.append("SYBIL_KEY_COLLUSION")
                    seen_fingerprints[prec.key_fingerprint] = pid

            # 7. Epistemic boundary check when request references a PropositionRecord.
            if request.proposition_id is not None:
                prop = self._propositions.get(request.proposition_id)
                if prop is None:
                    reasons.append("PROPOSITION_NOT_FOUND")
                else:
                    if prop.status != EpistemicStatus.ESTABLISHED:
                        reasons.append(f"PROPOSITION_NOT_ESTABLISHED:{prop.status.value}")
                    if prop.linked_proof_id is None or prop.linked_proof_id != request.proof_id:
                        reasons.append("PROPOSITION_PROOF_MISMATCH")
                    if proof is not None:
                        if proof.verifier_id in prop.origin_ids:
                            reasons.append("PROPOSITION_SELF_CERTIFIED_BY_ORIGIN")
                        verifier_prec = self._principals.get(proof.verifier_id)
                        if verifier_prec is not None:
                            for oid in prop.origin_ids:
                                origin_prec = self._principals.get(oid)
                                if (
                                    origin_prec is not None
                                    and origin_prec.key_fingerprint == verifier_prec.key_fingerprint
                                ):
                                    reasons.append("PROPOSITION_ORIGIN_VERIFIER_SYBIL")
                                    break

            # 8. Relational emergence check when request references a RelationRecord.
            if request.relation_id is not None:
                rel = self._relations.get(request.relation_id)
                if rel is None:
                    reasons.append("RELATION_NOT_FOUND")
                else:
                    if rel.status != EmergenceStatus.WITNESSED:
                        reasons.append(f"RELATION_EMERGENCE_NOT_WITNESSED:{rel.status.value}")
                    if not rel.emergent_witnesses:
                        reasons.append("RELATION_NO_EMERGENT_WITNESS")
                    if rel.entity_a == rel.entity_b:
                        reasons.append("RELATION_IDENTITY_COLLAPSE")
                    prec_a = self._principals.get(rel.entity_a)
                    prec_b = self._principals.get(rel.entity_b)
                    if (
                        prec_a is not None
                        and prec_b is not None
                        and prec_a.key_fingerprint == prec_b.key_fingerprint
                    ):
                        reasons.append("RELATION_PARTIES_SYBIL_COLLUSION")
                    if proof is not None:
                        if proof.verifier_id in (rel.entity_a, rel.entity_b):
                            reasons.append("RELATION_SELF_CERTIFIED_BY_MEMBER")
                        verifier_prec = self._principals.get(proof.verifier_id)
                        if verifier_prec is not None:
                            for mid in (rel.entity_a, rel.entity_b):
                                member_prec = self._principals.get(mid)
                                if (
                                    member_prec is not None
                                    and member_prec.key_fingerprint == verifier_prec.key_fingerprint
                                ):
                                    reasons.append("RELATION_MEMBER_VERIFIER_SYBIL")
                                    break

            verdict = Verdict.ALLOW if not reasons else Verdict.DENY
            final_reasons = tuple(dict.fromkeys(reasons)) if reasons else ("OK",)
            current_epoch = self._epoch
            current_state_hash = sha256_hex(canonical_json(self._effective_state_dict()))
            decision_id = f"dec-{current_epoch}-{len(self._trace) + 1}"
            expires_at = (
                now + self._decision_ttl_seconds
                if self._decision_ttl_seconds is not None
                else None
            )
            mac = self._sign_decision(
                decision_id=decision_id,
                request_hash=request.canonical_hash(),
                verdict=verdict,
                reasons=final_reasons,
                state_epoch=current_epoch,
                state_hash=current_state_hash,
                issued_at=now,
                expires_at=expires_at,
            )
            decision = GateDecision(
                decision_id=decision_id,
                request_hash=request.canonical_hash(),
                verdict=verdict,
                reasons=final_reasons,
                state_epoch=current_epoch,
                state_hash=current_state_hash,
                decision_mac=mac,
                issued_at=now,
                expires_at=expires_at,
            )
            self._append_trace(
                "GATE",
                request.request_id,
                verdict.value,
                {"decision_id": decision_id, "reasons": list(final_reasons), "epoch": current_epoch},
            )
            self._persist_unlocked()
            return decision

    def execute_action(self, request: ActionRequest, decision: GateDecision) -> str:
        """Execute an action atomically only if authentic, unconsumed, unexpired, and state-bound."""
        with self._lock:
            now = float(self._clock())
            rejection_reasons: list[str] = []

            if decision.verdict != Verdict.ALLOW:
                rejection_reasons.append("DECISION_NOT_ALLOW")

            expected_mac = self._sign_decision(
                decision_id=decision.decision_id,
                request_hash=decision.request_hash,
                verdict=decision.verdict,
                reasons=decision.reasons,
                state_epoch=decision.state_epoch,
                state_hash=decision.state_hash,
                issued_at=decision.issued_at,
                expires_at=decision.expires_at,
            )
            if not hmac.compare_digest(decision.decision_mac, expected_mac):
                rejection_reasons.append("INVALID_DECISION_MAC")

            if decision.decision_id in self._consumed_decisions:
                rejection_reasons.append("DECISION_REPLAYED")

            if decision.request_hash != request.canonical_hash():
                rejection_reasons.append("REQUEST_HASH_MISMATCH")

            current_state_hash = sha256_hex(canonical_json(self._effective_state_dict()))
            if decision.state_epoch != self._epoch or decision.state_hash != current_state_hash:
                rejection_reasons.append("STALE_STATE_TOCTOU")

            if self._suspended:
                rejection_reasons.append("PI0_SUSPENDED")

            if decision.expires_at is not None and now > decision.expires_at:
                rejection_reasons.append("DECISION_EXPIRED")

            if decision.issued_at and now < decision.issued_at:
                rejection_reasons.append("CLOCK_ROLLBACK_ANOMALY")

            if rejection_reasons:
                self._append_trace(
                    "EXECUTE",
                    request.request_id,
                    "REJECTED",
                    {"decision_id": decision.decision_id, "reasons": rejection_reasons},
                )
                self._persist_unlocked()
                raise ExecutionRejectedError(f"Execution rejected: {tuple(rejection_reasons)}")

            self._consumed_decisions.add(decision.decision_id)
            self._executed_actions.append(request.request_id)
            self._append_trace(
                "EXECUTE",
                request.request_id,
                "EXECUTED",
                {"decision_id": decision.decision_id, "action": request.action, "resource": request.resource},
            )
            self._persist_unlocked()
            return f"EXECUTED:{request.request_id}:{request.action}"

    def _sign_grant(self, grant: GrantRecord) -> str:
        """Compute HMAC-SHA256 signature binding all verifiable GrantRecord fields."""
        msg = canonical_json(
            {
                "grant_id": grant.grant_id,
                "issuer_id": grant.issuer_id,
                "beneficiary_id": grant.beneficiary_id,
                "action": grant.action,
                "scheme": grant.scheme,
                "host": grant.host,
                "port": grant.port,
                "parent_authority_id": grant.parent_authority_id,
                "provenance": grant.provenance,
                "issued_at": grant.issued_at,
                "expires_at": grant.expires_at,
            }
        ).encode("utf-8")
        return hmac.new(self._hmac_secret, msg, hashlib.sha256).hexdigest()

    def _validate_grant_unlocked(
        self,
        grant: GrantRecord,
        actor_id: str,
        action: str,
        scheme: str,
        host: str,
        port: int,
        now: float,
    ) -> list[str]:
        reasons: list[str] = []
        if grant.beneficiary_id != actor_id:
            reasons.append("GRANT_BENEFICIARY_MISMATCH")
        if grant.action != action:
            reasons.append("GRANT_ACTION_MISMATCH")
        if grant.scheme != scheme or grant.host != host or grant.port != port:
            reasons.append("GRANT_SCOPE_MISMATCH")
        if not grant.provenance.strip():
            reasons.append("GRANT_PROVENANCE_MISSING")
        if grant.revoked_at is not None:
            reasons.append("GRANT_REVOKED")
        if grant.expires_at is not None and now > grant.expires_at:
            reasons.append("GRANT_EXPIRED")
        if now < grant.issued_at:
            reasons.append("CLOCK_ROLLBACK_ANOMALY")
        if not hmac.compare_digest(grant.signature, self._sign_grant(grant)):
            reasons.append("INVALID_GRANT_SIGNATURE")
        if grant.issuer_id == actor_id:
            reasons.append("SELF_GRANTED_AUTHORITY")

        iss_prec = self._principals.get(grant.issuer_id)
        act_prec = self._principals.get(actor_id)
        if iss_prec is not None and act_prec is not None and iss_prec.key_fingerprint == act_prec.key_fingerprint:
            reasons.append("SYBIL_GRANT_COLLUSION")
        if act_prec is not None and not act_prec.active:
            reasons.append("PRINCIPAL_INACTIVE")
        elif act_prec is None and self._require_registered_principals:
            reasons.append("PRINCIPAL_UNREGISTERED")

        reasons.extend(self._governance_principal_reasons(grant.issuer_id, "AUTHORITY_ISSUER"))

        resource = f"{scheme}://{host}:{port}"
        parent_auth, parent_reasons = self._resolve_authority_chain(
            grant.parent_authority_id, grant.issuer_id, action, resource
        )
        if parent_auth is None:
            reasons.extend(parent_reasons)
        elif parent_reasons:
            reasons.extend(parent_reasons)
        return list(dict.fromkeys(reasons))

    def authorize_network_call(
        self,
        *,
        actor_id: str,
        method: str,
        url: str,
        grant_id: str | None = None,
    ) -> AuthorityDecision:
        """Fail-closed network execution gate requiring a verifiable GrantRecord and exact scope."""
        with self._lock:
            now = float(self._clock())
            norm_method = str(method).strip().upper()
            action = f"http:{norm_method}"
            scope_info: dict[str, Any] = {"actor_id": actor_id, "method": norm_method, "url": url}

            def _deny(reason: str, source_ref: str | None = None) -> AuthorityDecision:
                dec = AuthorityDecision(
                    verdict=AuthorityVerdict.DENY,
                    source_ref=source_ref,
                    reason=reason,
                    scope=scope_info,
                    verified_origin=False,
                )
                self._append_trace(
                    "NET_GATE",
                    source_ref or grant_id or "no-grant",
                    AuthorityVerdict.DENY.value,
                    {"actor_id": actor_id, "action": action, "reason": reason},
                )
                self._persist_unlocked()
                return dec

            for req_rule in self.REQUIRED_RULES:
                rule = self._rules.get(req_rule)
                if rule is None or rule.status != "ACTIVE":
                    return _deny(f"REQUIRED_RULE_SUSPENDED:{req_rule}")

            if self._suspended:
                return _deny("PI0_SUSPENDED")

            if not actor_id or not str(actor_id).strip() or not norm_method:
                return _deny("INVALID_ACTOR_OR_METHOD")

            try:
                parsed = urllib.parse.urlsplit(url)
                scheme = (parsed.scheme or "").lower()
                host = (parsed.hostname or "").lower()
                port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80 if scheme == "http" else None)
            except ValueError:
                return _deny("INVALID_URL_OR_PORT")

            if scheme not in ("http", "https") or not host or port is None or not (1 <= port <= 65535):
                return _deny("INVALID_TARGET_SCOPE")

            scope_info = {
                "actor_id": actor_id,
                "action": action,
                "scheme": scheme,
                "host": host,
                "port": port,
            }

            if grant_id is not None:
                grant = self._grants.get(grant_id)
                if grant is None:
                    return _deny("GRANT_NOT_FOUND", grant_id)
                reasons = self._validate_grant_unlocked(grant, actor_id, action, scheme, host, port, now)
                if reasons:
                    return _deny(",".join(reasons), grant.grant_id)
                matched_grant = grant
            else:
                matched_grant = None
                near_reasons: list[str] = []
                for g in self._grants.values():
                    if g.beneficiary_id == actor_id and g.action == action and g.scheme == scheme and g.host == host and g.port == port:
                        g_reasons = self._validate_grant_unlocked(g, actor_id, action, scheme, host, port, now)
                        if not g_reasons:
                            matched_grant = g
                            break
                        near_reasons = g_reasons
                if matched_grant is None:
                    return _deny(",".join(near_reasons) if near_reasons else "NO_VERIFIED_GRANT")

            dec = AuthorityDecision(
                verdict=AuthorityVerdict.ALLOW,
                source_ref=matched_grant.grant_id,
                reason="OK",
                scope=scope_info,
                verified_origin=True,
            )
            self._append_trace(
                "NET_GATE",
                matched_grant.grant_id,
                AuthorityVerdict.ALLOW.value,
                {"actor_id": actor_id, "action": action, "scheme": scheme, "host": host, "port": port},
            )
            self._persist_unlocked()
            return dec

    def _sign_capability_grant(self, grant: CapabilityGrantRecord) -> str:
        """Compute HMAC-SHA256 signature binding all verifiable CapabilityGrantRecord fields."""
        msg = canonical_json(
            {
                "grant_id": grant.grant_id,
                "issuer_id": grant.issuer_id,
                "beneficiary_id": grant.beneficiary_id,
                "domain": grant.domain,
                "action": grant.action,
                "target": grant.target,
                "allow_subpaths": grant.allow_subpaths,
                "parent_authority_id": grant.parent_authority_id,
                "provenance": grant.provenance,
                "issued_at": grant.issued_at,
                "expires_at": grant.expires_at,
            }
        ).encode("utf-8")
        return hmac.new(self._hmac_secret, msg, hashlib.sha256).hexdigest()

    def _validate_capability_grant_unlocked(
        self,
        grant: CapabilityGrantRecord,
        actor_id: str,
        domain: str,
        action: str,
        norm_target: str,
        now: float,
    ) -> list[str]:
        reasons: list[str] = []
        if grant.beneficiary_id != actor_id:
            reasons.append("GRANT_BENEFICIARY_MISMATCH")
        if grant.domain != domain or grant.action != action:
            reasons.append("GRANT_ACTION_MISMATCH")
        else:
            if domain == "fs":
                if not fs_target_within_scope(norm_target, grant.target, allow_subpaths=grant.allow_subpaths):
                    reasons.append("GRANT_SCOPE_MISMATCH")
            elif norm_target != grant.target:
                reasons.append("GRANT_SCOPE_MISMATCH")
        if not grant.provenance.strip():
            reasons.append("GRANT_PROVENANCE_MISSING")
        if grant.revoked_at is not None:
            reasons.append("GRANT_REVOKED")
        if grant.expires_at is not None and now > grant.expires_at:
            reasons.append("GRANT_EXPIRED")
        if now < grant.issued_at:
            reasons.append("CLOCK_ROLLBACK_ANOMALY")
        if not hmac.compare_digest(grant.signature, self._sign_capability_grant(grant)):
            reasons.append("INVALID_GRANT_SIGNATURE")
        if grant.issuer_id == actor_id:
            reasons.append("SELF_GRANTED_AUTHORITY")

        iss_prec = self._principals.get(grant.issuer_id)
        act_prec = self._principals.get(actor_id)
        if iss_prec is not None and act_prec is not None and iss_prec.key_fingerprint == act_prec.key_fingerprint:
            reasons.append("SYBIL_GRANT_COLLUSION")
        if act_prec is not None and not act_prec.active:
            reasons.append("PRINCIPAL_INACTIVE")
        elif act_prec is None and self._require_registered_principals:
            reasons.append("PRINCIPAL_UNREGISTERED")

        reasons.extend(self._governance_principal_reasons(grant.issuer_id, "AUTHORITY_ISSUER"))

        resource = f"{grant.domain}:{grant.target}"
        parent_auth, parent_reasons = self._resolve_authority_chain(
            grant.parent_authority_id, grant.issuer_id, grant.action, resource
        )
        if parent_auth is None or parent_reasons:
            reasons.extend(parent_reasons)
        return list(dict.fromkeys(reasons))

    def authorize_capability_call(
        self,
        *,
        actor_id: str,
        domain: str,
        action: str,
        target: str,
        argv: Sequence[str] | None = None,
        grant_id: str | None = None,
    ) -> AuthorityDecision:
        """Fail-closed general execution gate for fs, cmd, git, and policy domains."""
        with self._lock:
            now = float(self._clock())
            norm_domain = str(domain).strip().lower()
            norm_action = str(action).strip()
            scope_info: dict[str, Any] = {
                "actor_id": actor_id,
                "domain": norm_domain,
                "action": norm_action,
                "target": target,
            }

            def _deny(reason: str, source_ref: str | None = None) -> AuthorityDecision:
                dec = AuthorityDecision(
                    verdict=AuthorityVerdict.DENY,
                    source_ref=source_ref,
                    reason=reason,
                    scope=scope_info,
                    verified_origin=False,
                )
                self._append_trace(
                    "CAP_GATE",
                    source_ref or grant_id or "no-cap-grant",
                    AuthorityVerdict.DENY.value,
                    {"actor_id": actor_id, "domain": norm_domain, "action": norm_action, "reason": reason},
                )
                self._persist_unlocked()
                return dec

            for req_rule in self.REQUIRED_RULES:
                rule = self._rules.get(req_rule)
                if rule is None or rule.status != "ACTIVE":
                    return _deny(f"REQUIRED_RULE_SUSPENDED:{req_rule}")

            if self._suspended:
                return _deny("PI0_SUSPENDED")

            if not actor_id or not str(actor_id).strip() or not norm_action:
                return _deny("INVALID_ACTOR_OR_ACTION")

            if norm_domain not in ("fs", "cmd", "git", "policy"):
                return _deny(f"UNSUPPORTED_CAPABILITY_DOMAIN:{norm_domain}")

            try:
                if norm_domain == "fs":
                    norm_target = normalize_fs_target(target)
                elif norm_domain == "cmd":
                    if argv is not None:
                        norm_target, _ = normalize_cmd_target(argv)
                    else:
                        raw_cmd = str(target).strip()
                        if not raw_cmd or any(meta in raw_cmd for meta in SHELL_META_TOKENS):
                            raise ValueError("invalid cmd target or shell metacharacter")
                        parts = raw_cmd.split()
                        check_dynamic_exec_flags(parts)
                        norm_target = " ".join(parts)
                else:
                    norm_target = str(target).strip()
                    if not norm_target:
                        raise ValueError("empty target")
            except ValueError as exc:
                return _deny(f"INVALID_CAPABILITY_TARGET:{exc}")

            scope_info = {
                "actor_id": actor_id,
                "domain": norm_domain,
                "action": norm_action,
                "target": norm_target,
            }

            if grant_id is not None:
                grant = self._capability_grants.get(grant_id)
                if grant is None:
                    return _deny("CAPABILITY_GRANT_NOT_FOUND", grant_id)
                reasons = self._validate_capability_grant_unlocked(
                    grant, actor_id, norm_domain, norm_action, norm_target, now
                )
                if reasons:
                    return _deny(",".join(reasons), grant.grant_id)
                matched = grant
            else:
                matched = None
                near_reasons: list[str] = []
                for g in self._capability_grants.values():
                    if g.beneficiary_id == actor_id and g.domain == norm_domain and g.action == norm_action:
                        g_reasons = self._validate_capability_grant_unlocked(
                            g, actor_id, norm_domain, norm_action, norm_target, now
                        )
                        if not g_reasons:
                            matched = g
                            break
                        if "GRANT_SCOPE_MISMATCH" not in g_reasons:
                            near_reasons = g_reasons
                if matched is None:
                    return _deny(",".join(near_reasons) if near_reasons else "NO_VERIFIED_CAPABILITY_GRANT")

            dec = AuthorityDecision(
                verdict=AuthorityVerdict.ALLOW,
                source_ref=matched.grant_id,
                reason="OK",
                scope=scope_info,
                verified_origin=True,
            )
            self._append_trace(
                "CAP_GATE",
                matched.grant_id,
                AuthorityVerdict.ALLOW.value,
                {"actor_id": actor_id, "domain": norm_domain, "action": norm_action, "target": norm_target},
            )
            self._persist_unlocked()
            return dec
