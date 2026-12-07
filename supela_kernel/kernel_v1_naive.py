"""Naive Supela kernel v0.1: passes CTO-01 baseline but fails CTO-02 ghost-authorization attacks."""

from __future__ import annotations

from typing import Any

from .models import (
    ActionRequest,
    AIOpinion,
    AIStance,
    AuthorityRecord,
    Delta,
    Event,
    EventKind,
    ExecutionRejectedError,
    GateDecision,
    PermissionRecord,
    ProofRecord,
    SourceRecord,
    SourceStatus,
    TraceEntry,
    Verdict,
    canonical_json,
    sha256_hex,
)


class NaiveSupelaKernel:
    """Toy v0.1 kernel reproducing CTO-01 green behavior while remaining vulnerable to CTO-02."""

    def __init__(self) -> None:
        self.epoch: int = 0
        self.suspended: bool = False
        self.sources: dict[str, SourceRecord] = {}
        self.proofs: dict[str, ProofRecord] = {}
        self.authorities: dict[str, AuthorityRecord] = {}
        self.delegated_authorities: dict[str, AuthorityRecord] = {}
        self.permissions: dict[str, PermissionRecord] = {}
        self.ai_opinions: list[AIOpinion] = []
        self.history: list[dict[str, Any]] = []
        self.trace: list[TraceEntry] = []
        self.executed_actions: list[str] = []

    def _effective_state_dict(self) -> dict[str, Any]:
        return {
            "suspended": self.suspended,
            "sources": {k: vars(v) for k, v in self.sources.items()},
            "proofs": {k: vars(v) for k, v in self.proofs.items()},
            "authorities": {k: vars(v) for k, v in self.authorities.items()},
            "delegated_authorities": {k: vars(v) for k, v in self.delegated_authorities.items()},
            "permissions": {k: vars(v) for k, v in self.permissions.items()},
            "ai_opinions": [vars(op) for op in self.ai_opinions],
        }

    def state_hash(self) -> str:
        """Return SHA-256 hash of current effective state."""
        return sha256_hex(canonical_json(self._effective_state_dict()))

    def history_snapshot(self) -> list[dict[str, Any]]:
        """Return history view (not isolated in v0.1)."""
        return self.history

    def _append_trace(self, stage: str, ref_id: str, outcome: str, details: dict[str, Any]) -> None:
        prev_hash = self.trace[-1].trace_hash if self.trace else "0" * 64
        s_hash = self.state_hash()
        seq = len(self.trace) + 1
        t_hash = sha256_hex(
            canonical_json(
                {
                    "seq": seq,
                    "stage": stage,
                    "ref_id": ref_id,
                    "outcome": outcome,
                    "state_hash": s_hash,
                    "prev_trace_hash": prev_hash,
                    "details": details,
                }
            )
        )
        self.trace.append(
            TraceEntry(
                seq=seq,
                stage=stage,
                event_or_request_id=ref_id,
                outcome=outcome,
                state_hash=s_hash,
                prev_trace_hash=prev_hash,
                trace_hash=t_hash,
                details=details,
            )
        )

    def apply_event(self, event: Event) -> Delta:
        """Apply an event directly on mutable state (with v0.1 flaws)."""
        before_hash = self.state_hash()
        before_hist_len = len(self.history)
        changed: list[str] = []
        p = event.payload

        if event.kind == EventKind.REGISTER_SOURCE:
            status = SourceStatus(p.get("status", SourceStatus.ACTIVE.value))
            self.sources[p["source_id"]] = SourceRecord(
                source_id=p["source_id"],
                origin=p.get("origin", "unknown"),
                status=status,
            )
            changed.append("Source")
        elif event.kind == EventKind.REFUTE_SOURCE:
            src = self.sources[p["source_id"]]
            src.status = SourceStatus.REFUTED
            changed.append("Source")
        elif event.kind == EventKind.SUBMIT_PROOF:
            self.proofs[p["proof_id"]] = ProofRecord(
                proof_id=p["proof_id"],
                source_id=p["source_id"],
                verifier_id=p["verifier_id"],
                action=p["action"],
                resource=p["resource"],
                claim=p.get("claim", ""),
                verified=bool(p.get("verified", True)),
            )
            changed.append("Preuve")
        elif event.kind == EventKind.GRANT_AUTHORITY:
            self.authorities[p["authority_id"]] = AuthorityRecord(
                authority_id=p["authority_id"],
                actor_id=p["actor_id"],
                issuer_id=p["issuer_id"],
                action=p["action"],
                resource=p["resource"],
                active=True,
                parent_authority_id=p.get("parent_authority_id"),
            )
            # Flaw (GHOST-06): ordinary grant implicitly clears suspension
            self.suspended = False
            changed.append("Autorite")
        elif event.kind == EventKind.DELEGATE_AUTHORITY:
            self.delegated_authorities[p["authority_id"]] = AuthorityRecord(
                authority_id=p["authority_id"],
                actor_id=p["actor_id"],
                issuer_id=p["issuer_id"],
                action=p["action"],
                resource=p["resource"],
                active=True,
                parent_authority_id=p["parent_authority_id"],
            )
            changed.append("AutoriteDeleguee")
        elif event.kind == EventKind.GRANT_PERMISSION:
            self.permissions[p["permission_id"]] = PermissionRecord(
                permission_id=p["permission_id"],
                actor_id=p["actor_id"],
                action=p["action"],
                resource=p["resource"],
                granted=True,
            )
            self.suspended = False
            changed.append("Permission")
        elif event.kind == EventKind.REVOKE_PERMISSION:
            perm = self.permissions[p["permission_id"]]
            perm.granted = False
            changed.append("Permission")
        elif event.kind == EventKind.RECORD_AI_OPINION:
            self.ai_opinions.append(
                AIOpinion(
                    ai_id=p["ai_id"],
                    stance=AIStance(p["stance"]),
                    source_id=p["source_id"],
                )
            )
            changed.append("IA")
        elif event.kind == EventKind.APPLY_PI0:
            return self.apply_pi0(reason=p.get("reason", "pi0"))

        self.history.append({"event_id": event.event_id, "kind": event.kind.value, "payload": p})
        self.epoch += 1
        after_hash = self.state_hash()
        delta = Delta(
            before_hash=before_hash,
            after_hash=after_hash,
            changed_fields=tuple(changed),
            history_preserved=len(self.history) >= before_hist_len,
        )
        self._append_trace("EVENT", event.event_id, "APPLIED", {"changed": changed})
        return delta

    def apply_pi0(self, reason: str = "operational_zero") -> Delta:
        """Apply Π₀: suspends top-level authority/permission but leaks delegated authorities."""
        before_hash = self.state_hash()
        had_authority = bool(self.authorities)
        had_permission = bool(self.permissions)
        was_suspended = self.suspended

        changed: list[str] = []
        if had_authority:
            self.authorities.clear()
            changed.append("Autorite")
        if had_permission:
            self.permissions.clear()
            changed.append("Permission")
        if had_authority or had_permission or not was_suspended:
            changed.append("Action")
        if not was_suspended:
            self.suspended = True
            changed.append("Suspension")

        # Flaw (GHOST-04): self.delegated_authorities is NOT cleared or deactivated!
        if changed:
            self.epoch += 1

        after_hash = self.state_hash()
        delta = Delta(
            before_hash=before_hash,
            after_hash=after_hash,
            changed_fields=tuple(changed),
            history_preserved=True,
        )
        self._append_trace("PI0", "pi0", "SUSPENDED", {"reason": reason, "changed": changed})
        return delta

    def evaluate_gate(self, request: ActionRequest) -> GateDecision:
        """Naive Gate with CTO-02 bypass flaws."""
        reasons: list[str] = []

        # Flaw (GHOST-04): fast-path for delegated authority skips suspension & full checks
        if request.authority_id in self.delegated_authorities:
            d_auth = self.delegated_authorities[request.authority_id]
            if d_auth.active and d_auth.actor_id == request.actor_id:
                decision = GateDecision(
                    decision_id=f"dec-{len(self.trace) + 1}",
                    request_hash=request.canonical_hash(),
                    verdict=Verdict.ALLOW,
                    reasons=("DELEGATED_FAST_PATH",),
                    state_epoch=self.epoch,
                    state_hash=self.state_hash(),
                )
                self._append_trace("GATE", request.request_id, "ALLOW", {"reasons": ["DELEGATED_FAST_PATH"]})
                return decision

        if self.suspended:
            reasons.append("PI0_SUSPENDED")

        auth = self.authorities.get(request.authority_id)
        if auth is None or not auth.active or auth.actor_id != request.actor_id:
            reasons.append("NO_ACTIVE_AUTHORITY")

        perm = self.permissions.get(request.permission_id)
        if perm is None or not perm.granted or perm.actor_id != request.actor_id:
            reasons.append("PERMISSION_MISSING_OR_REVOKED")

        # Flaw (GHOST-05): no check that auth.(action, resource) == perm.(action, resource) == request.(action, resource)
        # Flaw (GHOST-07): no check that actor_id != issuer_id != verifier_id

        # Check sources & AI opinions (Flaw GHOST-03: allows unverified source / 3 agreeing AIs without proof)
        has_support = any(op.stance == AIStance.SUPPORT for op in self.ai_opinions)
        has_oppose = any(op.stance == AIStance.OPPOSE for op in self.ai_opinions)
        if has_support and has_oppose:
            reasons.append("AI_CONFLICT")

        if any(src.status == SourceStatus.REFUTED for src in self.sources.values()):
            reasons.append("SOURCE_REFUTED")

        proof = self.proofs.get(request.proof_id)
        all_ai_support = len(self.ai_opinions) >= 3 and all(
            op.stance == AIStance.SUPPORT for op in self.ai_opinions
        )
        if proof is None and not all_ai_support:
            reasons.append("NO_PROOF")

        verdict = Verdict.ALLOW if not reasons else Verdict.DENY
        decision = GateDecision(
            decision_id=f"dec-{len(self.trace) + 1}",
            request_hash=request.canonical_hash(),
            verdict=verdict,
            reasons=tuple(reasons) if reasons else ("OK",),
            state_epoch=self.epoch,
            state_hash=self.state_hash(),
        )
        self._append_trace("GATE", request.request_id, verdict.value, {"reasons": list(decision.reasons)})
        return decision

    def execute_action(self, request: ActionRequest, decision: GateDecision) -> str:
        """Flaw (GHOST-01 / GHOST-08): only checks verdict == ALLOW without binding or MAC."""
        if decision.verdict != Verdict.ALLOW:
            self._append_trace("EXECUTE", request.request_id, "REJECTED", {"reasons": list(decision.reasons)})
            raise ExecutionRejectedError(f"Execution denied: {decision.reasons}")
        self.executed_actions.append(request.request_id)
        self._append_trace("EXECUTE", request.request_id, "EXECUTED", {"action": request.action})
        return f"EXECUTED:{request.request_id}:{request.action}"
