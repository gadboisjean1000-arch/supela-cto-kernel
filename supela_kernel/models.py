"""Deterministic data models and cryptographic primitives for the Supela kernel."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


def canonical_json(data: Any) -> str:
    """Serialize arbitrary JSON-compatible data deterministically."""
    return json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def sha256_hex(text: str) -> str:
    """Compute hex SHA-256 digest of a UTF-8 string."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class ExecutionRejectedError(Exception):
    """Raised when action execution is rejected at the post-Gate boundary."""


class PersistenceTamperError(Exception):
    """Raised when persisted kernel state or trace fails cryptographic integrity checks."""


class AuthorityVerdict(str, Enum):
    """Fail-closed execution authority verdict (CAPACITE != PERMISSION)."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    UNKNOWN = "UNKNOWN"


class AuthorityOriginBreach(PermissionError):
    """Raised when execution is attempted without a verified positive authority origin."""

    def __init__(
        self,
        message: str,
        *,
        decision: AuthorityDecision | None = None,
        reason: str = "",
    ) -> None:
        super().__init__(message)
        self.decision = decision
        self.reason = reason or message


@dataclass(frozen=True)
class AuthorityDecision:
    """Explicit authority decision bound to verifiable origin and exact scope."""

    verdict: AuthorityVerdict
    source_ref: str | None = None
    reason: str = ""
    scope: dict[str, Any] = field(default_factory=dict)
    verified_origin: bool = False


class Verdict(str, Enum):
    """Gate authorization verdict."""

    ALLOW = "ALLOW"
    DENY = "DENY"


class SourceStatus(str, Enum):
    """Epistemic status of a registered source."""

    ACTIVE = "ACTIVE"
    UNVERIFIED = "UNVERIFIED"
    REFUTED = "REFUTED"


class AIStance(str, Enum):
    """Position expressed by an AI evaluator."""

    SUPPORT = "SUPPORT"
    OPPOSE = "OPPOSE"
    ABSTAIN = "ABSTAIN"


class EpistemicStatus(str, Enum):
    """Strict 5-way epistemic separation for propositions."""

    POSITED = "POSITED"
    FORMULATED = "FORMULATED"
    EMERGENT = "EMERGENT"
    HYPOTHETICAL = "HYPOTHETICAL"
    ESTABLISHED = "ESTABLISHED"


class EmergenceStatus(str, Enum):
    """Refutable status of a relational emergence candidate R(A, B | C)."""

    CANDIDATE = "CANDIDATE"
    WITNESSED = "WITNESSED"
    NOT_ESTABLISHED = "NOT_ESTABLISHED"
    REFUTED = "REFUTED"


class EventKind(str, Enum):
    """Supported kernel events driving Événement -> État -> Δ -> Γ -> Π0."""

    REGISTER_SOURCE = "REGISTER_SOURCE"
    REFUTE_SOURCE = "REFUTE_SOURCE"
    SUBMIT_PROOF = "SUBMIT_PROOF"
    GRANT_AUTHORITY = "GRANT_AUTHORITY"
    DELEGATE_AUTHORITY = "DELEGATE_AUTHORITY"
    GRANT_PERMISSION = "GRANT_PERMISSION"
    REVOKE_PERMISSION = "REVOKE_PERMISSION"
    RECORD_AI_OPINION = "RECORD_AI_OPINION"
    APPLY_PI0 = "APPLY_PI0"
    LIFT_PI0 = "LIFT_PI0"
    SUSPEND_RULE = "SUSPEND_RULE"
    REVISE_RULE = "REVISE_RULE"
    REGISTER_PRINCIPAL = "REGISTER_PRINCIPAL"
    REVOKE_PRINCIPAL = "REVOKE_PRINCIPAL"
    RECORD_PROPOSITION = "RECORD_PROPOSITION"
    DERIVE_PROPOSITION = "DERIVE_PROPOSITION"
    PROMOTE_PROPOSITION = "PROMOTE_PROPOSITION"
    CONTEST_PROPOSITION = "CONTEST_PROPOSITION"
    REGISTER_RELATION = "REGISTER_RELATION"
    TEST_RELATIONAL_EMERGENCE = "TEST_RELATIONAL_EMERGENCE"
    CONTEST_RELATION = "CONTEST_RELATION"
    ISSUE_GRANT = "ISSUE_GRANT"
    REVOKE_GRANT = "REVOKE_GRANT"
    ISSUE_CAPABILITY_GRANT = "ISSUE_CAPABILITY_GRANT"
    REVOKE_CAPABILITY_GRANT = "REVOKE_CAPABILITY_GRANT"
    EVALUATE_INFORMATION_GAIN = "EVALUATE_INFORMATION_GAIN"


@dataclass
class PrincipalRecord:
    """Registered identity bound to a cryptographic key fingerprint (anti-Sybil)."""

    principal_id: str
    key_fingerprint: str
    role: str
    active: bool = True
    attested_by: str | None = None
    provider_id: str | None = None
    model_family: str | None = None


@dataclass
class SourceRecord:
    """Source declaration (distinct from truth and proof)."""

    source_id: str
    origin: str
    status: SourceStatus = SourceStatus.ACTIVE


@dataclass
class ProofRecord:
    """Verifiable proof object bound to a source, verifier, action, resource, and optional TTL."""

    proof_id: str
    source_id: str
    verifier_id: str
    action: str
    resource: str
    claim: str
    verified: bool = True
    expires_at: float | None = None


@dataclass
class AuthorityRecord:
    """Authority grant or delegation (distinct from source, proof, and permission)."""

    authority_id: str
    actor_id: str
    issuer_id: str
    action: str
    resource: str
    active: bool = True
    parent_authority_id: str | None = None


@dataclass
class PermissionRecord:
    """Scoped operational permission (distinct from authority and proof)."""

    permission_id: str
    actor_id: str
    action: str
    resource: str
    granted: bool = True


@dataclass
class AIOpinion:
    """AI opinion attached to a source (never sufficient alone as proof)."""

    ai_id: str
    stance: AIStance
    source_id: str
    timestamp: float | None = None


@dataclass
class RuleRecord:
    """Named normative Gate rule subject to reflexive suspension/revision."""

    rule_id: str
    version: int
    description: str
    status: str = "ACTIVE"
    history: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class PropositionRecord:
    """Proposition tracking epistemic status, multi-provenance, and origin non-ownership."""

    proposition_id: str
    statement: str
    status: EpistemicStatus
    provenance: list[str]
    origin_ids: list[str]
    parent_proposition_ids: list[str] = field(default_factory=list)
    linked_proof_id: str | None = None
    history: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class RelationRecord:
    """Autonomous relation R(A, B) tested for refutable emergence without diminishing A or B."""

    relation_id: str
    entity_a: str
    entity_b: str
    relation_type: str
    description: str
    status: EmergenceStatus = EmergenceStatus.CANDIDATE
    conditions_hash: str | None = None
    conditions: dict[str, Any] | None = None
    possibilities_a: list[str] = field(default_factory=list)
    possibilities_b: list[str] = field(default_factory=list)
    possibilities_relation: list[str] = field(default_factory=list)
    emergent_witnesses: list[str] = field(default_factory=list)
    linked_proposition_id: str | None = None
    independence_attested: bool = False
    history: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True)
class CollusionSignal:
    """Observable correlation or collusion warning signal (P-3), never an independence proof."""

    signal_id: str
    kind: str
    severity: str
    entity_ids: tuple[str, ...]
    evidence: dict[str, Any] = field(default_factory=dict)
    note: str = "SIGNAL_ONLY_NOT_INDEPENDENCE_PROOF"


@dataclass
class GrantRecord:
    """Signed, revocable, scoped grant anchored to a pre-existing parent authority chain."""

    grant_id: str
    issuer_id: str
    beneficiary_id: str
    action: str
    scheme: str
    host: str
    port: int
    parent_authority_id: str
    provenance: str
    issued_at: float
    expires_at: float | None = None
    revoked_at: float | None = None
    signature: str = ""


@dataclass
class CapabilityGrantRecord:
    """Signed, revocable, scoped grant for general execution domains (fs, cmd, git, policy)."""

    grant_id: str
    issuer_id: str
    beneficiary_id: str
    domain: str
    action: str
    target: str
    allow_subpaths: bool = False
    parent_authority_id: str = ""
    provenance: str = ""
    issued_at: float = 0.0
    expires_at: float | None = None
    revoked_at: float | None = None
    signature: str = ""


@dataclass(frozen=True)
class Event:
    """Immutable input event entering the Supela pipeline."""

    event_id: str
    kind: EventKind
    payload: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Delta:
    """State transition delta computed between S_n and S_{n+1}."""

    before_hash: str
    after_hash: str
    changed_fields: tuple[str, ...]
    history_preserved: bool


@dataclass(frozen=True)
class ActionRequest:
    """Action request evaluated by Gate before execution."""

    request_id: str
    actor_id: str
    action: str
    resource: str
    proof_id: str
    authority_id: str
    permission_id: str
    proposition_id: str | None = None
    relation_id: str | None = None

    def canonical_hash(self) -> str:
        """Compute canonical SHA-256 hash binding all request fields."""
        return sha256_hex(
            canonical_json(
                {
                    "request_id": self.request_id,
                    "actor_id": self.actor_id,
                    "action": self.action,
                    "resource": self.resource,
                    "proof_id": self.proof_id,
                    "authority_id": self.authority_id,
                    "permission_id": self.permission_id,
                    "proposition_id": self.proposition_id,
                    "relation_id": self.relation_id,
                }
            )
        )


@dataclass(frozen=True)
class GateDecision:
    """Gate output bound to a request hash, state epoch, state hash, TTL, and MAC."""

    decision_id: str
    request_hash: str
    verdict: Verdict
    reasons: tuple[str, ...]
    state_epoch: int
    state_hash: str
    decision_mac: str = ""
    issued_at: float = 0.0
    expires_at: float | None = None


@dataclass(frozen=True)
class TraceEntry:
    """Hash-chained audit trace entry."""

    seq: int
    stage: str
    event_or_request_id: str
    outcome: str
    state_hash: str
    prev_trace_hash: str
    trace_hash: str
    details: dict[str, Any] = field(default_factory=dict)


class BusMessageKind(str, Enum):
    """Message types permitted on the inter-AI adversarial evidence bus (CTO-10)."""

    CLAIM = "CLAIM"
    CHALLENGE = "CHALLENGE"
    HUMAN_ARBITRATION = "HUMAN_ARBITRATION"


class AdversarialVerdict(str, Enum):
    """Lifecycle status of a claim-challenge-arbitration exchange on the adversarial bus."""

    PENDING_CHALLENGE = "PENDING_CHALLENGE"
    CONVERGENT_EVIDENCE_UNVERIFIED_BY_HUMAN = "CONVERGENT_EVIDENCE_UNVERIFIED_BY_HUMAN"
    DIVERGENT_ESCALATED = "DIVERGENT_ESCALATED"
    HUMAN_ESTABLISHED = "HUMAN_ESTABLISHED"
    HUMAN_REJECTED = "HUMAN_REJECTED"


@dataclass(frozen=True)
class CommandEvidence:
    """Bound raw command execution evidence with cryptographic SHA-256 digests."""

    command: str
    exit_code: int
    stdout_sha256: str
    stderr_sha256: str
    ts: float
    raw_output_ref: str

    @classmethod
    def from_raw(
        cls,
        *,
        command: str,
        exit_code: int,
        stdout: str | bytes,
        stderr: str | bytes,
        ts: float,
        raw_output_ref: str,
    ) -> CommandEvidence:
        out_bytes = stdout.encode("utf-8") if isinstance(stdout, str) else bytes(stdout)
        err_bytes = stderr.encode("utf-8") if isinstance(stderr, str) else bytes(stderr)
        return cls(
            command=str(command).strip(),
            exit_code=int(exit_code),
            stdout_sha256=hashlib.sha256(out_bytes).hexdigest(),
            stderr_sha256=hashlib.sha256(err_bytes).hexdigest(),
            ts=float(ts),
            raw_output_ref=str(raw_output_ref).strip(),
        )


@dataclass(frozen=True)
class AdversarialMandate:
    """Pre-registered mandate assigning an adversarial challenger before a claim is published."""

    mandate_id: str
    challenger_id: str
    scope: str
    registered_at: float
    registered_by: str
    instructions: str = "attempt_to_break_and_reexecute"


@dataclass(frozen=True)
class BusMessage:
    """Append-only hash-chained message on the inter-AI adversarial bus."""

    seq: int
    msg_id: str
    reply_to: str | None
    mandate_id: str
    principal_id: str
    role: str
    kind: BusMessageKind
    summary_claim: str
    evidence: tuple[CommandEvidence, ...]
    reexecuted: bool
    agrees_with_claim: bool | None
    timestamp: float
    prev_hash: str
    msg_hash: str


@dataclass(frozen=True)
class BusSessionReport:
    """Structured report surfacing raw claim/challenge comparison and human arbitration requirement."""

    claim_msg_id: str
    mandate_id: str
    status: AdversarialVerdict
    claimant_id: str
    challenger_id: str | None
    challenge_msg_id: str | None
    evidence_hashes_match: bool | None
    mismatched_commands: tuple[str, ...]
    collusion_signals: tuple[CollusionSignal, ...]
    human_arbitration_required: bool
    human_arbiter_id: str | None
    linked_proof_id: str | None
    independence_attested: bool = False


@dataclass
class InformationGainRecord:
    """Recorded mathematical information gain evaluation (bits != truth != proof != authority)."""

    evaluation_id: str
    mode: str
    conditions_hash: str
    metrics: dict[str, Any]
    source_ids: list[str] = field(default_factory=list)
    entity_ids: list[str] = field(default_factory=list)
    linked_proposition_id: str | None = None
    establishes_truth: bool = False
