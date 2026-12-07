"""Adversarial inter-AI evidence bus enforcing re-execution, collusion signals, and human arbitration (CTO-10)."""

from __future__ import annotations

import hmac
import json
import sqlite3
import threading
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Callable

from .models import (
    AdversarialMandate,
    AdversarialVerdict,
    BusMessage,
    BusMessageKind,
    BusSessionReport,
    CollusionSignal,
    CommandEvidence,
    Event,
    EventKind,
    ExecutionRejectedError,
    PersistenceTamperError,
    canonical_json,
    sha256_hex,
)

_HEX_DIGITS = frozenset("0123456789abcdef")


def _is_sha256_hex(value: str) -> bool:
    s = str(value).strip().lower()
    return len(s) == 64 and all(ch in _HEX_DIGITS for ch in s)


def _evidence_to_dict(ev: CommandEvidence) -> dict[str, Any]:
    return {
        "command": ev.command,
        "exit_code": ev.exit_code,
        "stdout_sha256": ev.stdout_sha256,
        "stderr_sha256": ev.stderr_sha256,
        "ts": ev.ts,
        "raw_output_ref": ev.raw_output_ref,
    }


def _evidence_from_dict(raw: dict[str, Any]) -> CommandEvidence:
    return CommandEvidence(
        command=str(raw["command"]),
        exit_code=int(raw["exit_code"]),
        stdout_sha256=str(raw["stdout_sha256"]),
        stderr_sha256=str(raw["stderr_sha256"]),
        ts=float(raw["ts"]),
        raw_output_ref=str(raw["raw_output_ref"]),
    )


def _compute_bus_msg_hash(
    *,
    seq: int,
    msg_id: str,
    reply_to: str | None,
    mandate_id: str,
    principal_id: str,
    role: str,
    kind: BusMessageKind,
    summary_claim: str,
    evidence: Sequence[CommandEvidence],
    reexecuted: bool,
    agrees_with_claim: bool | None,
    timestamp: float,
    prev_hash: str,
) -> str:
    return sha256_hex(
        canonical_json(
            {
                "seq": seq,
                "msg_id": msg_id,
                "reply_to": reply_to,
                "mandate_id": mandate_id,
                "principal_id": principal_id,
                "role": role,
                "kind": kind.value,
                "summary_claim": summary_claim,
                "evidence": [_evidence_to_dict(ev) for ev in evidence],
                "reexecuted": reexecuted,
                "agrees_with_claim": agrees_with_claim,
                "timestamp": timestamp,
                "prev_hash": prev_hash,
            }
        )
    )


class AdversarialEvidenceBus:
    """Append-only hash-chained adversarial bus requiring raw command hashes, re-execution, and human arbitration."""

    def __init__(
        self,
        kernel: Any,
        *,
        db_path: str | Path | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._kernel = kernel
        self._clock: Callable[[], float] = clock or time.time
        self._mandates: dict[str, AdversarialMandate] = {}
        self._messages: list[BusMessage] = []
        self._messages_by_id: dict[str, BusMessage] = {}
        self._challenges_by_claim: dict[str, str] = {}
        self._session_signals: dict[str, list[CollusionSignal]] = {}
        self._arbitrations: dict[str, dict[str, Any]] = {}

        self._conn: sqlite3.Connection | None = None
        if db_path is not None:
            p = Path(db_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(p), check_same_thread=False)
            try:
                self._conn.execute("PRAGMA journal_mode=WAL;")
                self._conn.execute("PRAGMA synchronous=FULL;")
                self._init_schema()
                self._load_from_db()
            except Exception:
                self._conn.close()
                self._conn = None
                raise

    def _init_schema(self) -> None:
        assert self._conn is not None
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS bus_mandates (
                    mandate_id TEXT PRIMARY KEY,
                    challenger_id TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    registered_at REAL NOT NULL,
                    registered_by TEXT NOT NULL,
                    instructions TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS bus_messages (
                    seq INTEGER PRIMARY KEY,
                    msg_id TEXT UNIQUE NOT NULL,
                    reply_to TEXT,
                    mandate_id TEXT NOT NULL,
                    principal_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    summary_claim TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    reexecuted INTEGER NOT NULL,
                    agrees_with_claim INTEGER,
                    timestamp REAL NOT NULL,
                    prev_hash TEXT NOT NULL,
                    msg_hash TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS bus_arbitrations (
                    claim_msg_id TEXT PRIMARY KEY,
                    msg_id TEXT NOT NULL,
                    arbiter_id TEXT NOT NULL,
                    approved INTEGER NOT NULL,
                    rationale TEXT NOT NULL,
                    override_uncontested INTEGER NOT NULL,
                    linked_proof_id TEXT
                )
                """
            )

    def _load_from_db(self) -> None:
        assert self._conn is not None
        mandate_rows = self._conn.execute(
            "SELECT mandate_id, challenger_id, scope, registered_at, registered_by, instructions FROM bus_mandates"
        ).fetchall()
        for mid, cid, scope, reg_at, reg_by, instr in mandate_rows:
            self._mandates[mid] = AdversarialMandate(
                mandate_id=mid,
                challenger_id=cid,
                scope=scope,
                registered_at=float(reg_at),
                registered_by=reg_by,
                instructions=instr,
            )

        msg_rows = self._conn.execute(
            """
            SELECT seq, msg_id, reply_to, mandate_id, principal_id, role, kind,
                   summary_claim, evidence_json, reexecuted, agrees_with_claim,
                   timestamp, prev_hash, msg_hash
            FROM bus_messages ORDER BY seq ASC
            """
        ).fetchall()
        for row in msg_rows:
            (
                seq,
                msg_id,
                reply_to,
                mandate_id,
                principal_id,
                role,
                kind_str,
                summary_claim,
                evidence_json,
                reexec_int,
                agrees_int,
                ts,
                prev_hash,
                msg_hash,
            ) = row
            try:
                evidence = tuple(_evidence_from_dict(item) for item in json.loads(evidence_json))
                kind = BusMessageKind(kind_str)
            except (KeyError, ValueError, TypeError, json.JSONDecodeError) as exc:
                raise PersistenceTamperError(f"Corrupted bus message payload at seq={seq}.") from exc
            msg = BusMessage(
                seq=int(seq),
                msg_id=str(msg_id),
                reply_to=reply_to,
                mandate_id=str(mandate_id),
                principal_id=str(principal_id),
                role=str(role),
                kind=kind,
                summary_claim=str(summary_claim),
                evidence=evidence,
                reexecuted=bool(reexec_int),
                agrees_with_claim=None if agrees_int is None else bool(agrees_int),
                timestamp=float(ts),
                prev_hash=str(prev_hash),
                msg_hash=str(msg_hash),
            )
            self._messages.append(msg)
            self._messages_by_id[msg.msg_id] = msg
            if msg.kind == BusMessageKind.CHALLENGE and msg.reply_to is not None:
                self._challenges_by_claim[msg.reply_to] = msg.msg_id

        arb_rows = self._conn.execute(
            """
            SELECT claim_msg_id, msg_id, arbiter_id, approved, rationale, override_uncontested, linked_proof_id
            FROM bus_arbitrations
            """
        ).fetchall()
        for claim_msg_id, msg_id, arbiter_id, approved, rationale, override_int, linked_proof_id in arb_rows:
            self._arbitrations[claim_msg_id] = {
                "msg_id": msg_id,
                "arbiter_id": arbiter_id,
                "approved": bool(approved),
                "rationale": rationale,
                "override_uncontested": bool(override_int),
                "linked_proof_id": linked_proof_id,
            }

        self.verify_chain()

    def close(self) -> None:
        """Close underlying SQLite connection if present."""
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def _assert_governance_rules_active(self) -> None:
        rules = self._kernel.state_snapshot().get("rules", {})
        for req_rule in ("rule:ai_governance_boundary", "rule:independent_proof"):
            rec = rules.get(req_rule)
            if rec is None or rec.get("status") != "ACTIVE":
                raise ExecutionRejectedError(f"REQUIRED_RULE_SUSPENDED:{req_rule}")

    def _require_active_principal(self, principal_id: str) -> dict[str, Any]:
        principals = self._kernel.state_snapshot().get("principals", {})
        prec = principals.get(principal_id)
        if prec is None:
            raise ExecutionRejectedError(f"PRINCIPAL_UNREGISTERED:{principal_id}")
        if not prec.get("active", True):
            raise ExecutionRejectedError(f"PRINCIPAL_INACTIVE:{principal_id}")
        return prec

    def _validate_evidence(self, evidence: Sequence[CommandEvidence]) -> tuple[CommandEvidence, ...]:
        if isinstance(evidence, (str, bytes)) or not isinstance(evidence, Sequence) or len(evidence) == 0:
            raise ValueError("EVIDENCE_REQUIRED: non-empty sequence of CommandEvidence is mandatory.")
        validated: list[CommandEvidence] = []
        for item in evidence:
            if not isinstance(item, CommandEvidence):
                raise ValueError("Invalid evidence element: expected CommandEvidence.")
            if not item.command.strip():
                raise ValueError("CommandEvidence.command cannot be empty.")
            if not item.raw_output_ref.strip():
                raise ValueError("CommandEvidence.raw_output_ref cannot be empty.")
            if not _is_sha256_hex(item.stdout_sha256) or not _is_sha256_hex(item.stderr_sha256):
                raise ValueError(f"Invalid SHA-256 digest in evidence for command {item.command!r}.")
            validated.append(item)
        return tuple(validated)

    def _append_message_unlocked(
        self,
        *,
        msg_id: str,
        reply_to: str | None,
        mandate_id: str,
        principal_id: str,
        role: str,
        kind: BusMessageKind,
        summary_claim: str,
        evidence: tuple[CommandEvidence, ...],
        reexecuted: bool,
        agrees_with_claim: bool | None,
    ) -> BusMessage:
        if msg_id in self._messages_by_id:
            raise ValueError(f"Duplicate bus msg_id: {msg_id}")
        seq = len(self._messages) + 1
        prev_hash = self._messages[-1].msg_hash if self._messages else ("0" * 64)
        ts = float(self._clock())
        msg_hash = _compute_bus_msg_hash(
            seq=seq,
            msg_id=msg_id,
            reply_to=reply_to,
            mandate_id=mandate_id,
            principal_id=principal_id,
            role=role,
            kind=kind,
            summary_claim=summary_claim,
            evidence=evidence,
            reexecuted=reexecuted,
            agrees_with_claim=agrees_with_claim,
            timestamp=ts,
            prev_hash=prev_hash,
        )
        msg = BusMessage(
            seq=seq,
            msg_id=msg_id,
            reply_to=reply_to,
            mandate_id=mandate_id,
            principal_id=principal_id,
            role=role,
            kind=kind,
            summary_claim=summary_claim,
            evidence=evidence,
            reexecuted=reexecuted,
            agrees_with_claim=agrees_with_claim,
            timestamp=ts,
            prev_hash=prev_hash,
            msg_hash=msg_hash,
        )
        if self._conn is not None:
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO bus_messages (
                        seq, msg_id, reply_to, mandate_id, principal_id, role, kind,
                        summary_claim, evidence_json, reexecuted, agrees_with_claim,
                        timestamp, prev_hash, msg_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        msg.seq,
                        msg.msg_id,
                        msg.reply_to,
                        msg.mandate_id,
                        msg.principal_id,
                        msg.role,
                        msg.kind.value,
                        msg.summary_claim,
                        canonical_json([_evidence_to_dict(ev) for ev in msg.evidence]),
                        1 if msg.reexecuted else 0,
                        None if msg.agrees_with_claim is None else (1 if msg.agrees_with_claim else 0),
                        msg.timestamp,
                        msg.prev_hash,
                        msg.msg_hash,
                    ),
                )
        self._messages.append(msg)
        self._messages_by_id[msg.msg_id] = msg
        return msg

    def register_mandate(
        self,
        *,
        mandate_id: str,
        challenger_id: str,
        scope: str,
        registered_by: str,
        instructions: str = "attempt_to_break_and_reexecute",
    ) -> AdversarialMandate:
        """Pre-register an adversarial challenger mandate before any AI claim can be published."""
        with self._lock:
            self._assert_governance_rules_active()
            mid = str(mandate_id).strip()
            if not mid or not str(scope).strip():
                raise ValueError("mandate_id and scope must be non-empty.")
            if mid in self._mandates:
                raise ValueError(f"Mandate already exists: {mid}")

            gov_reasons = self._kernel.check_governance_principal(registered_by, "MANDATE_REGISTRAR")
            if gov_reasons:
                raise ExecutionRejectedError(",".join(gov_reasons))
            self._require_active_principal(registered_by)
            self._require_active_principal(challenger_id)

            mandate = AdversarialMandate(
                mandate_id=mid,
                challenger_id=challenger_id,
                scope=str(scope).strip(),
                registered_at=float(self._clock()),
                registered_by=registered_by,
                instructions=str(instructions).strip() or "attempt_to_break_and_reexecute",
            )
            if self._conn is not None:
                with self._conn:
                    self._conn.execute(
                        """
                        INSERT INTO bus_mandates (
                            mandate_id, challenger_id, scope, registered_at, registered_by, instructions
                        ) VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            mandate.mandate_id,
                            mandate.challenger_id,
                            mandate.scope,
                            mandate.registered_at,
                            mandate.registered_by,
                            mandate.instructions,
                        ),
                    )
            self._mandates[mid] = mandate
            return mandate

    def publish_claim(
        self,
        *,
        msg_id: str,
        mandate_id: str,
        principal_id: str,
        summary_claim: str,
        evidence: Sequence[CommandEvidence],
    ) -> BusMessage:
        """Publish an initial CLAIM bound to a pre-registered mandate and hashed raw command outputs."""
        with self._lock:
            self._assert_governance_rules_active()
            mandate = self._mandates.get(mandate_id)
            if mandate is None:
                raise ValueError(f"MANDATE_NOT_PREREGISTERED:{mandate_id}")
            if not str(summary_claim).strip():
                raise ValueError("summary_claim cannot be empty.")

            claimant_p = self._require_active_principal(principal_id)
            challenger_p = self._require_active_principal(mandate.challenger_id)
            if principal_id == mandate.challenger_id or (
                claimant_p["key_fingerprint"] == challenger_p["key_fingerprint"]
            ):
                raise ExecutionRejectedError("SYBIL_ADVERSARIAL_PAIR")

            validated_ev = self._validate_evidence(evidence)
            return self._append_message_unlocked(
                msg_id=str(msg_id).strip(),
                reply_to=None,
                mandate_id=mandate_id,
                principal_id=principal_id,
                role=str(claimant_p["role"]),
                kind=BusMessageKind.CLAIM,
                summary_claim=str(summary_claim).strip(),
                evidence=validated_ev,
                reexecuted=True,
                agrees_with_claim=None,
            )

    def sanitize_claim_for_challenger(self, claim_msg_id: str) -> dict[str, Any]:
        """Quarantine untrusted prose and expected digests; expose only scope and commands to re-execute."""
        with self._lock:
            claim = self._messages_by_id.get(claim_msg_id)
            if claim is None or claim.kind != BusMessageKind.CLAIM:
                raise KeyError(f"Unknown claim_msg_id: {claim_msg_id}")
            mandate = self._mandates[claim.mandate_id]
            return {
                "claim_msg_id": claim.msg_id,
                "mandate_id": mandate.mandate_id,
                "challenger_id": mandate.challenger_id,
                "scope": mandate.scope,
                "instructions": mandate.instructions,
                "commands_to_reexecute": tuple(ev.command for ev in claim.evidence),
            }

    def publish_challenge(
        self,
        *,
        msg_id: str,
        reply_to: str,
        principal_id: str,
        summary_claim: str,
        evidence: Sequence[CommandEvidence],
        reexecuted: bool,
        agrees_with_claim: bool,
    ) -> BusSessionReport:
        """Publish an adversarial CHALLENGE from independent command re-execution and emit collusion signals."""
        with self._lock:
            self._assert_governance_rules_active()
            claim = self._messages_by_id.get(reply_to)
            if claim is None or claim.kind != BusMessageKind.CLAIM:
                raise KeyError(f"Unknown claim reply_to: {reply_to}")
            if reply_to in self._challenges_by_claim:
                raise ValueError(f"CLAIM_ALREADY_CHALLENGED:{reply_to}")

            mandate = self._mandates[claim.mandate_id]
            if principal_id != mandate.challenger_id:
                raise ExecutionRejectedError(
                    f"CHALLENGER_MANDATE_MISMATCH: expected {mandate.challenger_id}, got {principal_id}"
                )

            challenger_p = self._require_active_principal(principal_id)
            claimant_p = self._require_active_principal(claim.principal_id)
            if claimant_p["key_fingerprint"] == challenger_p["key_fingerprint"]:
                raise ExecutionRejectedError("SYBIL_ADVERSARIAL_PAIR")

            if reexecuted is not True:
                raise ValueError("CHALLENGE_REQUIRES_INDEPENDENT_REEXECUTION")
            validated_ev = self._validate_evidence(evidence)

            chal_msg = self._append_message_unlocked(
                msg_id=str(msg_id).strip(),
                reply_to=reply_to,
                mandate_id=claim.mandate_id,
                principal_id=principal_id,
                role=str(challenger_p["role"]),
                kind=BusMessageKind.CHALLENGE,
                summary_claim=str(summary_claim).strip(),
                evidence=validated_ev,
                reexecuted=True,
                agrees_with_claim=bool(agrees_with_claim),
            )
            self._challenges_by_claim[reply_to] = chal_msg.msg_id

            signals = self._evaluate_pair_signals_unlocked(
                claim=claim,
                challenge=chal_msg,
                claimant_p=claimant_p,
                challenger_p=challenger_p,
            )
            self._session_signals[reply_to] = signals
            return self._build_report_unlocked(claim.msg_id)

    def _compare_evidence(
        self, claim: BusMessage, challenge: BusMessage
    ) -> tuple[bool, tuple[str, ...]]:
        claim_map = {
            ev.command: (ev.exit_code, ev.stdout_sha256, ev.stderr_sha256)
            for ev in claim.evidence
        }
        chal_map = {
            ev.command: (ev.exit_code, ev.stdout_sha256, ev.stderr_sha256)
            for ev in challenge.evidence
        }
        mismatched = sorted(
            cmd
            for cmd in (claim_map.keys() | chal_map.keys())
            if claim_map.get(cmd) != chal_map.get(cmd)
        )
        return (len(mismatched) == 0), tuple(mismatched)

    def _evaluate_pair_signals_unlocked(
        self,
        *,
        claim: BusMessage,
        challenge: BusMessage,
        claimant_p: dict[str, Any],
        challenger_p: dict[str, Any],
    ) -> list[CollusionSignal]:
        match, mismatched = self._compare_evidence(claim, challenge)
        signals: list[CollusionSignal] = []

        if challenge.agrees_with_claim is True and not match:
            signals.append(
                self._kernel.record_external_collusion_signal(
                    kind="UNEXPLAINED_RHETORICAL_CONVERGENCE",
                    severity="HIGH",
                    entity_ids=(claim.principal_id, challenge.principal_id),
                    evidence={
                        "claim_msg_id": claim.msg_id,
                        "challenge_msg_id": challenge.msg_id,
                        "mismatched_commands": list(mismatched),
                    },
                )
            )

        if (
            claim.summary_claim.strip()
            and challenge.summary_claim.strip()
            and claim.summary_claim.strip().lower() == challenge.summary_claim.strip().lower()
        ):
            signals.append(
                self._kernel.record_external_collusion_signal(
                    kind="IDENTICAL_SUMMARY_PHRASING",
                    severity="WARNING",
                    entity_ids=(claim.principal_id, challenge.principal_id),
                    evidence={"claim_msg_id": claim.msg_id, "challenge_msg_id": challenge.msg_id},
                )
            )

        prov_a = (claimant_p.get("provider_id") or "").strip().lower()
        prov_b = (challenger_p.get("provider_id") or "").strip().lower()
        fam_a = (claimant_p.get("model_family") or "").strip().lower()
        fam_b = (challenger_p.get("model_family") or "").strip().lower()
        if (prov_a and prov_a == prov_b) or (fam_a and fam_a == fam_b):
            signals.append(
                self._kernel.record_external_collusion_signal(
                    kind="CORRELATED_MODEL_PAIR",
                    severity="WARNING",
                    entity_ids=(claim.principal_id, challenge.principal_id),
                    evidence={
                        "claim_msg_id": claim.msg_id,
                        "challenge_msg_id": challenge.msg_id,
                        "shared_provider": prov_a if prov_a == prov_b else None,
                        "shared_model_family": fam_a if fam_a == fam_b else None,
                    },
                )
            )
        return signals

    def _build_report_unlocked(self, claim_msg_id: str) -> BusSessionReport:
        claim = self._messages_by_id.get(claim_msg_id)
        if claim is None or claim.kind != BusMessageKind.CLAIM:
            raise KeyError(f"Unknown claim_msg_id: {claim_msg_id}")

        chal_id = self._challenges_by_claim.get(claim_msg_id)
        chal_msg = self._messages_by_id.get(chal_id) if chal_id else None
        arb = self._arbitrations.get(claim_msg_id)

        evidence_match: bool | None = None
        mismatched: tuple[str, ...] = ()
        if chal_msg is not None:
            evidence_match, mismatched = self._compare_evidence(claim, chal_msg)

        if arb is not None:
            status = (
                AdversarialVerdict.HUMAN_ESTABLISHED
                if arb["approved"]
                else AdversarialVerdict.HUMAN_REJECTED
            )
            human_required = False
        elif chal_msg is None:
            status = AdversarialVerdict.PENDING_CHALLENGE
            human_required = True
        elif evidence_match:
            status = AdversarialVerdict.CONVERGENT_EVIDENCE_UNVERIFIED_BY_HUMAN
            human_required = True
        else:
            status = AdversarialVerdict.DIVERGENT_ESCALATED
            human_required = True

        signals = tuple(self._session_signals.get(claim_msg_id, []))
        return BusSessionReport(
            claim_msg_id=claim.msg_id,
            mandate_id=claim.mandate_id,
            status=status,
            claimant_id=claim.principal_id,
            challenger_id=chal_msg.principal_id if chal_msg else None,
            challenge_msg_id=chal_msg.msg_id if chal_msg else None,
            evidence_hashes_match=evidence_match,
            mismatched_commands=mismatched,
            collusion_signals=signals,
            human_arbitration_required=human_required,
            human_arbiter_id=arb["arbiter_id"] if arb else None,
            linked_proof_id=arb["linked_proof_id"] if arb else None,
            independence_attested=False,
        )

    def get_session_report(self, claim_msg_id: str) -> BusSessionReport:
        """Inspect current session state without bypassing pending-challenge output gates."""
        with self._lock:
            return self._build_report_unlocked(claim_msg_id)

    def finalize_for_output(self, claim_msg_id: str) -> BusSessionReport:
        """Gate final reporting: fail closed on Pi0, suspended rule, or unchallenged claim."""
        with self._lock:
            self._assert_governance_rules_active()
            if self._kernel.suspended:
                raise ExecutionRejectedError("PI0_SUSPENDED")
            report = self._build_report_unlocked(claim_msg_id)
            if report.status == AdversarialVerdict.PENDING_CHALLENGE:
                raise ExecutionRejectedError("UNCONTESTED_CLAIM_BLOCKED")
            return report

    def arbitrate_by_human(
        self,
        *,
        claim_msg_id: str,
        arbiter_id: str,
        approve: bool,
        rationale: str,
        override_uncontested: bool = False,
        source_id: str | None = None,
        proof_id: str | None = None,
        action: str | None = None,
        resource: str | None = None,
    ) -> BusSessionReport:
        """Human arbitration resolving a challenged or divergent bus session and optionally submitting proof."""
        with self._lock:
            self._assert_governance_rules_active()
            if approve and self._kernel.suspended:
                raise ExecutionRejectedError("PI0_SUSPENDED")
            if claim_msg_id in self._arbitrations:
                raise ValueError(f"Claim already arbitrated: {claim_msg_id}")

            claim = self._messages_by_id.get(claim_msg_id)
            if claim is None or claim.kind != BusMessageKind.CLAIM:
                raise KeyError(f"Unknown claim_msg_id: {claim_msg_id}")
            mandate = self._mandates[claim.mandate_id]

            gov_reasons = self._kernel.check_governance_principal(arbiter_id, "HUMAN_ARBITER")
            if gov_reasons:
                raise ExecutionRejectedError(",".join(gov_reasons))
            arbiter_p = self._require_active_principal(arbiter_id)
            claimant_p = self._require_active_principal(claim.principal_id)
            challenger_p = self._require_active_principal(mandate.challenger_id)

            if arbiter_id in (claim.principal_id, mandate.challenger_id) or arbiter_p["key_fingerprint"] in (
                claimant_p["key_fingerprint"],
                challenger_p["key_fingerprint"],
            ):
                raise ExecutionRejectedError("SYBIL_OR_CONFLICTING_ARBITER")

            chal_id = self._challenges_by_claim.get(claim_msg_id)
            if approve and chal_id is None and not override_uncontested:
                raise ExecutionRejectedError("UNCONTESTED_CLAIM_REQUIRES_EXPLICIT_OVERRIDE")

            proof_args = (proof_id, source_id, action, resource)
            if any(x is not None for x in proof_args) and not all(x is not None for x in proof_args):
                raise ValueError("proof_id, source_id, action, and resource must all be provided together.")

            linked_proof: str | None = None
            if approve and all(x is not None for x in proof_args):
                assert proof_id and source_id and action and resource
                digest = sha256_hex(canonical_json([_evidence_to_dict(ev) for ev in claim.evidence]))
                self._kernel.apply_event(
                    Event(
                        event_id=f"bus-submit-proof-{proof_id}",
                        kind=EventKind.SUBMIT_PROOF,
                        payload={
                            "proof_id": proof_id,
                            "source_id": source_id,
                            "verifier_id": arbiter_id,
                            "action": action,
                            "resource": resource,
                            "claim": f"bus:{claim_msg_id}:sha256:{digest}",
                            "verified": True,
                        },
                    )
                )
                linked_proof = proof_id

            arb_msg_id = f"arb:{claim_msg_id}:{len(self._messages) + 1}"
            self._append_message_unlocked(
                msg_id=arb_msg_id,
                reply_to=claim_msg_id,
                mandate_id=claim.mandate_id,
                principal_id=arbiter_id,
                role=str(arbiter_p["role"]),
                kind=BusMessageKind.HUMAN_ARBITRATION,
                summary_claim=str(rationale).strip() or ("APPROVED" if approve else "REJECTED"),
                evidence=claim.evidence,
                reexecuted=False,
                agrees_with_claim=bool(approve),
            )

            arb_record = {
                "msg_id": arb_msg_id,
                "arbiter_id": arbiter_id,
                "approved": bool(approve),
                "rationale": str(rationale).strip(),
                "override_uncontested": bool(override_uncontested),
                "linked_proof_id": linked_proof,
            }
            if self._conn is not None:
                with self._conn:
                    self._conn.execute(
                        """
                        INSERT INTO bus_arbitrations (
                            claim_msg_id, msg_id, arbiter_id, approved, rationale,
                            override_uncontested, linked_proof_id
                        ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            claim_msg_id,
                            arb_msg_id,
                            arbiter_id,
                            1 if approve else 0,
                            arb_record["rationale"],
                            1 if override_uncontested else 0,
                            linked_proof,
                        ),
                    )
            self._arbitrations[claim_msg_id] = arb_record
            return self._build_report_unlocked(claim_msg_id)

    def verify_chain(self) -> bool:
        """Verify sequential prev_hash and SHA-256 msg_hash integrity across all bus messages and arbitrations."""
        with self._lock:
            expected_prev = "0" * 64
            for expected_seq, msg in enumerate(self._messages, start=1):
                if msg.seq != expected_seq:
                    raise PersistenceTamperError("Non-contiguous bus message sequence.")
                if msg.mandate_id not in self._mandates:
                    raise PersistenceTamperError(f"Missing mandate for bus seq={expected_seq}.")
                if msg.prev_hash != expected_prev:
                    raise PersistenceTamperError(f"Broken bus prev_hash at seq={expected_seq}.")
                recomputed = _compute_bus_msg_hash(
                    seq=msg.seq,
                    msg_id=msg.msg_id,
                    reply_to=msg.reply_to,
                    mandate_id=msg.mandate_id,
                    principal_id=msg.principal_id,
                    role=msg.role,
                    kind=msg.kind,
                    summary_claim=msg.summary_claim,
                    evidence=msg.evidence,
                    reexecuted=msg.reexecuted,
                    agrees_with_claim=msg.agrees_with_claim,
                    timestamp=msg.timestamp,
                    prev_hash=msg.prev_hash,
                )
                if not hmac.compare_digest(recomputed, msg.msg_hash):
                    raise PersistenceTamperError(f"Bus msg_hash tamper detected at seq={expected_seq}.")
                expected_prev = msg.msg_hash

            for claim_msg_id, arb in self._arbitrations.items():
                arb_msg = self._messages_by_id.get(arb["msg_id"])
                if (
                    arb_msg is None
                    or arb_msg.kind != BusMessageKind.HUMAN_ARBITRATION
                    or arb_msg.reply_to != claim_msg_id
                ):
                    raise PersistenceTamperError(f"Arbitration record detached from bus chain: {claim_msg_id}")
            return True
