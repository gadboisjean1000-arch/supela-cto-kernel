"""Deterministic evaluator for refutable relational emergence P(A,B,R|C) \\ (P(A|C) U P(B|C)) != empty."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from .models import canonical_json, sha256_hex


def _normalize_possibilities(items: Iterable[str]) -> tuple[str, ...]:
    """Return sorted unique non-empty possibility identifiers."""
    if isinstance(items, (str, bytes)) or not isinstance(items, Iterable):
        raise ValueError("Possibility space must be an iterable of strings.")
    return tuple(sorted({str(raw).strip() for raw in items if str(raw).strip()}))


@dataclass(frozen=True)
class EmergenceWitnessEvaluation:
    """Result of evaluating relational emergence under canonically identical conditions C."""

    conditions_hash: str
    possibilities_a: tuple[str, ...]
    possibilities_b: tuple[str, ...]
    possibilities_relation: tuple[str, ...]
    emergent_witnesses: tuple[str, ...]
    is_emergent: bool


def evaluate_possibility_difference(
    *,
    conditions_a: dict[str, Any],
    conditions_b: dict[str, Any],
    conditions_relation: dict[str, Any],
    possibilities_a: Iterable[str],
    possibilities_b: Iterable[str],
    possibilities_relation: Iterable[str],
) -> EmergenceWitnessEvaluation:
    """Verify identical conditions C and compute P(A,B,R|C) \\ (P(A|C) U P(B|C))."""
    if not (
        isinstance(conditions_a, dict)
        and isinstance(conditions_b, dict)
        and isinstance(conditions_relation, dict)
    ):
        raise ValueError("CONDITIONS_MISMATCH: conditions_a, conditions_b, and conditions_relation must be dicts.")

    canon_a = canonical_json(conditions_a)
    canon_b = canonical_json(conditions_b)
    canon_r = canonical_json(conditions_relation)
    if canon_a != canon_b or canon_a != canon_r:
        raise ValueError(
            "CONDITIONS_MISMATCH: conditions_a, conditions_b, and conditions_relation must be canonically identical."
        )

    p_a = _normalize_possibilities(possibilities_a)
    p_b = _normalize_possibilities(possibilities_b)
    p_r = _normalize_possibilities(possibilities_relation)
    witnesses = tuple(sorted(set(p_r) - (set(p_a) | set(p_b))))

    return EmergenceWitnessEvaluation(
        conditions_hash=sha256_hex(canon_a),
        possibilities_a=p_a,
        possibilities_b=p_b,
        possibilities_relation=p_r,
        emergent_witnesses=witnesses,
        is_emergent=bool(witnesses),
    )
