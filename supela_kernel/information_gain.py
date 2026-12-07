"""Quantitative mathematical information gain (Shannon, CMI, synergy, KL, JSD, exact Bayes) for Supela CTO-11."""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .models import canonical_json, sha256_hex

_PROB_TOL = 1e-9
_NONNEG_NOISE_TOL = 1e-12


def _clamp_nonneg_bits(value: float) -> float:
    if -_NONNEG_NOISE_TOL <= value <= 0.0:
        return 0.0
    return float(value)


def validate_distribution(dist: Mapping[str, float], *, tol: float = _PROB_TOL) -> dict[str, float]:
    """Validate and normalize a discrete probability distribution over non-empty string keys."""
    if not isinstance(dist, Mapping) or len(dist) == 0:
        raise ValueError("INVALID_DISTRIBUTION: distribution must be a non-empty mapping.")
    cleaned: dict[str, float] = {}
    total = 0.0
    for raw_key, raw_prob in dist.items():
        key = str(raw_key).strip()
        if not key:
            raise ValueError("INVALID_DISTRIBUTION: empty state key is forbidden.")
        prob = float(raw_prob)
        if not math.isfinite(prob) or prob < -tol:
            raise ValueError(f"INVALID_DISTRIBUTION: probability out of range for {key!r}: {raw_prob!r}")
        clamped = 0.0 if prob < 0.0 else prob
        cleaned[key] = cleaned.get(key, 0.0) + clamped
        total += clamped
    if abs(total - 1.0) > tol:
        raise ValueError(f"INVALID_DISTRIBUTION: probabilities must sum to 1 (got {total}).")
    if total == 0.0:
        raise ValueError("INVALID_DISTRIBUTION: total probability cannot be zero.")
    return {k: v / total for k, v in cleaned.items()}


def shannon_entropy(dist: Mapping[str, float], *, tol: float = _PROB_TOL) -> float:
    """Compute discrete Shannon entropy H(X) in bits (>= 0)."""
    norm = validate_distribution(dist, tol=tol)
    ent = -sum(p * math.log2(p) for p in norm.values() if p > 0.0)
    return _clamp_nonneg_bits(ent)


def kl_divergence(p: Mapping[str, float], q: Mapping[str, float], *, tol: float = _PROB_TOL) -> float:
    """Compute Kullback-Leibler divergence D_KL(P || Q) in bits; fail on unsupported positive mass."""
    norm_p = validate_distribution(p, tol=tol)
    norm_q = validate_distribution(q, tol=tol)
    div = 0.0
    for state, px in norm_p.items():
        if px <= 0.0:
            continue
        qx = norm_q.get(state, 0.0)
        if qx <= 0.0:
            raise ValueError(f"KL_UNDEFINED_ZERO_SUPPORT:{state}")
        div += px * math.log2(px / qx)
    return _clamp_nonneg_bits(div)


def jensen_shannon_divergence(p: Mapping[str, float], q: Mapping[str, float], *, tol: float = _PROB_TOL) -> float:
    """Compute bounded, symmetric Jensen-Shannon divergence JSD(P || Q) in bits within [0, 1]."""
    norm_p = validate_distribution(p, tol=tol)
    norm_q = validate_distribution(q, tol=tol)
    keys = sorted(set(norm_p.keys()) | set(norm_q.keys()))
    mixture = {k: 0.5 * (norm_p.get(k, 0.0) + norm_q.get(k, 0.0)) for k in keys}
    jsd = 0.5 * kl_divergence(norm_p, mixture, tol=tol) + 0.5 * kl_divergence(norm_q, mixture, tol=tol)
    return min(1.0, _clamp_nonneg_bits(jsd))


@dataclass(frozen=True)
class RelationalInformationEvaluation:
    """Exact Shannon & conditional mutual information metrics under identical conditions C."""

    conditions_hash: str
    h_y: float
    h_y_given_a: float
    h_y_given_b: float
    h_y_given_ab: float
    i_a_y: float
    i_b_y: float
    i_ab_y: float
    i_b_given_a: float
    i_a_given_b: float
    i_a_b: float
    relational_surplus_bits: float
    net_synergy_bits: float
    b_zero_marginal_gain: bool
    a_zero_marginal_gain: bool
    establishes_truth: bool = False


def _validate_joint_ab_y(
    joint_ab_y: Mapping[tuple[str, str, str], float] | Sequence[tuple[str, str, str, float]],
    *,
    tol: float = _PROB_TOL,
) -> dict[tuple[str, str, str], float]:
    items: list[tuple[str, str, str, float]] = []
    if isinstance(joint_ab_y, Mapping):
        for key, prob in joint_ab_y.items():
            if not isinstance(key, (tuple, list)) or len(key) != 3:
                raise ValueError("INVALID_JOINT_DISTRIBUTION: keys must be 3-tuples (a, b, y).")
            items.append((str(key[0]), str(key[1]), str(key[2]), float(prob)))
    elif isinstance(joint_ab_y, Sequence) and not isinstance(joint_ab_y, (str, bytes)):
        for row in joint_ab_y:
            if not isinstance(row, (tuple, list)) or len(row) != 4:
                raise ValueError("INVALID_JOINT_DISTRIBUTION: rows must be 4-tuples (a, b, y, prob).")
            items.append((str(row[0]), str(row[1]), str(row[2]), float(row[3])))
    else:
        raise ValueError("INVALID_JOINT_DISTRIBUTION: expected mapping or sequence of 4-tuples.")

    if not items:
        raise ValueError("INVALID_JOINT_DISTRIBUTION: empty joint distribution.")

    cleaned: dict[tuple[str, str, str], float] = {}
    total = 0.0
    for a_raw, b_raw, y_raw, prob in items:
        a = a_raw.strip()
        b = b_raw.strip()
        y = y_raw.strip()
        if not a or not b or not y:
            raise ValueError("INVALID_JOINT_DISTRIBUTION: empty outcome label (a, b, y).")
        if not math.isfinite(prob) or prob < -tol:
            raise ValueError(f"INVALID_JOINT_DISTRIBUTION: invalid probability {prob!r} for {(a, b, y)!r}")
        p = 0.0 if prob < 0.0 else prob
        cleaned[(a, b, y)] = cleaned.get((a, b, y), 0.0) + p
        total += p

    if abs(total - 1.0) > tol or total == 0.0:
        raise ValueError(f"INVALID_JOINT_DISTRIBUTION: joint probabilities must sum to 1 (got {total}).")

    return {k: v / total for k, v in cleaned.items()}


def _conditional_entropy_from_groups(
    grouped_weights: Mapping[Any, Mapping[str, float]],
) -> float:
    total = 0.0
    for sub in grouped_weights.values():
        px = sum(sub.values())
        if px <= 0.0:
            continue
        inner = 0.0
        for pxy in sub.values():
            if pxy <= 0.0:
                continue
            cond = pxy / px
            inner -= cond * math.log2(cond)
        total += px * inner
    return _clamp_nonneg_bits(total)


def evaluate_relational_information_gain(
    *,
    conditions_a: dict[str, Any],
    conditions_b: dict[str, Any],
    conditions_relation: dict[str, Any],
    joint_ab_y: Mapping[tuple[str, str, str], float] | Sequence[tuple[str, str, str, float]],
    tol: float = _PROB_TOL,
) -> RelationalInformationEvaluation:
    """Evaluate exact marginal gain, synergy, and redundancy of (A, B) -> Y under identical conditions C."""
    if not isinstance(conditions_a, dict) or not isinstance(conditions_b, dict) or not isinstance(conditions_relation, dict):
        raise ValueError("Conditions C must be dictionaries.")

    hash_a = sha256_hex(canonical_json(conditions_a))
    hash_b = sha256_hex(canonical_json(conditions_b))
    hash_rel = sha256_hex(canonical_json(conditions_relation))
    if not (hash_a == hash_b == hash_rel):
        raise ValueError(
            "CONDITIONS_MISMATCH: relational information gain requires canonically identical conditions C."
        )

    joint = _validate_joint_ab_y(joint_ab_y, tol=tol)

    p_a: dict[str, float] = defaultdict(float)
    p_b: dict[str, float] = defaultdict(float)
    p_y: dict[str, float] = defaultdict(float)
    p_ab: dict[tuple[str, str], float] = defaultdict(float)
    group_a_y: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
    group_b_y: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
    group_ab_y: dict[tuple[str, str], dict[str, float]] = defaultdict(lambda: defaultdict(float))

    for (a, b, y), p in joint.items():
        if p <= 0.0:
            continue
        p_a[a] += p
        p_b[b] += p
        p_y[y] += p
        p_ab[(a, b)] += p
        group_a_y[a][y] += p
        group_b_y[b][y] += p
        group_ab_y[(a, b)][y] += p

    h_a = _clamp_nonneg_bits(-sum(px * math.log2(px) for px in p_a.values() if px > 0.0))
    h_b = _clamp_nonneg_bits(-sum(px * math.log2(px) for px in p_b.values() if px > 0.0))
    h_ab = _clamp_nonneg_bits(-sum(px * math.log2(px) for px in p_ab.values() if px > 0.0))
    h_y = _clamp_nonneg_bits(-sum(px * math.log2(px) for px in p_y.values() if px > 0.0))

    h_y_given_a = _conditional_entropy_from_groups(group_a_y)
    h_y_given_b = _conditional_entropy_from_groups(group_b_y)
    h_y_given_ab = _conditional_entropy_from_groups(group_ab_y)

    i_a_y = _clamp_nonneg_bits(h_y - h_y_given_a)
    i_b_y = _clamp_nonneg_bits(h_y - h_y_given_b)
    i_ab_y = _clamp_nonneg_bits(h_y - h_y_given_ab)
    i_b_given_a = _clamp_nonneg_bits(h_y_given_a - h_y_given_ab)
    i_a_given_b = _clamp_nonneg_bits(h_y_given_b - h_y_given_ab)
    i_a_b = _clamp_nonneg_bits(h_a + h_b - h_ab)

    relational_surplus_bits = float(i_ab_y - max(i_a_y, i_b_y))
    if -_NONNEG_NOISE_TOL <= relational_surplus_bits <= 0.0:
        relational_surplus_bits = 0.0
    net_synergy_bits = float(i_ab_y - (i_a_y + i_b_y))
    if abs(net_synergy_bits) <= _NONNEG_NOISE_TOL:
        net_synergy_bits = 0.0

    return RelationalInformationEvaluation(
        conditions_hash=hash_rel,
        h_y=h_y,
        h_y_given_a=h_y_given_a,
        h_y_given_b=h_y_given_b,
        h_y_given_ab=h_y_given_ab,
        i_a_y=i_a_y,
        i_b_y=i_b_y,
        i_ab_y=i_ab_y,
        i_b_given_a=i_b_given_a,
        i_a_given_b=i_a_given_b,
        i_a_b=i_a_b,
        relational_surplus_bits=relational_surplus_bits,
        net_synergy_bits=net_synergy_bits,
        b_zero_marginal_gain=(i_b_given_a <= _NONNEG_NOISE_TOL),
        a_zero_marginal_gain=(i_a_given_b <= _NONNEG_NOISE_TOL),
        establishes_truth=False,
    )


@dataclass(frozen=True)
class BayesianUpdateResult:
    """Exact Bayesian update metrics (KL information gain, entropy delta, JSD, Bayes factors, WoE)."""

    conditions_hash: str
    prior: dict[str, float]
    likelihoods: dict[str, float]
    posterior: dict[str, float]
    marginal_likelihood: float
    prior_entropy_bits: float
    posterior_entropy_bits: float
    entropy_reduction_bits: float
    kl_information_gain_bits: float
    jsd_bits: float
    bayes_factors: dict[str, float | None]
    weight_of_evidence_bits: dict[str, float | None]
    establishes_truth: bool = False


def bayesian_information_update(
    *,
    prior: Mapping[str, float],
    likelihoods: Mapping[str, float],
    conditions: dict[str, Any] | None = None,
    tol: float = _PROB_TOL,
) -> BayesianUpdateResult:
    """Perform exact Bayesian update and measure information gain in bits (never establishing truth)."""
    norm_prior = validate_distribution(prior, tol=tol)
    if not isinstance(likelihoods, Mapping):
        raise ValueError("INVALID_LIKELIHOODS: likelihoods must be a mapping.")
    norm_likes: dict[str, float] = {}
    for k, v in likelihoods.items():
        key = str(k).strip()
        if key not in norm_prior:
            raise ValueError(f"INVALID_LIKELIHOODS: unexpected hypothesis {key!r}.")
        val = float(v)
        if not math.isfinite(val) or val < 0.0:
            raise ValueError(f"INVALID_LIKELIHOODS: invalid likelihood {v!r} for {key!r}.")
        norm_likes[key] = val

    for h in norm_prior:
        if h not in norm_likes:
            raise ValueError(f"INVALID_LIKELIHOODS: missing likelihood for hypothesis {h!r}.")

    marginal = sum(norm_prior[h] * norm_likes[h] for h in norm_prior)
    if marginal <= 0.0 or not math.isfinite(marginal):
        raise ValueError("IMPOSSIBLE_EVIDENCE_ZERO_MARGINAL")

    posterior = {h: (norm_prior[h] * norm_likes[h]) / marginal for h in norm_prior}
    prior_h = shannon_entropy(norm_prior, tol=tol)
    post_h = shannon_entropy(posterior, tol=tol)
    entropy_red = float(prior_h - post_h)
    kl_gain = kl_divergence(posterior, norm_prior, tol=tol)
    jsd = jensen_shannon_divergence(norm_prior, posterior, tol=tol)

    bayes_factors: dict[str, float | None] = {}
    woe_bits: dict[str, float | None] = {}
    for h in norm_prior:
        p_not_h = 1.0 - norm_prior[h]
        if p_not_h <= tol:
            bayes_factors[h] = None
            woe_bits[h] = None
            continue
        joint_not_h = marginal - (norm_prior[h] * norm_likes[h])
        p_e_given_not_h = max(0.0, joint_not_h / p_not_h)
        if p_e_given_not_h <= 0.0:
            bayes_factors[h] = None
            woe_bits[h] = None
            continue
        bf = norm_likes[h] / p_e_given_not_h
        bayes_factors[h] = bf
        woe_bits[h] = math.log2(bf) if bf > 0.0 else None

    cond_obj = conditions if conditions is not None else {}
    if not isinstance(cond_obj, dict):
        raise ValueError("Conditions C must be a dictionary.")

    return BayesianUpdateResult(
        conditions_hash=sha256_hex(canonical_json(cond_obj)),
        prior=norm_prior,
        likelihoods=norm_likes,
        posterior=posterior,
        marginal_likelihood=marginal,
        prior_entropy_bits=prior_h,
        posterior_entropy_bits=post_h,
        entropy_reduction_bits=entropy_red,
        kl_information_gain_bits=kl_gain,
        jsd_bits=jsd,
        bayes_factors=bayes_factors,
        weight_of_evidence_bits=woe_bits,
        establishes_truth=False,
    )
