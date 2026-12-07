"""CTO-14: Section X Exponential — Merkle-DAG, RFC 6962 O(log n) consistency, Goldilocks STARK/FRI, Mesh Witnesses & RFC 3161 DER."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import sys
import tempfile
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .ecdsa_p256 import (
    P256KeyPair,
    fingerprint_from_sec1_hex,
    generate_p256_keypair,
    sign_canonical_json,
    verify_canonical_json,
)
from .models import canonical_json, sha256_hex
from .sgf01_swarm import (
    compute_merkle_root,
    merkle_leaf_hash,
    merkle_node_hash,
)

# Goldilocks prime field: p = 2^64 - 2^32 + 1 (multiplicative generator g = 7)
GOLDILOCKS_P = (1 << 64) - (1 << 32) + 1
GOLDILOCKS_G = 7
_HEX = frozenset("0123456789abcdef")
_SHA256_OID_BYTES = bytes.fromhex("608648016503040201")  # 2.16.840.1.101.3.4.2.1


def _is_sha256_hex(val: Any) -> bool:
    return isinstance(val, str) and len(val) == 64 and all(ch in _HEX for ch in val)


# ---------------------------------------------------------------------------
# 1. Content-Addressed Merkle-DAG
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DagNode:
    """Immutable content-addressed node in a Supela Merkle-DAG."""

    node_type: str
    parents: tuple[str, ...]
    payload: dict[str, Any]
    cid: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "cid": self.cid,
            "node_type": self.node_type,
            "parents": list(self.parents),
            "payload": self.payload,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> DagNode:
        return cls(
            node_type=str(raw["node_type"]),
            parents=tuple(str(p) for p in raw.get("parents", ())),
            payload=dict(raw["payload"]),
            cid=str(raw["cid"]),
        )


@dataclass(frozen=True)
class DagVerificationReport:
    """Verification outcome for a Merkle-DAG."""

    ok: bool
    node_count: int
    heads: tuple[str, ...]
    reasons: tuple[str, ...]


def compute_dag_cid(node_type: str, parents: Sequence[str], payload: dict[str, Any]) -> str:
    """Compute canonical content-addressed CID for a DAG node."""
    body = {"node_type": node_type, "parents": list(parents), "payload": payload}
    return sha256_hex(f"MERKLE_DAG_V1|{canonical_json(body)}")


class MerkleDAG:
    """Acyclic content-addressed Merkle-DAG linking manifests, WORM acts, STARK proofs, and checkpoints."""

    def __init__(self) -> None:
        self._nodes: dict[str, DagNode] = {}

    def add_node(self, node_type: str, parents: Sequence[str], payload: dict[str, Any]) -> DagNode:
        """Validate parent existence, compute canonical CID, and insert node."""
        parent_tuple = tuple(str(p) for p in parents)
        for p in parent_tuple:
            if p not in self._nodes:
                raise ValueError(f"DAG_DANGLING_PARENT:{p}")
        cid = compute_dag_cid(node_type, parent_tuple, payload)
        node = DagNode(node_type=node_type, parents=parent_tuple, payload=dict(payload), cid=cid)
        self._nodes[cid] = node
        return node

    def nodes(self) -> dict[str, DagNode]:
        return dict(self._nodes)

    def heads(self) -> tuple[str, ...]:
        """Return CIDs of nodes that have no children."""
        referenced = {p for n in self._nodes.values() for p in n.parents}
        return tuple(sorted(cid for cid in self._nodes if cid not in referenced))

    def verify(self) -> DagVerificationReport:
        """Recompute all CIDs, check parent existence, and reject cycles via 3-color DFS."""
        if not self._nodes:
            return DagVerificationReport(False, 0, (), ("DAG_EMPTY",))
        reasons: list[str] = []
        for cid, node in self._nodes.items():
            expected_cid = compute_dag_cid(node.node_type, node.parents, node.payload)
            if not hmac.compare_digest(cid, expected_cid) or not hmac.compare_digest(node.cid, expected_cid):
                reasons.append(f"DAG_CID_MISMATCH:{cid}")
            for p in node.parents:
                if p not in self._nodes:
                    reasons.append(f"DAG_DANGLING_PARENT:{cid}->{p}")

        # 3-color DFS: 0 = unvisited, 1 = visiting, 2 = done
        color: dict[str, int] = {cid: 0 for cid in self._nodes}

        def _dfs(cur: str) -> None:
            color[cur] = 1
            for p in self._nodes[cur].parents:
                if p not in self._nodes:
                    continue
                st = color[p]
                if st == 1:
                    reasons.append(f"DAG_CYCLE_DETECTED:{cur}->{p}")
                elif st == 0:
                    _dfs(p)
            color[cur] = 2

        for cid in sorted(self._nodes):
            if color[cid] == 0:
                _dfs(cid)

        return DagVerificationReport(
            ok=len(reasons) == 0,
            node_count=len(self._nodes),
            heads=self.heads(),
            reasons=tuple(reasons),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "SUPELA:MerkleDAG:v1",
            "nodes": [self._nodes[cid].to_dict() for cid in sorted(self._nodes)],
            "heads": list(self.heads()),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> MerkleDAG:
        dag = cls()
        for item in raw.get("nodes", ()):
            node = DagNode.from_dict(item)
            dag._nodes[node.cid] = node
        return dag


# ---------------------------------------------------------------------------
# 2. RFC 6962 O(log n) Merkle Consistency Proofs
# ---------------------------------------------------------------------------


def _subproof(m: int, leaves: Sequence[str], b: bool) -> list[str]:
    n = len(leaves)
    if m == n:
        return [] if b else [compute_merkle_root(leaves)]
    k = 1 << ((n - 1).bit_length() - 1)
    if m <= k:
        return _subproof(m, leaves[:k], b) + [compute_merkle_root(leaves[k:])]
    return _subproof(m - k, leaves[k:], False) + [compute_merkle_root(leaves[:k])]


def build_merkle_consistency_proof(leaf_hashes_hex: Sequence[str], first_size: int) -> list[str]:
    """Build RFC 6962 O(log n) consistency proof from `first_size` to `len(leaf_hashes_hex)`."""
    n = len(leaf_hashes_hex)
    if first_size < 1 or first_size > n:
        raise ValueError(f"Invalid consistency sizes: first_size={first_size}, total={n}")
    if first_size == n:
        return []
    return _subproof(first_size, leaf_hashes_hex, True)


def verify_merkle_consistency_proof(
    first_size: int,
    second_size: int,
    first_root: str,
    second_root: str,
    proof: Sequence[str],
) -> bool:
    """Verify an RFC 6962 consistency proof in O(log n) hashes."""
    if not (_is_sha256_hex(first_root) and _is_sha256_hex(second_root)):
        return False
    if first_size < 1 or second_size < first_size:
        return False
    if first_size == second_size:
        return len(proof) == 0 and hmac.compare_digest(first_root, second_root)
    if len(proof) == 0:
        return False
    for h in proof:
        if not _is_sha256_hex(h):
            return False

    p = ([first_root] + list(proof)) if (first_size & (first_size - 1)) == 0 else list(proof)
    fn = first_size - 1
    sn = second_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1

    fr = p[0]
    sr = p[0]
    for c in p[1:]:
        if sn == 0:
            return False
        if (fn & 1) or (fn == sn):
            fr = merkle_node_hash(c, fr)
            sr = merkle_node_hash(c, sr)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = merkle_node_hash(sr, c)
        fn >>= 1
        sn >>= 1

    return sn == 0 and hmac.compare_digest(fr, first_root) and hmac.compare_digest(sr, second_root)


# ---------------------------------------------------------------------------
# 3. Transparent STARK / FRI Proof over Goldilocks Field (F_p, p=2^64-2^32+1)
# ---------------------------------------------------------------------------


def batch_inv(values: Sequence[int]) -> list[int]:
    """Montgomery batch inversion over Goldilocks F_p (1 modular inversion + 3(k-1) muls)."""
    k = len(values)
    if k == 0:
        return []
    norms = [v % GOLDILOCKS_P for v in values]
    prefix: list[int] = []
    acc = 1
    for v in norms:
        if v == 0:
            raise ZeroDivisionError("Cannot batch-invert zero in Goldilocks F_p.")
        acc = (acc * v) % GOLDILOCKS_P
        prefix.append(acc)
    inv_all = pow(acc, -1, GOLDILOCKS_P)
    out = [0] * k
    for i in range(k - 1, 0, -1):
        out[i] = (inv_all * prefix[i - 1]) % GOLDILOCKS_P
        inv_all = (inv_all * norms[i]) % GOLDILOCKS_P
    out[0] = inv_all
    return out


def primitive_root_of_unity(order: int) -> int:
    """Return a primitive `order`-th root of unity in Goldilocks F_p for power-of-2 `order` <= 2^32."""
    if order < 1 or (order & (order - 1)) != 0 or (GOLDILOCKS_P - 1) % order != 0:
        raise ValueError(f"Order {order} does not divide 2^32.")
    return pow(GOLDILOCKS_G, (GOLDILOCKS_P - 1) // order, GOLDILOCKS_P)


def ntt(values: Sequence[int], omega: int) -> list[int]:
    """Iterative radix-2 Number Theoretic Transform over Goldilocks F_p."""
    n = len(values)
    if n == 0 or (n & (n - 1)) != 0:
        raise ValueError("NTT length must be a power of 2.")
    a = [v % GOLDILOCKS_P for v in values]
    bits = n.bit_length() - 1
    for i in range(n):
        rev = int(f"{i:0{bits}b}"[::-1], 2) if bits > 0 else 0
        if i < rev:
            a[i], a[rev] = a[rev], a[i]

    length = 2
    while length <= n:
        w_len = pow(omega, n // length, GOLDILOCKS_P)
        half = length // 2
        for start in range(0, n, length):
            w = 1
            for k in range(half):
                u = a[start + k]
                v = (a[start + k + half] * w) % GOLDILOCKS_P
                a[start + k] = (u + v) % GOLDILOCKS_P
                a[start + k + half] = (u - v) % GOLDILOCKS_P
                w = (w * w_len) % GOLDILOCKS_P
        length <<= 1
    return a


def intt(evals: Sequence[int], omega: int) -> list[int]:
    """Inverse NTT over Goldilocks F_p."""
    n = len(evals)
    omega_inv = pow(omega, -1, GOLDILOCKS_P)
    n_inv = pow(n, -1, GOLDILOCKS_P)
    raw = ntt(evals, omega_inv)
    return [(x * n_inv) % GOLDILOCKS_P for x in raw]


def eval_poly_on_coset(coeffs: Sequence[int], domain_size: int, shift: int) -> list[int]:
    """Evaluate polynomial `coeffs` on coset `{shift * omega_M^j}` via shifted NTT."""
    if len(coeffs) > domain_size:
        raise ValueError("Polynomial degree exceeds domain size.")
    omega_m = primitive_root_of_unity(domain_size)
    shifted = [(coeffs[i] * pow(shift, i, GOLDILOCKS_P)) % GOLDILOCKS_P for i in range(len(coeffs))]
    shifted.extend([0] * (domain_size - len(coeffs)))
    return ntt(shifted, omega_m)


def _eval_poly_at(coeffs: Sequence[int], x: int) -> int:
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % GOLDILOCKS_P
    return acc


def _merkle_commit_field_vec(vec: Sequence[int]) -> tuple[list[str], str]:
    leaves = [merkle_leaf_hash(v.to_bytes(8, "big")) for v in vec]
    return leaves, compute_merkle_root(leaves)


def _build_field_inclusion_proof(leaves: Sequence[str], index: int) -> list[dict[str, str]]:
    from .sgf01_swarm import build_merkle_inclusion_proof

    return build_merkle_inclusion_proof(leaves, index)


def _verify_field_inclusion_proof(val: int, index: int, tree_size: int, proof: Sequence[dict[str, str]], root: str) -> bool:
    from .sgf01_swarm import verify_merkle_inclusion_proof

    leaf = merkle_leaf_hash(val.to_bytes(8, "big"))
    return verify_merkle_inclusion_proof(leaf, index, tree_size, proof, root)


def _air_round_constants(trace_len: int) -> list[int]:
    return [
        int.from_bytes(hashlib.sha256(f"SUPELA_AIR_C:{t}".encode("ascii")).digest()[:8], "big") % GOLDILOCKS_P
        for t in range(trace_len)
    ]


def _air_initial_state(anchor_digest_hex: str) -> int:
    if not _is_sha256_hex(anchor_digest_hex):
        raise ValueError("STARK anchor_digest_hex must be 64 lowercase hex chars.")
    return int.from_bytes(hashlib.sha256(bytes.fromhex(anchor_digest_hex)).digest()[:8], "big") % GOLDILOCKS_P


def _fs_absorb(state: bytes, *items: Any) -> bytes:
    h = hashlib.sha256(state)
    for it in items:
        h.update(canonical_json(it).encode("utf-8"))
        h.update(b"\x00")
    return h.digest()


def _fs_field_element(state: bytes, tag: str) -> tuple[bytes, int]:
    nxt = _fs_absorb(state, tag)
    val = int.from_bytes(nxt[:8], "big") % GOLDILOCKS_P
    return nxt, (val if val != 0 else 1)


def generate_stark_fri_proof(
    anchor_digest_hex: str,
    *,
    trace_len: int = 16,
    blowup: int = 8,
    num_queries: int = 24,
) -> dict[str, Any]:
    """Generate a real transparent Goldilocks STARK + FRI proof for cubic transition AIR."""
    if trace_len < 8 or (trace_len & (trace_len - 1)) != 0:
        raise ValueError("trace_len must be a power of 2 >= 8.")
    if blowup < 4 or (blowup & (blowup - 1)) != 0:
        raise ValueError("blowup must be a power of 2 >= 4.")
    if num_queries < 4:
        raise ValueError("num_queries must be >= 4.")

    s0 = _air_initial_state(anchor_digest_hex)
    consts = _air_round_constants(trace_len)
    trace: list[int] = [s0]
    for t in range(trace_len - 1):
        nxt = (pow(trace[-1], 3, GOLDILOCKS_P) + consts[t]) % GOLDILOCKS_P
        trace.append(nxt)
    s_last = trace[-1]

    m_size = trace_len * blowup
    shift = GOLDILOCKS_G
    omega_n = primitive_root_of_unity(trace_len)
    omega_m = primitive_root_of_unity(m_size)

    t_coeffs = intt(trace, omega_n)
    c_coeffs = intt(consts, omega_n)
    t_dom = eval_poly_on_coset(t_coeffs, m_size, shift)
    c_dom = eval_poly_on_coset(c_coeffs, m_size, shift)

    t_leaves, trace_root = _merkle_commit_field_vec(t_dom)

    fs = _fs_absorb(b"SUPELA_STARK_V1", anchor_digest_hex, s0, s_last, trace_len, blowup, trace_root)
    fs, alpha0 = _fs_field_element(fs, "alpha0")
    fs, alpha1 = _fs_field_element(fs, "alpha1")
    fs, alpha2 = _fs_field_element(fs, "alpha2")

    omega_n_last = pow(omega_n, trace_len - 1, GOLDILOCKS_P)
    xs: list[int] = []
    x_cur = shift
    for _ in range(m_size):
        xs.append(x_cur)
        x_cur = (x_cur * omega_m) % GOLDILOCKS_P

    inv_b0 = batch_inv([(x - 1) % GOLDILOCKS_P for x in xs])
    inv_b1 = batch_inv([(x - omega_n_last) % GOLDILOCKS_P for x in xs])
    z_trans_vals = [((pow(xs[j], trace_len, GOLDILOCKS_P) - 1) * inv_b1[j]) % GOLDILOCKS_P for j in range(m_size)]
    inv_z_trans = batch_inv(z_trans_vals)

    q_dom: list[int] = []
    for j in range(m_size):
        nxt_j = (j + blowup) % m_size
        b0 = ((t_dom[j] - s0) * inv_b0[j]) % GOLDILOCKS_P
        b1 = ((t_dom[j] - s_last) * inv_b1[j]) % GOLDILOCKS_P
        trans_num = (t_dom[nxt_j] - pow(t_dom[j], 3, GOLDILOCKS_P) - c_dom[j]) % GOLDILOCKS_P
        q_trans = (trans_num * inv_z_trans[j]) % GOLDILOCKS_P
        q_val = (alpha0 * b0 + alpha1 * b1 + alpha2 * q_trans) % GOLDILOCKS_P
        q_dom.append(q_val)

    # Q has degree < 2 * trace_len -> log2(2 * trace_len) FRI folds reduce to constant
    num_rounds = (2 * trace_len).bit_length() - 1
    inv2 = pow(2, -1, GOLDILOCKS_P)
    layers: list[list[int]] = [q_dom]
    layer_leaves: list[list[str]] = []
    fri_roots: list[str] = []
    betas: list[int] = []

    cur_layer = q_dom
    cur_shift = shift
    cur_omega = omega_m
    for r in range(num_rounds):
        leaves_r, root_r = _merkle_commit_field_vec(cur_layer)
        layer_leaves.append(leaves_r)
        fri_roots.append(root_r)
        fs = _fs_absorb(fs, f"fri_root_{r}", root_r)
        fs, beta_r = _fs_field_element(fs, f"beta_{r}")
        betas.append(beta_r)

        half = len(cur_layer) // 2
        two_xs: list[int] = []
        x_i = cur_shift
        for _ in range(half):
            two_xs.append((2 * x_i) % GOLDILOCKS_P)
            x_i = (x_i * cur_omega) % GOLDILOCKS_P
        inv_two_xs = batch_inv(two_xs)

        next_layer: list[int] = []
        for i in range(half):
            v0 = cur_layer[i]
            v1 = cur_layer[i + half]
            f_even = ((v0 + v1) * inv2) % GOLDILOCKS_P
            f_odd = ((v0 - v1) * inv_two_xs[i]) % GOLDILOCKS_P
            next_layer.append((f_even + beta_r * f_odd) % GOLDILOCKS_P)
        cur_layer = next_layer
        layers.append(cur_layer)
        cur_shift = (cur_shift * cur_shift) % GOLDILOCKS_P
        cur_omega = (cur_omega * cur_omega) % GOLDILOCKS_P

    final_constant = cur_layer[0]
    if any(v != final_constant for v in cur_layer):
        raise RuntimeError("FRI final layer did not collapse to constant; constraint polynomial degree exceeded bound.")

    fs = _fs_absorb(fs, "final_constant", final_constant)
    queries: list[dict[str, Any]] = []
    for q_idx in range(num_queries):
        fs = _fs_absorb(fs, "query", q_idx)
        j0 = int.from_bytes(fs[:8], "big") % m_size
        nxt_j = (j0 + blowup) % m_size
        fri_openings: list[dict[str, Any]] = []
        cur_j = j0
        for r in range(num_rounds):
            m_r = len(layers[r])
            half_r = m_r // 2
            idx = cur_j % half_r
            opp = idx + half_r
            fri_openings.append(
                {
                    "idx": idx,
                    "opp": opp,
                    "v0": layers[r][idx],
                    "v1": layers[r][opp],
                    "proof0": _build_field_inclusion_proof(layer_leaves[r], idx),
                    "proof1": _build_field_inclusion_proof(layer_leaves[r], opp),
                }
            )
            cur_j = idx
        queries.append(
            {
                "j0": j0,
                "t_cur": t_dom[j0],
                "t_nxt": t_dom[nxt_j],
                "proof_t_cur": _build_field_inclusion_proof(t_leaves, j0),
                "proof_t_nxt": _build_field_inclusion_proof(t_leaves, nxt_j),
                "fri_rounds": fri_openings,
            }
        )

    return {
        "schema": "SUPELA:STARK_FRI:v1",
        "anchor_digest_hex": anchor_digest_hex,
        "trace_len": trace_len,
        "blowup": blowup,
        "num_queries": num_queries,
        "initial_state": s0,
        "final_state": s_last,
        "trace_root": trace_root,
        "fri_roots": fri_roots,
        "final_constant": final_constant,
        "queries": queries,
        "soundness_parameters": {
            "field": "Goldilocks-64 (p = 2^64 - 2^32 + 1)",
            "rate": 2.0 / blowup,
            "conjectured_query_soundness_bits": 2 * num_queries,
            "trusted_setup_required": False,
            "post_quantum_hash_based": True,
            "honest_soundness_note": (
                "Transparent hash-based FRI with no trusted setup. "
                "For >=100-bit cryptographic soundness against grinding, use >=50 queries and F_{p^2} extension."
            ),
        },
    }


def verify_stark_fri_proof(proof: dict[str, Any], *, expected_anchor_digest_hex: str) -> bool:
    """Verify a Goldilocks STARK + FRI proof independently in O(log^2 N) per query."""
    try:
        if proof.get("schema") != "SUPELA:STARK_FRI:v1":
            return False
        if proof.get("anchor_digest_hex") != expected_anchor_digest_hex:
            return False
        trace_len = int(proof["trace_len"])
        blowup = int(proof["blowup"])
        num_queries = int(proof["num_queries"])
        if trace_len < 8 or (trace_len & (trace_len - 1)) != 0:
            return False
        if blowup < 4 or (blowup & (blowup - 1)) != 0:
            return False
        if num_queries < 4 or len(proof.get("queries", [])) != num_queries:
            return False

        s0 = int(proof["initial_state"])
        if s0 != _air_initial_state(expected_anchor_digest_hex):
            return False
        s_last = int(proof["final_state"])
        trace_root = str(proof["trace_root"])
        fri_roots = [str(r) for r in proof["fri_roots"]]
        final_constant = int(proof["final_constant"]) % GOLDILOCKS_P

        num_rounds = (2 * trace_len).bit_length() - 1
        if len(fri_roots) != num_rounds:
            return False

        m_size = trace_len * blowup
        shift = GOLDILOCKS_G
        omega_n = primitive_root_of_unity(trace_len)
        omega_m = primitive_root_of_unity(m_size)
        omega_n_last = pow(omega_n, trace_len - 1, GOLDILOCKS_P)

        consts = _air_round_constants(trace_len)
        c_coeffs = intt(consts, omega_n)

        fs = _fs_absorb(b"SUPELA_STARK_V1", expected_anchor_digest_hex, s0, s_last, trace_len, blowup, trace_root)
        fs, alpha0 = _fs_field_element(fs, "alpha0")
        fs, alpha1 = _fs_field_element(fs, "alpha1")
        fs, alpha2 = _fs_field_element(fs, "alpha2")

        betas: list[int] = []
        for r, root_r in enumerate(fri_roots):
            fs = _fs_absorb(fs, f"fri_root_{r}", root_r)
            fs, beta_r = _fs_field_element(fs, f"beta_{r}")
            betas.append(beta_r)

        fs = _fs_absorb(fs, "final_constant", final_constant)
        inv2 = pow(2, -1, GOLDILOCKS_P)

        for q_idx, q in enumerate(proof["queries"]):
            fs = _fs_absorb(fs, "query", q_idx)
            expected_j0 = int.from_bytes(fs[:8], "big") % m_size
            if int(q["j0"]) != expected_j0:
                return False
            j0 = expected_j0
            nxt_j = (j0 + blowup) % m_size
            t_cur = int(q["t_cur"]) % GOLDILOCKS_P
            t_nxt = int(q["t_nxt"]) % GOLDILOCKS_P

            if not _verify_field_inclusion_proof(t_cur, j0, m_size, q["proof_t_cur"], trace_root):
                return False
            if not _verify_field_inclusion_proof(t_nxt, nxt_j, m_size, q["proof_t_nxt"], trace_root):
                return False

            x0 = (shift * pow(omega_m, j0, GOLDILOCKS_P)) % GOLDILOCKS_P
            c_x0 = _eval_poly_at(c_coeffs, x0)
            b0 = ((t_cur - s0) * pow((x0 - 1) % GOLDILOCKS_P, -1, GOLDILOCKS_P)) % GOLDILOCKS_P
            b1 = ((t_cur - s_last) * pow((x0 - omega_n_last) % GOLDILOCKS_P, -1, GOLDILOCKS_P)) % GOLDILOCKS_P
            z_trans = ((pow(x0, trace_len, GOLDILOCKS_P) - 1) * pow((x0 - omega_n_last) % GOLDILOCKS_P, -1, GOLDILOCKS_P)) % GOLDILOCKS_P
            trans_num = (t_nxt - pow(t_cur, 3, GOLDILOCKS_P) - c_x0) % GOLDILOCKS_P
            q_trans = (trans_num * pow(z_trans, -1, GOLDILOCKS_P)) % GOLDILOCKS_P
            expected_q = (alpha0 * b0 + alpha1 * b1 + alpha2 * q_trans) % GOLDILOCKS_P

            fri_openings = q["fri_rounds"]
            if len(fri_openings) != num_rounds:
                return False

            cur_j = j0
            cur_shift = shift
            cur_omega = omega_m
            expected_val_at_cur_j = expected_q

            for r in range(num_rounds):
                m_r = m_size >> r
                half_r = m_r >> 1
                idx = cur_j % half_r
                opp = idx + half_r
                op = fri_openings[r]
                if int(op["idx"]) != idx or int(op["opp"]) != opp:
                    return False
                v0 = int(op["v0"]) % GOLDILOCKS_P
                v1 = int(op["v1"]) % GOLDILOCKS_P

                if not _verify_field_inclusion_proof(v0, idx, m_r, op["proof0"], fri_roots[r]):
                    return False
                if not _verify_field_inclusion_proof(v1, opp, m_r, op["proof1"], fri_roots[r]):
                    return False

                actual_at_cur_j = v0 if cur_j < half_r else v1
                if actual_at_cur_j != expected_val_at_cur_j:
                    return False

                x_idx = (cur_shift * pow(cur_omega, idx, GOLDILOCKS_P)) % GOLDILOCKS_P
                f_even = ((v0 + v1) * inv2) % GOLDILOCKS_P
                f_odd = ((v0 - v1) * inv2 * pow(x_idx, -1, GOLDILOCKS_P)) % GOLDILOCKS_P
                expected_val_at_cur_j = (f_even + betas[r] * f_odd) % GOLDILOCKS_P

                cur_j = idx
                cur_shift = (cur_shift * cur_shift) % GOLDILOCKS_P
                cur_omega = (cur_omega * cur_omega) % GOLDILOCKS_P

            if expected_val_at_cur_j != final_constant:
                return False

        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 3b. CTO-15: F_{p^2} = F_p[u]/(u^2 - 7) Quadratic Extension STARK/FRI (>=100-bit)
# ---------------------------------------------------------------------------

Fp2 = tuple[int, int]
FP2_ZERO: Fp2 = (0, 0)
FP2_ONE: Fp2 = (1, 0)


def fp2_add(a: Fp2, b: Fp2) -> Fp2:
    return ((a[0] + b[0]) % GOLDILOCKS_P, (a[1] + b[1]) % GOLDILOCKS_P)


def fp2_sub(a: Fp2, b: Fp2) -> Fp2:
    return ((a[0] - b[0]) % GOLDILOCKS_P, (a[1] - b[1]) % GOLDILOCKS_P)


def fp2_mul(a: Fp2, b: Fp2) -> Fp2:
    """Multiply in F_{p^2} = F_p[u]/(u^2 - 7)."""
    a0, a1 = a[0] % GOLDILOCKS_P, a[1] % GOLDILOCKS_P
    b0, b1 = b[0] % GOLDILOCKS_P, b[1] % GOLDILOCKS_P
    return (
        (a0 * b0 + 7 * a1 * b1) % GOLDILOCKS_P,
        (a0 * b1 + a1 * b0) % GOLDILOCKS_P,
    )


def fp2_scale(a: Fp2, s: int) -> Fp2:
    s_mod = s % GOLDILOCKS_P
    return ((a[0] * s_mod) % GOLDILOCKS_P, (a[1] * s_mod) % GOLDILOCKS_P)


def fp2_inv(a: Fp2) -> Fp2:
    """Multiplicative inverse in F_{p^2} via norm N(a) = a0^2 - 7*a1^2."""
    a0, a1 = a[0] % GOLDILOCKS_P, a[1] % GOLDILOCKS_P
    if a0 == 0 and a1 == 0:
        raise ZeroDivisionError("Cannot invert zero in F_{p^2}.")
    norm = (a0 * a0 - 7 * a1 * a1) % GOLDILOCKS_P
    inv_norm = pow(norm, -1, GOLDILOCKS_P)
    return ((a0 * inv_norm) % GOLDILOCKS_P, ((-a1) * inv_norm) % GOLDILOCKS_P)


def fp2_batch_inv(values: Sequence[Fp2]) -> list[Fp2]:
    """Montgomery batch inversion in F_{p^2}."""
    k = len(values)
    if k == 0:
        return []
    norms: list[Fp2] = []
    prefix: list[Fp2] = []
    acc = FP2_ONE
    for v in values:
        nv = (v[0] % GOLDILOCKS_P, v[1] % GOLDILOCKS_P)
        if nv == FP2_ZERO:
            raise ZeroDivisionError("Cannot batch-invert zero in F_{p^2}.")
        norms.append(nv)
        acc = fp2_mul(acc, nv)
        prefix.append(acc)
    inv_all = fp2_inv(acc)
    out: list[Fp2] = [FP2_ZERO] * k
    for i in range(k - 1, 0, -1):
        out[i] = fp2_mul(inv_all, prefix[i - 1])
        inv_all = fp2_mul(inv_all, norms[i])
    out[0] = inv_all
    return out


def _fs_fp2_element(state: bytes, tag: str) -> tuple[bytes, Fp2]:
    nxt = _fs_absorb(state, tag)
    c0 = int.from_bytes(nxt[:8], "big") % GOLDILOCKS_P
    c1 = int.from_bytes(nxt[8:16], "big") % GOLDILOCKS_P
    if c0 == 0 and c1 == 0:
        c0 = 1
    return nxt, (c0, c1)


def _merkle_commit_fp2_vec(vec: Sequence[Fp2]) -> tuple[list[str], str]:
    leaves = [merkle_leaf_hash(v[0].to_bytes(8, "big") + v[1].to_bytes(8, "big")) for v in vec]
    return leaves, compute_merkle_root(leaves)


def _verify_fp2_inclusion_proof(val: Fp2, index: int, tree_size: int, proof: Sequence[dict[str, str]], root: str) -> bool:
    from .sgf01_swarm import verify_merkle_inclusion_proof

    leaf = merkle_leaf_hash((val[0] % GOLDILOCKS_P).to_bytes(8, "big") + (val[1] % GOLDILOCKS_P).to_bytes(8, "big"))
    return verify_merkle_inclusion_proof(leaf, index, tree_size, proof, root)


def _mine_pow_nonce(state: bytes, pow_bits: int) -> int:
    if pow_bits <= 0:
        return 0
    if pow_bits > 24:
        raise ValueError("pow_bits must be <= 24.")
    shift = 32 - pow_bits
    nonce = 0
    while True:
        digest = hashlib.sha256(state + nonce.to_bytes(8, "big")).digest()
        if (int.from_bytes(digest[:4], "big") >> shift) == 0:
            return nonce
        nonce += 1


def _verify_pow_nonce(state: bytes, pow_nonce: int, pow_bits: int) -> bool:
    if pow_bits <= 0:
        return pow_nonce == 0
    if pow_bits > 24 or pow_nonce < 0:
        return False
    shift = 32 - pow_bits
    digest = hashlib.sha256(state + int(pow_nonce).to_bytes(8, "big")).digest()
    return (int.from_bytes(digest[:4], "big") >> shift) == 0


def generate_stark_fri_fp2_proof(
    anchor_digest_hex: str,
    *,
    trace_len: int = 16,
    blowup: int = 8,
    num_queries: int = 52,
    pow_bits: int = 12,
) -> dict[str, Any]:
    """Generate a transparent F_{p^2} (128-bit challenge) Goldilocks STARK+FRI proof (>=100-bit conjectured soundness)."""
    if trace_len < 8 or (trace_len & (trace_len - 1)) != 0:
        raise ValueError("trace_len must be a power of 2 >= 8.")
    if blowup < 4 or (blowup & (blowup - 1)) != 0:
        raise ValueError("blowup must be a power of 2 >= 4.")
    if num_queries < 4:
        raise ValueError("num_queries must be >= 4.")

    s0 = _air_initial_state(anchor_digest_hex)
    consts = _air_round_constants(trace_len)
    trace: list[int] = [s0]
    for t in range(trace_len - 1):
        trace.append((pow(trace[-1], 3, GOLDILOCKS_P) + consts[t]) % GOLDILOCKS_P)
    s_last = trace[-1]

    m_size = trace_len * blowup
    shift = GOLDILOCKS_G
    omega_n = primitive_root_of_unity(trace_len)
    omega_m = primitive_root_of_unity(m_size)

    t_coeffs = intt(trace, omega_n)
    c_coeffs = intt(consts, omega_n)
    t_dom = eval_poly_on_coset(t_coeffs, m_size, shift)
    c_dom = eval_poly_on_coset(c_coeffs, m_size, shift)
    t_leaves, trace_root = _merkle_commit_field_vec(t_dom)

    fs = _fs_absorb(b"SUPELA_STARK_FP2_V2", anchor_digest_hex, s0, s_last, trace_len, blowup, pow_bits, trace_root)
    fs, alpha0 = _fs_fp2_element(fs, "alpha0")
    fs, alpha1 = _fs_fp2_element(fs, "alpha1")
    fs, alpha2 = _fs_fp2_element(fs, "alpha2")

    omega_n_last = pow(omega_n, trace_len - 1, GOLDILOCKS_P)
    xs: list[int] = []
    x_cur = shift
    for _ in range(m_size):
        xs.append(x_cur)
        x_cur = (x_cur * omega_m) % GOLDILOCKS_P

    inv_b0 = batch_inv([(x - 1) % GOLDILOCKS_P for x in xs])
    inv_b1 = batch_inv([(x - omega_n_last) % GOLDILOCKS_P for x in xs])
    z_trans_vals = [((pow(xs[j], trace_len, GOLDILOCKS_P) - 1) * inv_b1[j]) % GOLDILOCKS_P for j in range(m_size)]
    inv_z_trans = batch_inv(z_trans_vals)

    q_dom: list[Fp2] = []
    for j in range(m_size):
        nxt_j = (j + blowup) % m_size
        b0 = ((t_dom[j] - s0) * inv_b0[j]) % GOLDILOCKS_P
        b1 = ((t_dom[j] - s_last) * inv_b1[j]) % GOLDILOCKS_P
        trans_num = (t_dom[nxt_j] - pow(t_dom[j], 3, GOLDILOCKS_P) - c_dom[j]) % GOLDILOCKS_P
        q_trans = (trans_num * inv_z_trans[j]) % GOLDILOCKS_P
        term0 = fp2_scale(alpha0, b0)
        term1 = fp2_scale(alpha1, b1)
        term2 = fp2_scale(alpha2, q_trans)
        q_dom.append(fp2_add(fp2_add(term0, term1), term2))

    num_rounds = (2 * trace_len).bit_length() - 1
    inv2 = pow(2, -1, GOLDILOCKS_P)
    layers: list[list[Fp2]] = [q_dom]
    layer_leaves: list[list[str]] = []
    fri_roots: list[str] = []
    betas: list[Fp2] = []

    cur_layer = q_dom
    cur_shift = shift
    cur_omega = omega_m
    for r in range(num_rounds):
        leaves_r, root_r = _merkle_commit_fp2_vec(cur_layer)
        layer_leaves.append(leaves_r)
        fri_roots.append(root_r)
        fs = _fs_absorb(fs, f"fri_root_{r}", root_r)
        fs, beta_r = _fs_fp2_element(fs, f"beta_{r}")
        betas.append(beta_r)

        half = len(cur_layer) // 2
        two_xs: list[int] = []
        x_i = cur_shift
        for _ in range(half):
            two_xs.append((2 * x_i) % GOLDILOCKS_P)
            x_i = (x_i * cur_omega) % GOLDILOCKS_P
        inv_two_xs = batch_inv(two_xs)

        next_layer: list[Fp2] = []
        for i in range(half):
            v0 = cur_layer[i]
            v1 = cur_layer[i + half]
            f_even = fp2_scale(fp2_add(v0, v1), inv2)
            f_odd = fp2_scale(fp2_sub(v0, v1), inv_two_xs[i])
            next_layer.append(fp2_add(f_even, fp2_mul(beta_r, f_odd)))
        cur_layer = next_layer
        layers.append(cur_layer)
        cur_shift = (cur_shift * cur_shift) % GOLDILOCKS_P
        cur_omega = (cur_omega * cur_omega) % GOLDILOCKS_P

    final_constant = cur_layer[0]
    if any(v != final_constant for v in cur_layer):
        raise RuntimeError("F_{p^2} FRI final layer did not collapse to constant.")

    fs = _fs_absorb(fs, "final_constant", list(final_constant))
    pow_nonce = _mine_pow_nonce(fs, pow_bits)
    fs = _fs_absorb(fs, "pow_nonce", pow_nonce)

    queries: list[dict[str, Any]] = []
    for q_idx in range(num_queries):
        fs = _fs_absorb(fs, "query", q_idx)
        j0 = int.from_bytes(fs[:8], "big") % m_size
        nxt_j = (j0 + blowup) % m_size
        fri_openings: list[dict[str, Any]] = []
        cur_j = j0
        for r in range(num_rounds):
            m_r = len(layers[r])
            half_r = m_r // 2
            idx = cur_j % half_r
            opp = idx + half_r
            fri_openings.append(
                {
                    "idx": idx,
                    "opp": opp,
                    "v0": list(layers[r][idx]),
                    "v1": list(layers[r][opp]),
                    "proof0": _build_field_inclusion_proof(layer_leaves[r], idx),
                    "proof1": _build_field_inclusion_proof(layer_leaves[r], opp),
                }
            )
            cur_j = idx
        queries.append(
            {
                "j0": j0,
                "t_cur": t_dom[j0],
                "t_nxt": t_dom[nxt_j],
                "proof_t_cur": _build_field_inclusion_proof(t_leaves, j0),
                "proof_t_nxt": _build_field_inclusion_proof(t_leaves, nxt_j),
                "fri_rounds": fri_openings,
            }
        )

    query_bits = int(num_queries * math.log2(blowup / 2.0))
    return {
        "schema": "SUPELA:STARK_FRI_FP2:v2",
        "anchor_digest_hex": anchor_digest_hex,
        "trace_len": trace_len,
        "blowup": blowup,
        "num_queries": num_queries,
        "pow_bits": pow_bits,
        "pow_nonce": pow_nonce,
        "initial_state": s0,
        "final_state": s_last,
        "trace_root": trace_root,
        "fri_roots": fri_roots,
        "final_constant": list(final_constant),
        "queries": queries,
        "soundness_parameters": {
            "base_field": "Goldilocks-64 (p = 2^64 - 2^32 + 1)",
            "challenge_extension": "F_{p^2} = F_p[u]/(u^2 - 7) (128-bit challenges)",
            "challenge_field_bits": 128,
            "rate": 2.0 / blowup,
            "conjectured_query_soundness_bits": query_bits,
            "pow_grinding_bits": pow_bits,
            "conjectured_total_soundness_bits": query_bits + pow_bits,
            "proven_johnson_bound_bits": num_queries + pow_bits,
            "trusted_setup_required": False,
            "post_quantum_hash_based": True,
        },
    }


def verify_stark_fri_fp2_proof(
    proof: dict[str, Any],
    *,
    expected_anchor_digest_hex: str,
    min_soundness_bits: int = 100,
) -> bool:
    """Verify an F_{p^2} (128-bit challenge) Goldilocks STARK+FRI proof with PoW check."""
    try:
        if proof.get("schema") != "SUPELA:STARK_FRI_FP2:v2":
            return False
        if proof.get("anchor_digest_hex") != expected_anchor_digest_hex:
            return False
        trace_len = int(proof["trace_len"])
        blowup = int(proof["blowup"])
        num_queries = int(proof["num_queries"])
        pow_bits = int(proof["pow_bits"])
        pow_nonce = int(proof["pow_nonce"])
        if trace_len < 8 or (trace_len & (trace_len - 1)) != 0:
            return False
        if blowup < 4 or (blowup & (blowup - 1)) != 0:
            return False
        if num_queries < 4 or len(proof.get("queries", [])) != num_queries:
            return False

        query_bits = int(num_queries * math.log2(blowup / 2.0))
        if (query_bits + max(0, pow_bits)) < min_soundness_bits:
            return False

        s0 = int(proof["initial_state"])
        if s0 != _air_initial_state(expected_anchor_digest_hex):
            return False
        s_last = int(proof["final_state"])
        trace_root = str(proof["trace_root"])
        fri_roots = [str(r) for r in proof["fri_roots"]]
        fc_raw = proof["final_constant"]
        final_constant: Fp2 = (int(fc_raw[0]) % GOLDILOCKS_P, int(fc_raw[1]) % GOLDILOCKS_P)

        num_rounds = (2 * trace_len).bit_length() - 1
        if len(fri_roots) != num_rounds:
            return False

        m_size = trace_len * blowup
        shift = GOLDILOCKS_G
        omega_n = primitive_root_of_unity(trace_len)
        omega_m = primitive_root_of_unity(m_size)
        omega_n_last = pow(omega_n, trace_len - 1, GOLDILOCKS_P)
        c_coeffs = intt(_air_round_constants(trace_len), omega_n)

        fs = _fs_absorb(
            b"SUPELA_STARK_FP2_V2", expected_anchor_digest_hex, s0, s_last, trace_len, blowup, pow_bits, trace_root
        )
        fs, alpha0 = _fs_fp2_element(fs, "alpha0")
        fs, alpha1 = _fs_fp2_element(fs, "alpha1")
        fs, alpha2 = _fs_fp2_element(fs, "alpha2")

        betas: list[Fp2] = []
        for r, root_r in enumerate(fri_roots):
            fs = _fs_absorb(fs, f"fri_root_{r}", root_r)
            fs, beta_r = _fs_fp2_element(fs, f"beta_{r}")
            betas.append(beta_r)

        fs = _fs_absorb(fs, "final_constant", list(final_constant))
        if not _verify_pow_nonce(fs, pow_nonce, pow_bits):
            return False
        fs = _fs_absorb(fs, "pow_nonce", pow_nonce)

        inv2 = pow(2, -1, GOLDILOCKS_P)
        for q_idx, q in enumerate(proof["queries"]):
            fs = _fs_absorb(fs, "query", q_idx)
            j0 = int.from_bytes(fs[:8], "big") % m_size
            if int(q["j0"]) != j0:
                return False
            nxt_j = (j0 + blowup) % m_size
            t_cur = int(q["t_cur"]) % GOLDILOCKS_P
            t_nxt = int(q["t_nxt"]) % GOLDILOCKS_P

            if not _verify_field_inclusion_proof(t_cur, j0, m_size, q["proof_t_cur"], trace_root):
                return False
            if not _verify_field_inclusion_proof(t_nxt, nxt_j, m_size, q["proof_t_nxt"], trace_root):
                return False

            x0 = (shift * pow(omega_m, j0, GOLDILOCKS_P)) % GOLDILOCKS_P
            c_x0 = _eval_poly_at(c_coeffs, x0)
            b0 = ((t_cur - s0) * pow((x0 - 1) % GOLDILOCKS_P, -1, GOLDILOCKS_P)) % GOLDILOCKS_P
            b1 = ((t_cur - s_last) * pow((x0 - omega_n_last) % GOLDILOCKS_P, -1, GOLDILOCKS_P)) % GOLDILOCKS_P
            z_tr = ((pow(x0, trace_len, GOLDILOCKS_P) - 1) * pow((x0 - omega_n_last) % GOLDILOCKS_P, -1, GOLDILOCKS_P)) % GOLDILOCKS_P
            q_tr = ((t_nxt - pow(t_cur, 3, GOLDILOCKS_P) - c_x0) * pow(z_tr, -1, GOLDILOCKS_P)) % GOLDILOCKS_P
            expected_val: Fp2 = fp2_add(
                fp2_add(fp2_scale(alpha0, b0), fp2_scale(alpha1, b1)),
                fp2_scale(alpha2, q_tr),
            )

            fri_openings = q["fri_rounds"]
            if len(fri_openings) != num_rounds:
                return False
            cur_j = j0
            cur_shift = shift
            cur_omega = omega_m
            for r in range(num_rounds):
                m_r = m_size >> r
                half_r = m_r >> 1
                idx = cur_j % half_r
                opp = idx + half_r
                op = fri_openings[r]
                if int(op["idx"]) != idx or int(op["opp"]) != opp:
                    return False
                v0: Fp2 = (int(op["v0"][0]) % GOLDILOCKS_P, int(op["v0"][1]) % GOLDILOCKS_P)
                v1: Fp2 = (int(op["v1"][0]) % GOLDILOCKS_P, int(op["v1"][1]) % GOLDILOCKS_P)
                if not _verify_fp2_inclusion_proof(v0, idx, m_r, op["proof0"], fri_roots[r]):
                    return False
                if not _verify_fp2_inclusion_proof(v1, opp, m_r, op["proof1"], fri_roots[r]):
                    return False
                actual_val = v0 if cur_j < half_r else v1
                if actual_val != expected_val:
                    return False

                x_idx = (cur_shift * pow(cur_omega, idx, GOLDILOCKS_P)) % GOLDILOCKS_P
                inv_2x = pow((2 * x_idx) % GOLDILOCKS_P, -1, GOLDILOCKS_P)
                f_even = fp2_scale(fp2_add(v0, v1), inv2)
                f_odd = fp2_scale(fp2_sub(v0, v1), inv_2x)
                expected_val = fp2_add(f_even, fp2_mul(betas[r], f_odd))

                cur_j = idx
                cur_shift = (cur_shift * cur_shift) % GOLDILOCKS_P
                cur_omega = (cur_omega * cur_omega) % GOLDILOCKS_P

            if expected_val != final_constant:
                return False
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 4. Multi-Node Anti-Equivocation Mesh Witnesses & O(1) Checkpoint
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EquivocationFraudProof:
    """Cryptographic proof of split-view / inconsistent history detected by a witness node."""

    detector_node_id: str
    reason: str
    known_tree_size: int
    known_merkle_root: str
    conflicting_tree_size: int
    conflicting_merkle_root: str
    detected_utc: str
    signature_b64: str


class MeshWitnessNode:
    """Independent witness node verifying O(log n) RFC 6962 consistency and detecting split-views."""

    def __init__(
        self,
        *,
        node_id: str,
        keypair: P256KeyPair,
        role: str = "external_witness",
        endpoint: str = "local://in-process",
    ) -> None:
        if role.strip().lower() == "ai":
            raise ValueError("AI_FORBIDDEN_AS_MESH_WITNESS")
        self.node_id = node_id
        self.keypair = keypair
        self.role = role
        self.endpoint = endpoint
        self.tree_size: int = 0
        self.merkle_root: str | None = None
        self.dag_head_cid: str | None = None

    def observe_and_cosign(
        self,
        *,
        tree_size: int,
        merkle_root: str,
        dag_head_cid: str,
        consistency_proof: Sequence[str] = (),
        checkpoint_digest: str,
    ) -> tuple[bool, dict[str, Any] | EquivocationFraudProof]:
        """Verify append-only consistency in O(log n) and cosign or emit EquivocationFraudProof."""
        if self.tree_size > 0 and self.merkle_root is not None:
            if tree_size < self.tree_size:
                return False, self._fraud("SPLIT_VIEW_EQUIVOCATION_DETECTED:TRUNCATION", tree_size, merkle_root)
            if tree_size == self.tree_size:
                if not hmac.compare_digest(self.merkle_root, merkle_root):
                    return False, self._fraud("SPLIT_VIEW_EQUIVOCATION_DETECTED:CONFLICTING_ROOT", tree_size, merkle_root)
            else:
                if not verify_merkle_consistency_proof(
                    self.tree_size, tree_size, self.merkle_root, merkle_root, consistency_proof
                ):
                    return False, self._fraud("SPLIT_VIEW_EQUIVOCATION_DETECTED:INCONSISTENT_HISTORY", tree_size, merkle_root)

        self.tree_size = tree_size
        self.merkle_root = merkle_root
        self.dag_head_cid = dag_head_cid
        sig_payload = {
            "node_id": self.node_id,
            "tree_size": tree_size,
            "merkle_root": merkle_root,
            "dag_head_cid": dag_head_cid,
            "checkpoint_digest": checkpoint_digest,
        }
        return True, {
            "node_id": self.node_id,
            "endpoint": self.endpoint,
            "pubkey_sec1_hex": self.keypair.public_key_sec1_hex(),
            "key_fingerprint": self.keypair.key_fingerprint(),
            "signature_b64": sign_canonical_json(self.keypair, sig_payload),
        }

    def _fraud(self, reason: str, bad_size: int, bad_root: str) -> EquivocationFraudProof:
        ts = datetime.now(timezone.utc).isoformat()
        body = {
            "detector_node_id": self.node_id,
            "reason": reason,
            "known_tree_size": self.tree_size,
            "known_merkle_root": self.merkle_root or "",
            "conflicting_tree_size": bad_size,
            "conflicting_merkle_root": bad_root,
            "detected_utc": ts,
        }
        return EquivocationFraudProof(
            **body,
            signature_b64=sign_canonical_json(self.keypair, body),
        )


class MeshWitnessNetwork:
    """t-of-m anti-equivocation witness quorum enforcing anti-Sybil and anti-self-certification."""

    def __init__(
        self,
        nodes: Sequence[MeshWitnessNode],
        *,
        threshold: int,
        root_key_fingerprint: str,
    ) -> None:
        if threshold < 1 or threshold > len(nodes):
            raise ValueError("Invalid mesh witness quorum threshold.")
        seen_ids: set[str] = set()
        seen_fps: set[str] = set()
        for node in nodes:
            if node.node_id in seen_ids:
                raise ValueError(f"DUPLICATE_WITNESS_NODE_ID:{node.node_id}")
            seen_ids.add(node.node_id)
            fp = node.keypair.key_fingerprint()
            if fp == root_key_fingerprint:
                raise PermissionError("SELF_CERTIFICATION_FORBIDDEN:root_key_in_mesh_witnesses")
            if fp in seen_fps:
                raise PermissionError(f"SYBIL_WITNESS_KEY_REUSE:{node.node_id}")
            seen_fps.add(fp)
        self.nodes = tuple(nodes)
        self.threshold = threshold
        self.root_key_fingerprint = root_key_fingerprint

    def topology_scope(self) -> str:
        """Honest topology label: MULTI_HOST_DISTRIBUTED only if >=2 distinct non-local hosts exist."""
        remote_hosts = {
            n.endpoint.split("://", 1)[1].split("/", 1)[0]
            for n in self.nodes
            if not n.endpoint.startswith("local://") and "://" in n.endpoint
        }
        return "MULTI_HOST_DISTRIBUTED" if len(remote_hosts) >= 2 else "LOCAL_MULTI_NODE_VERIFIED"

    def build_o1_checkpoint(
        self,
        *,
        tree_size: int,
        merkle_root: str,
        dag_head_cid: str,
        stark_proof: dict[str, Any],
        root_key: P256KeyPair,
        consistency_proof: Sequence[str] = (),
        rfc3161_tstinfo_der_b64: str | None = None,
    ) -> dict[str, Any]:
        """Collect t-of-m witness cosignatures and produce a constant-size O(1) checkpoint."""
        if root_key.key_fingerprint() != self.root_key_fingerprint:
            raise PermissionError("ROOT_KEY_FINGERPRINT_MISMATCH")

        stark_proof_sha256 = sha256_hex(canonical_json(stark_proof))
        core = {
            "schema": "SUPELA:O1Checkpoint:v1",
            "tree_size": int(tree_size),
            "merkle_root": merkle_root,
            "dag_head_cid": dag_head_cid,
            "stark_proof_sha256": stark_proof_sha256,
            "mesh_topology_scope": self.topology_scope(),
            "threshold": self.threshold,
            "total_witnesses": len(self.nodes),
            "self_certification_forbidden": True,
            "zero_vendor_dependency": True,
            "rfc3161_tstinfo_der_b64": rfc3161_tstinfo_der_b64,
        }
        checkpoint_digest = sha256_hex(canonical_json(core))
        cosigs: list[dict[str, Any]] = []
        frauds: list[EquivocationFraudProof] = []
        for node in self.nodes:
            ok, res = node.observe_and_cosign(
                tree_size=tree_size,
                merkle_root=merkle_root,
                dag_head_cid=dag_head_cid,
                consistency_proof=consistency_proof,
                checkpoint_digest=checkpoint_digest,
            )
            if ok:
                cosigs.append(res)  # type: ignore[arg-type]
            else:
                frauds.append(res)  # type: ignore[arg-type]

        if frauds or len(cosigs) < self.threshold:
            reasons = ",".join(f.reason for f in frauds) if frauds else f"QUORUM_SHORT:{len(cosigs)}<{self.threshold}"
            raise PermissionError(f"MESH_CHECKPOINT_REJECTED:{reasons}")

        checkpoint = {
            **core,
            "checkpoint_digest": checkpoint_digest,
            "root_pubkey_sec1_hex": root_key.public_key_sec1_hex(),
            "root_key_fingerprint": self.root_key_fingerprint,
            "root_signature_b64": sign_canonical_json(root_key, core),
            "mesh_quorum_sigs": cosigs,
        }
        return checkpoint


def verify_constant_size_checkpoint(checkpoint: dict[str, Any]) -> tuple[bool, list[str]]:
    """Verify an O(1) checkpoint in constant time independent of WORM tree_size n."""
    reasons: list[str] = []
    if checkpoint.get("schema") != "SUPELA:O1Checkpoint:v1":
        return False, ["INVALID_CHECKPOINT_SCHEMA"]
    if checkpoint.get("self_certification_forbidden") is not True:
        reasons.append("SELF_CERTIFICATION_FLAG_MUST_BE_TRUE")
    if checkpoint.get("zero_vendor_dependency") is not True:
        reasons.append("ZERO_VENDOR_FLAG_MUST_BE_TRUE")

    core = {
        "schema": checkpoint["schema"],
        "tree_size": int(checkpoint["tree_size"]),
        "merkle_root": checkpoint["merkle_root"],
        "dag_head_cid": checkpoint["dag_head_cid"],
        "stark_proof_sha256": checkpoint["stark_proof_sha256"],
        "mesh_topology_scope": checkpoint["mesh_topology_scope"],
        "threshold": int(checkpoint["threshold"]),
        "total_witnesses": int(checkpoint["total_witnesses"]),
        "self_certification_forbidden": checkpoint["self_certification_forbidden"],
        "zero_vendor_dependency": checkpoint["zero_vendor_dependency"],
        "rfc3161_tstinfo_der_b64": checkpoint.get("rfc3161_tstinfo_der_b64"),
    }
    exp_digest = sha256_hex(canonical_json(core))
    if not hmac.compare_digest(str(checkpoint.get("checkpoint_digest", "")), exp_digest):
        reasons.append("CHECKPOINT_DIGEST_MISMATCH")

    root_pk = str(checkpoint.get("root_pubkey_sec1_hex", ""))
    try:
        root_fp = fingerprint_from_sec1_hex(root_pk)
        if root_fp != checkpoint.get("root_key_fingerprint"):
            reasons.append("ROOT_FINGERPRINT_MISMATCH")
    except Exception:
        return False, reasons + ["ROOT_INVALID_PUBKEY"]

    if not verify_canonical_json(root_pk, core, str(checkpoint.get("root_signature_b64", ""))):
        reasons.append("ROOT_CHECKPOINT_SIGNATURE_INVALID")

    cosigs = checkpoint.get("mesh_quorum_sigs", [])
    threshold = int(checkpoint["threshold"])
    if len(cosigs) < threshold:
        reasons.append(f"MESH_QUORUM_INSUFFICIENT:{len(cosigs)}<{threshold}")

    seen_ids: set[str] = set()
    seen_fps: set[str] = set()
    for item in cosigs:
        nid = str(item.get("node_id", ""))
        pk = str(item.get("pubkey_sec1_hex", ""))
        if nid in seen_ids:
            reasons.append(f"DUPLICATE_WITNESS:{nid}")
        seen_ids.add(nid)
        try:
            fp = fingerprint_from_sec1_hex(pk)
        except Exception:
            reasons.append(f"WITNESS_INVALID_KEY:{nid}")
            continue
        if fp == root_fp:
            reasons.append("SELF_CERTIFICATION_FORBIDDEN")
        if fp in seen_fps:
            reasons.append(f"SYBIL_WITNESS_KEY:{nid}")
        seen_fps.add(fp)
        sig_payload = {
            "node_id": nid,
            "tree_size": int(checkpoint["tree_size"]),
            "merkle_root": checkpoint["merkle_root"],
            "dag_head_cid": checkpoint["dag_head_cid"],
            "checkpoint_digest": exp_digest,
        }
        if not verify_canonical_json(pk, sig_payload, str(item.get("signature_b64", ""))):
            reasons.append(f"WITNESS_SIGNATURE_INVALID:{nid}")

    return len(reasons) == 0, reasons


# ---------------------------------------------------------------------------
# 5. Pure-Stdlib RFC 3161 ASN.1 DER TSTInfo Parser & Verifier
# ---------------------------------------------------------------------------


def _der_read_tlv(buf: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset >= len(buf):
        raise ValueError("DER_UNEXPECTED_EOF")
    tag = buf[offset]
    offset += 1
    if offset >= len(buf):
        raise ValueError("DER_TRUNCATED_LENGTH")
    first = buf[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        num_bytes = first & 0x7F
        if num_bytes == 0 or num_bytes > 4 or offset + num_bytes > len(buf):
            raise ValueError("DER_INVALID_LENGTH")
        length = int.from_bytes(buf[offset : offset + num_bytes], "big")
        offset += num_bytes
    if offset + length > len(buf):
        raise ValueError("DER_LENGTH_EXCEEDS_BUFFER")
    return tag, buf[offset : offset + length], offset + length


def _der_encode_tlv(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        len_bytes = bytes([n])
    else:
        raw_len = n.to_bytes((n.bit_length() + 7) // 8, "big")
        len_bytes = bytes([0x80 | len(raw_len)]) + raw_len
    return bytes([tag]) + len_bytes + content


def build_rfc3161_tstinfo_der(
    *,
    message_sha256_hex: str,
    serial_number: int = 1,
    gen_time_utc: str = "20261201140000Z",
    policy_oid_bytes: bytes = bytes.fromhex("2a030401"),
    nonce: int | None = None,
) -> bytes:
    """Build a valid RFC 3161 ASN.1 DER TSTInfo payload for SHA-256 imprint (optional nonce)."""
    if not _is_sha256_hex(message_sha256_hex):
        raise ValueError("message_sha256_hex must be 64 hex chars.")
    ver = _der_encode_tlv(0x02, b"\x01")
    policy = _der_encode_tlv(0x06, policy_oid_bytes)
    alg_id = _der_encode_tlv(0x30, _der_encode_tlv(0x06, _SHA256_OID_BYTES) + _der_encode_tlv(0x05, b""))
    msg_imprint = _der_encode_tlv(0x30, alg_id + _der_encode_tlv(0x04, bytes.fromhex(message_sha256_hex)))
    serial_raw = serial_number.to_bytes(max(1, (serial_number.bit_length() + 8) // 8), "big")
    serial = _der_encode_tlv(0x02, serial_raw)
    gen_time = _der_encode_tlv(0x18, gen_time_utc.encode("ascii"))
    body = ver + policy + msg_imprint + serial + gen_time
    if nonce is not None:
        if nonce < 0:
            raise ValueError("RFC 3161 nonce must be non-negative.")
        nonce_raw = nonce.to_bytes(max(1, (nonce.bit_length() + 8) // 8), "big")
        body += _der_encode_tlv(0x02, nonce_raw)
    return _der_encode_tlv(0x30, body)


def verify_rfc3161_tstinfo_der(
    der_bytes: bytes,
    *,
    expected_sha256_hex: str,
    expected_nonce: int | None = None,
) -> tuple[bool, dict[str, Any]]:
    """Parse RFC 3161 ASN.1 DER TSTInfo (pure stdlib) and verify SHA-256 messageImprint and optional nonce."""
    if not _is_sha256_hex(expected_sha256_hex):
        return False, {"error": "INVALID_EXPECTED_SHA256"}
    try:
        top_tag, top_body, end_pos = _der_read_tlv(der_bytes, 0)
        if top_tag != 0x30 or end_pos != len(der_bytes):
            return False, {"error": "DER_ROOT_NOT_SEQUENCE"}

        pos = 0
        v_tag, v_body, pos = _der_read_tlv(top_body, pos)
        if v_tag != 0x02 or int.from_bytes(v_body, "big") != 1:
            return False, {"error": "RFC3161_INVALID_VERSION"}

        p_tag, _p_body, pos = _der_read_tlv(top_body, pos)
        if p_tag != 0x06:
            return False, {"error": "RFC3161_MISSING_POLICY_OID"}

        mi_tag, mi_body, pos = _der_read_tlv(top_body, pos)
        if mi_tag != 0x30:
            return False, {"error": "RFC3161_MISSING_MESSAGE_IMPRINT"}

        mi_pos = 0
        alg_tag, alg_body, mi_pos = _der_read_tlv(mi_body, mi_pos)
        if alg_tag != 0x30:
            return False, {"error": "RFC3161_INVALID_ALG_ID"}
        oid_tag, oid_body, _ = _der_read_tlv(alg_body, 0)
        if oid_tag != 0x06 or oid_body != _SHA256_OID_BYTES:
            return False, {"error": "RFC3161_UNSUPPORTED_HASH_OID"}

        hash_tag, hash_body, mi_pos = _der_read_tlv(mi_body, mi_pos)
        if hash_tag != 0x04 or len(hash_body) != 32 or mi_pos != len(mi_body):
            return False, {"error": "RFC3161_INVALID_HASH_OCTET_STRING"}

        s_tag, s_body, pos = _der_read_tlv(top_body, pos)
        if s_tag != 0x02:
            return False, {"error": "RFC3161_MISSING_SERIAL"}
        serial = int.from_bytes(s_body, "big")

        gt_tag, gt_body, pos = _der_read_tlv(top_body, pos)
        if gt_tag != 0x18:
            return False, {"error": "RFC3161_MISSING_GENTIME"}
        gen_time = gt_body.decode("ascii")

        parsed_nonce: int | None = None
        while pos < len(top_body):
            opt_tag, opt_body, pos = _der_read_tlv(top_body, pos)
            if opt_tag == 0x02 and parsed_nonce is None:
                parsed_nonce = int.from_bytes(opt_body, "big")

        imprint_hex = hash_body.hex()
        if not hmac.compare_digest(imprint_hex, expected_sha256_hex):
            return False, {"error": "RFC3161_IMPRINT_MISMATCH", "imprint_hex": imprint_hex}
        if expected_nonce is not None and parsed_nonce != expected_nonce:
            return False, {"error": "RFC3161_NONCE_MISMATCH", "parsed_nonce": parsed_nonce}
        return True, {
            "serial_number": serial,
            "gen_time_utc": gen_time,
            "imprint_hex": imprint_hex,
            "nonce": parsed_nonce,
        }
    except Exception as exc:
        return False, {"error": f"RFC3161_DER_PARSE_ERROR:{exc}"}


# ---------------------------------------------------------------------------
# 6. End-to-End Section X Demo & Bundle
# ---------------------------------------------------------------------------


def run_section_x_demo(output_dir: Path) -> dict[str, Any]:
    """Generate and verify a full Section X bundle (DAG, O(log n) consistency, F_{p^2} STARK/FRI, 3-of-4 Mesh, O(1) checkpoint, RFC 3161 DER)."""
    output_dir.mkdir(parents=True, exist_ok=True)
    root_key = generate_p256_keypair()

    # Build 8 WORM leaf hashes and O(log n) consistency proof from 3 -> 8
    leaves = [merkle_leaf_hash(hashlib.sha256(f"worm_act:{i}".encode()).digest()) for i in range(8)]
    root_3 = compute_merkle_root(leaves[:3])
    root_8 = compute_merkle_root(leaves)
    consistency_3_to_8 = build_merkle_consistency_proof(leaves, first_size=3)
    if not verify_merkle_consistency_proof(3, 8, root_3, root_8, consistency_3_to_8):
        raise RuntimeError("Consistency proof self-check failed.")

    # Build Merkle-DAG tying manifest + WORM + proof lineage
    dag = MerkleDAG()
    n_manifest = dag.add_node("MANIFEST_REF", (), {"version": "1.13.0"})
    n_worm3 = dag.add_node("WORM_SNAPSHOT", (n_manifest.cid,), {"tree_size": 3, "merkle_root": root_3})
    n_worm8 = dag.add_node("WORM_SNAPSHOT", (n_worm3.cid,), {"tree_size": 8, "merkle_root": root_8})

    # Transparent F_{p^2} Goldilocks STARK/FRI proof anchored to root_8 (>=100-bit conjectured soundness)
    stark_proof = generate_stark_fri_fp2_proof(root_8, trace_len=16, blowup=8, num_queries=52, pow_bits=12)
    if not verify_stark_fri_fp2_proof(stark_proof, expected_anchor_digest_hex=root_8, min_soundness_bits=100):
        raise RuntimeError("F_{p^2} STARK/FRI self-verification failed.")
    n_stark = dag.add_node(
        "STARK_FRI_PROOF",
        (n_worm8.cid,),
        {"stark_sha256": sha256_hex(canonical_json(stark_proof)), "anchor": root_8},
    )
    dag_rep = dag.verify()
    if not dag_rep.ok:
        raise RuntimeError(f"DAG verification failed: {dag_rep.reasons}")

    # 3-of-4 independent Mesh Witnesses (no AI, no Root self-certification)
    witnesses = [
        MeshWitnessNode(node_id=f"witness-{i}", keypair=generate_p256_keypair())
        for i in range(1, 5)
    ]
    mesh = MeshWitnessNetwork(witnesses, threshold=3, root_key_fingerprint=root_key.key_fingerprint())
    # Pre-seed witnesses at tree_size=3 so O(log n) consistency from 3->8 is exercised!
    for w in witnesses:
        w.tree_size = 3
        w.merkle_root = root_3

    import base64

    tst_der = build_rfc3161_tstinfo_der(message_sha256_hex=root_8, serial_number=1110, gen_time_utc="20261201140000Z")
    tst_b64 = base64.b64encode(tst_der).decode("ascii")
    checkpoint = mesh.build_o1_checkpoint(
        tree_size=8,
        merkle_root=root_8,
        dag_head_cid=n_stark.cid,
        stark_proof=stark_proof,
        root_key=root_key,
        consistency_proof=consistency_3_to_8,
        rfc3161_tstinfo_der_b64=tst_b64,
    )
    ok_cp, cp_reasons = verify_constant_size_checkpoint(checkpoint)
    if not ok_cp:
        raise RuntimeError(f"Checkpoint verification failed: {cp_reasons}")

    bundle = {
        "schema": "SUPELA:SectionXBundle:v1",
        "dag": dag.to_dict(),
        "consistency_check": {
            "first_size": 3,
            "second_size": 8,
            "first_root": root_3,
            "second_root": root_8,
            "proof": consistency_3_to_8,
        },
        "stark_proof": stark_proof,
        "o1_checkpoint": checkpoint,
    }
    bundle_path = output_dir / "section_x_bundle.json"
    bundle_path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return bundle


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CTO-14 Section X Exponential CLI.")
    parser.add_argument("--self-demo", action="store_true", help="Generate and verify a full Section X bundle.")
    parser.add_argument("--output-dir", default="", help="Destination directory for section_x_bundle.json.")
    args = parser.parse_args(argv)
    if args.self_demo:
        if args.output_dir:
            b = run_section_x_demo(Path(args.output_dir))
        else:
            with tempfile.TemporaryDirectory() as tmpdir:
                b = run_section_x_demo(Path(tmpdir))
        cp = b["o1_checkpoint"]
        print(
            f"SECTION_X_OK: dag_nodes={len(b['dag']['nodes'])} consistency_hashes={len(b['consistency_check']['proof'])} "
            f"stark_queries={b['stark_proof']['num_queries']} topology={cp['mesh_topology_scope']} "
            f"self_cert_forbidden={cp['self_certification_forbidden']}"
        )
        return 0
    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
