"""One-command proof envelope & non-standard-math Supela observables packer + schema verifier."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CTO_ROOT = Path(__file__).resolve().parent
if str(CTO_ROOT) not in sys.path:
    sys.path.insert(0, str(CTO_ROOT))

from supela_kernel import (
    DEFAULT_UNPROVEN_ASSUMPTIONS,
    bayesian_information_update,
    evaluate_relational_information_gain,
)
from supela_kernel.models import canonical_json, sha256_hex

SCRATCH_ROOT = CTO_ROOT.parent
PAQUET_DIR = SCRATCH_ROOT / "supela_paquet" / "supela"
BOOT_DIR = SCRATCH_ROOT / "supela_windows_boot"
SCHEMA_PATH = CTO_ROOT / "envelope_schema_v1.json"
DEFAULT_OUTPUT_PATH = CTO_ROOT / "supela_proof_envelope.json"

_HEX = frozenset("0123456789abcdef")


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX for ch in value)


def _run_raw_command(name: str, cmd: list[str], cwd: Path) -> tuple[dict[str, Any], subprocess.CompletedProcess[str]]:
    ts = time.time()
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        shell=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    stdout_text = proc.stdout or ""
    stderr_text = proc.stderr or ""
    ev = {
        "name": name,
        "command": " ".join(cmd),
        "cwd": str(cwd),
        "exit_code": int(proc.returncode),
        "stdout_sha256": hashlib.sha256(stdout_text.encode("utf-8")).hexdigest(),
        "stderr_sha256": hashlib.sha256(stderr_text.encode("utf-8")).hexdigest(),
        "stdout_lines": len(stdout_text.splitlines()),
        "ts": ts,
    }
    return ev, proc


def build_mathematical_observables() -> dict[str, Any]:
    """Compute exact CTO-11 mathematical information observables under explicit conditions C."""
    cond = {"channel": "envelope_reference", "unit": "bits"}
    xor_joint = {
        ("0", "0", "0"): 0.25,
        ("0", "1", "1"): 0.25,
        ("1", "0", "1"): 0.25,
        ("1", "1", "0"): 0.25,
    }
    xor_eval = evaluate_relational_information_gain(
        conditions_a=cond,
        conditions_b=cond,
        conditions_relation=cond,
        joint_ab_y=xor_joint,
    )

    redundant_joint = {
        ("0", "0", "0"): 0.5,
        ("1", "1", "1"): 0.5,
    }
    red_eval = evaluate_relational_information_gain(
        conditions_a=cond,
        conditions_b=cond,
        conditions_relation=cond,
        joint_ab_y=redundant_joint,
    )

    bayes_reopen = bayesian_information_update(
        prior={"H0": 0.9, "H1": 0.1},
        likelihoods={"H0": 0.1, "H1": 0.9},
        conditions={"event": "anomalous_evidence_reopening"},
    )

    return {
        "xor_pure_synergy": {
            "i_a_y": xor_eval.i_a_y,
            "i_b_y": xor_eval.i_b_y,
            "i_ab_y": xor_eval.i_ab_y,
            "relational_surplus_bits": xor_eval.relational_surplus_bits,
            "net_synergy_bits": xor_eval.net_synergy_bits,
            "establishes_truth": xor_eval.establishes_truth,
        },
        "redundant_copy_alert": {
            "i_b_given_a": red_eval.i_b_given_a,
            "i_a_b": red_eval.i_a_b,
            "b_zero_marginal_gain": red_eval.b_zero_marginal_gain,
            "net_synergy_bits": red_eval.net_synergy_bits,
            "p3_signal_expected": "ZERO_MARGINAL_INFORMATION_GAIN",
        },
        "bayesian_reopening": {
            "prior_entropy_bits": bayes_reopen.prior_entropy_bits,
            "posterior_entropy_bits": bayes_reopen.posterior_entropy_bits,
            "entropy_reduction_bits": bayes_reopen.entropy_reduction_bits,
            "kl_information_gain_bits": bayes_reopen.kl_information_gain_bits,
            "jsd_bits": bayes_reopen.jsd_bits,
            "establishes_truth": bayes_reopen.establishes_truth,
        },
        "bits_establish_truth": False,
    }


def build_non_math_observables(boot_json: dict[str, Any]) -> dict[str, Any]:
    """Surface the Supela observables normally invisible or unsaid in standard probability/math alone."""
    counts = boot_json.get("counts", {})
    invariants = boot_json.get("invariants", {})
    rel_map = boot_json.get("relational_emergence", {})
    rel_entry = rel_map.get("rel:windows_boot_uptime_memory", {})
    reopening = boot_json.get("reopening", {})
    gov = boot_json.get("kernel_governance", {})

    return {
        "epistemic_separation": {
            "source_ne_truth_ne_proof_ne_authority": True,
            "bits_never_establish_truth": True,
            "history_preserved_not_commanding": True,
        },
        "blind_spots_and_silences": {
            "sensors_registered": int(counts.get("sensors_registered", 0)),
            "unavailable_sensors": int(counts.get("unavailable_sensors", 0)),
            "silence_events": int(counts.get("silence_events", 0)),
            "blind_spot_signals": int(counts.get("blind_spot_signals", 0)),
            "sensor_map_not_claimed_complete": bool(invariants.get("sensor_map_not_claimed_complete", False)),
        },
        "relational_emergence_without_diminution": {
            "relation_id": "rel:windows_boot_uptime_memory",
            "emergence_established": bool(rel_entry.get("emergence_established", False)),
            "emergent_witnesses": list(rel_entry.get("emergent_witnesses", [])),
            "conditions_sha256": str(rel_entry.get("conditions_sha256", "")),
            "no_diminution_of_parts": True,
        },
        "ai_governance_and_collusion_boundary": {
            "ai_excluded_from_proof_authority_lift_and_arbitration": True,
            "independence_attested_for_ai_pairs": False,
            "collusion_signals_forwarded": int(gov.get("collusion_signals_forwarded", 0)),
        },
        "capability_vs_permission_and_session0": {
            "capability_not_permission_enforced": True,
            "manifest_ok": bool(gov.get("manifest_ok", False)),
            "boot_manifest_ok": bool(gov.get("boot_manifest_ok", False)),
            "dpapi_strict": bool(gov.get("dpapi_strict", False)),
            "trace_valid": bool(gov.get("trace_valid", False)),
            "gate_verdict": str(gov.get("gate_verdict", "UNKNOWN")),
            "boot_status": str(boot_json.get("status", "UNKNOWN")),
        },
        "openness_and_reopening": {
            "pi0_preserves_history_and_openness": True,
            "reopening_policy": str(reopening.get("policy", "")),
            "cycle_logical_time": int(reopening.get("cycle_logical_time", 0)),
        },
        "unsaid_dimensions_surfaced": [
            {
                "dimension": "Provenance vs verite vs autorite",
                "standard_math_blind_spot": "Les probabilites agregees melangent score numerique, verite et droit d'agir.",
                "supela_observable": "Separation stricte en 5 statuts epistemiques + preuve non-IA requise avant ESTABLISHED et ALLOW.",
            },
            {
                "dimension": "Silences et angles morts des capteurs",
                "standard_math_blind_spot": "L'absence d'observation est souvent traitee comme un zero ou ignoree.",
                "supela_observable": "Compteurs explicites unavailable_sensors, silence_events, blind_spot_signals et sensor_map_not_claimed_complete.",
            },
            {
                "dimension": "Conditions C identiques et synergie relationnelle",
                "standard_math_blind_spot": "Les gains agreges comparent souvent des contextes incomparables ou diminuent les parties.",
                "supela_observable": "Empreinte canonique conditions_hash obligatoire (CONDITIONS_MISMATCH sinon) et R(A,B|C) sans diminution.",
            },
            {
                "dimension": "Redondance deguisee et collusion inter-IA",
                "standard_math_blind_spot": "Deux modeles correles semblent doubler la confiance numerique sans gain reel.",
                "supela_observable": "I(B;Y|A,C)=0 declenche ZERO_MARGINAL_INFORMATION_GAIN + bus adversarial avec re-execution et arbitrage humain.",
            },
            {
                "dimension": "Capacite technique vs permission validee",
                "standard_math_blind_spot": "Pouvoir appeler un outil ou signer un HMAC n'implique aucune autorite legitime.",
                "supela_observable": "Grants signes ancres a une autorite parentale, DPAPI strict sans fallback, gardes fs/cmd/git/policy et ACL Session 0.",
            },
            {
                "dimension": "Ouverture sous Pi0 et reouverture possible",
                "standard_math_blind_spot": "Un score eleve tend a verrouiller une conclusion de facon irreversible.",
                "supela_observable": "La reouverture bayesiane (H_post > H_prior) reste mesuree sans bloquer l'historique ni fermer les possibles sous Pi0.",
            },
            {
                "dimension": "Effet materiel reel et chaine d'execution attestee",
                "standard_math_blind_spot": "Verifier un nom d'outil ou le script final laisse passer Confused Deputy CLI et binaire/DLL modifiables.",
                "supela_observable": "CTO-12 exige l'origine sur chaque effet materiel (fs/cmd/net/git/policy) et l'integrite ACL+SHA256 de toute la chaine.",
            },
            {
                "dimension": "PKI souveraine 3 niveaux, WORM Merkle et anti-omission SGF-01",
                "standard_math_blind_spot": "Les journaux locaux sans chaine Merkle ni preuve d'echec permettent les omissions silencieuses et l'auto-validation IA.",
                "supela_observable": "CTO-13 scelle ECDSA P-256 (Root->Runtime->Ephemeral) + CRL monotone + RFC 6962 + FAILURE_AUDIT + verificateur externe sans import.",
            },
            {
                "dimension": "Clause d'honnetete residuelle et ancrage temporel externe",
                "standard_math_blind_spot": "Pretendre une horloge locale opposable ou cacher les limites materielles/canaux auxiliaires cree une fausse certitude.",
                "supela_observable": "unproven_assumptions explicite les limites (materiel, timing Python non constant-time) et distingue LOCAL_UNANCHORED du temoin externe.",
            },
            {
                "dimension": "Section X Exponentielle reelle (Merkle-DAG, STARK/FRI, O(log n) & O(1) Mesh)",
                "standard_math_blind_spot": "Promettre ZK-STARK, DAG et O(1) en prose sans arithmétique ni preuves d'equivocation cree une illusion d'echelle.",
                "supela_observable": "CTO-14 implemente MerkleDAG anti-cycle, RFC 6962 O(log n), STARK/FRI Goldilocks, temoins Mesh anti-split-view, checkpoint O(1) et RFC 3161 DER.",
            },
            {
                "dimension": "Extension F_{p^2} >=100 bits STARK/FRI et client TSA RFC 3161 CTO-07",
                "standard_math_blind_spot": "Confondre bornes 64-bit / requetes insuffisantes ou requetes reseau non-autorisees avec une solidite cryptographique et une horloge opposable.",
                "supela_observable": "CTO-15 porte les defis FRI dans F_{p^2} (128 bits) + PoW (116 bits conjectures >= 100) et verrouille le client RFC 3161 par CTO-07 (zero 302, nonce, honnetete CMS).",
            },
            {
                "dimension": "Moteur formel EaaS (4 relations, cycles Tarjan, ancrages verifies, double Reset)",
                "standard_math_blind_spot": "Confondre necessite structurelle et soutien probant, accepter l'auto-validation cyclique ou effacer la memoire lors d'un Reset.",
                "supela_observable": "CTO-16 separe DEPENDENCY/JUSTIFICATION/ALTERNATIVE_PATH/INVALIDATION, impose Tarjan + verrou noyau sur ancrage externe, et conserve l'historique 4D sous droits fondamentaux inviolables.",
            },
        ],
    }


def seal_envelope_dict(payload_without_digest: dict[str, Any], schema_path: Path = SCHEMA_PATH) -> dict[str, Any]:
    """Attach schema_sha256 and canonical envelope_sha256 to an envelope dictionary."""
    envelope = dict(payload_without_digest)
    envelope["schema_sha256"] = hashlib.sha256(schema_path.read_bytes()).hexdigest()
    body_for_hash = {k: v for k, v in envelope.items() if k != "envelope_sha256"}
    envelope["envelope_sha256"] = sha256_hex(canonical_json(body_for_hash))
    return envelope


def validate_envelope_against_schema(envelope: dict[str, Any], schema_path: Path = SCHEMA_PATH) -> list[str]:
    """Validate structural, type, const, and digest invariants against envelope_schema_v1.json."""
    errors: list[str] = []
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    if not isinstance(envelope, dict):
        return ["Envelope root must be a JSON object."]

    req_top = set(schema.get("required", []))
    allowed_top = set(schema.get("properties", {}).keys())
    missing = sorted(req_top - set(envelope.keys()))
    extra = sorted(set(envelope.keys()) - allowed_top)
    if missing:
        errors.append(f"Missing required top-level keys: {missing}")
    if extra:
        errors.append(f"Unexpected extra top-level keys: {extra}")

    if envelope.get("schema_version") != "supela-proof-envelope/v1":
        errors.append("Invalid schema_version.")
    if envelope.get("overall_status") not in ("PASS", "FAIL"):
        errors.append("overall_status must be PASS or FAIL.")
    if not isinstance(envelope.get("generated_utc"), str) or len(envelope.get("generated_utc", "")) < 10:
        errors.append("Invalid generated_utc.")
    if not isinstance(envelope.get("kernel_version"), str) or len(envelope.get("kernel_version", "")) < 5:
        errors.append("Invalid kernel_version.")

    manifests = envelope.get("manifests")
    if not isinstance(manifests, dict):
        errors.append("manifests must be an object.")
    else:
        for k in ("kernel_manifest_id", "boot_manifest_id"):
            if not isinstance(manifests.get(k), str) or not manifests.get(k):
                errors.append(f"manifests.{k} must be a non-empty string.")
        for k in ("kernel_bundle_sha256", "boot_bundle_sha256"):
            if not _is_sha256(manifests.get(k)):
                errors.append(f"manifests.{k} must be 64 lowercase hex chars.")
        for k in ("kernel_verified_files", "boot_verified_files"):
            if not isinstance(manifests.get(k), int) or manifests.get(k, 0) < 1:
                errors.append(f"manifests.{k} must be an integer >= 1.")

    raw_evs = envelope.get("raw_command_evidence")
    if not isinstance(raw_evs, list) or len(raw_evs) == 0:
        errors.append("raw_command_evidence must be a non-empty list.")
    else:
        for idx, item in enumerate(raw_evs):
            if not isinstance(item, dict):
                errors.append(f"raw_command_evidence[{idx}] must be an object.")
                continue
            for sfield in ("name", "command", "cwd"):
                if not isinstance(item.get(sfield), str) or not item.get(sfield):
                    errors.append(f"raw_command_evidence[{idx}].{sfield} must be non-empty string.")
            if not isinstance(item.get("exit_code"), int):
                errors.append(f"raw_command_evidence[{idx}].exit_code must be integer.")
            if not _is_sha256(item.get("stdout_sha256")) or not _is_sha256(item.get("stderr_sha256")):
                errors.append(f"raw_command_evidence[{idx}] has invalid sha256 digest.")

    math_obs = envelope.get("mathematical_information_observables")
    if not isinstance(math_obs, dict):
        errors.append("mathematical_information_observables must be an object.")
    else:
        if math_obs.get("bits_establish_truth") is not False:
            errors.append("mathematical_information_observables.bits_establish_truth must be false.")
        if math_obs.get("xor_pure_synergy", {}).get("establishes_truth") is not False:
            errors.append("xor_pure_synergy.establishes_truth must be false.")
        if math_obs.get("bayesian_reopening", {}).get("establishes_truth") is not False:
            errors.append("bayesian_reopening.establishes_truth must be false.")
        if math_obs.get("redundant_copy_alert", {}).get("p3_signal_expected") != "ZERO_MARGINAL_INFORMATION_GAIN":
            errors.append("redundant_copy_alert.p3_signal_expected mismatch.")

    non_math = envelope.get("supela_non_math_observables")
    if not isinstance(non_math, dict):
        errors.append("supela_non_math_observables must be an object.")
    else:
        req_nm = {
            "epistemic_separation",
            "blind_spots_and_silences",
            "relational_emergence_without_diminution",
            "ai_governance_and_collusion_boundary",
            "capability_vs_permission_and_session0",
            "openness_and_reopening",
            "unsaid_dimensions_surfaced",
        }
        miss_nm = sorted(req_nm - set(non_math.keys()))
        if miss_nm:
            errors.append(f"Missing supela_non_math_observables keys: {miss_nm}")
        unsaid = non_math.get("unsaid_dimensions_surfaced")
        if not isinstance(unsaid, list) or len(unsaid) < 6:
            errors.append("unsaid_dimensions_surfaced must contain >= 6 entries.")

    if "unproven_assumptions" in envelope:
        ua = envelope.get("unproven_assumptions")
        if not isinstance(ua, list) or len(ua) == 0 or not all(isinstance(x, str) and x.strip() for x in ua):
            errors.append("unproven_assumptions must be a non-empty list of strings when present.")

    expected_schema_sha = hashlib.sha256(schema_path.read_bytes()).hexdigest()
    if envelope.get("schema_sha256") != expected_schema_sha:
        errors.append("schema_sha256 does not match envelope_schema_v1.json.")

    body_for_hash = {k: v for k, v in envelope.items() if k != "envelope_sha256"}
    recomputed_env_sha = sha256_hex(canonical_json(body_for_hash))
    if not _is_sha256(envelope.get("envelope_sha256")) or not hmac.compare_digest(
        str(envelope.get("envelope_sha256")), recomputed_env_sha
    ):
        errors.append("envelope_sha256 mismatch (tampering or unsealed envelope).")

    return errors


def generate_envelope() -> dict[str, Any]:
    """Execute the full Supela verification pipeline and build the sealed proof + observables envelope."""
    raw_evidence: list[dict[str, Any]] = []
    boot_json: dict[str, Any] = {}
    all_ok = True

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        commands: list[tuple[str, list[str], Path]] = [
            ("kernel_manifest_verify", [sys.executable, "-I", "seal_manifest.py", "--verify"], CTO_ROOT),
            ("cto_audit", [sys.executable, "-I", "run_cto_audit.py"], CTO_ROOT),
            (
                "supela_paquet_tests",
                [sys.executable, "-s", "-E", "-m", "unittest", "-v", "test_supela", "test_supela_plus", "test_supela_meteo", "test_fail_closed"],
                PAQUET_DIR,
            ),
            ("boot_manifest_verify", [sys.executable, "-I", "seal_boot_manifest.py", "--verify"], BOOT_DIR),
            ("boot_unit_tests", [sys.executable, "-s", "-E", "-m", "unittest", "discover", "-s", "tests", "-v"], BOOT_DIR),
            (
                "boot_live_verification",
                [
                    sys.executable,
                    "-I",
                    "supela_boot.py",
                    "--trigger-source",
                    "Verification",
                    "--ledger",
                    str(tmp_path / "env_verify_registre.jsonl"),
                    "--kernel-db",
                    str(tmp_path / "env_verify_kernel.sqlite3"),
                    "--json",
                ],
                BOOT_DIR,
            ),
        ]

        for name, cmd, cwd in commands:
            ev, proc = _run_raw_command(name, cmd, cwd)
            raw_evidence.append(ev)
            if proc.returncode != 0:
                all_ok = False
            if name == "boot_live_verification" and proc.stdout.strip():
                try:
                    boot_json = json.loads(proc.stdout)
                except json.JSONDecodeError:
                    all_ok = False
                    boot_json = {}

    kernel_manifest = json.loads((CTO_ROOT / "MANIFEST_v1.15.0.sha256.json").read_text(encoding="utf-8"))
    boot_manifest = json.loads((BOOT_DIR / "MANIFEST_BOOT_v0.14.0.sha256.json").read_text(encoding="utf-8"))

    gov = boot_json.get("kernel_governance", {})
    if (
        boot_json.get("status") != "PASS"
        or not gov.get("ok")
        or not gov.get("manifest_ok")
        or not gov.get("boot_manifest_ok")
        or not gov.get("dpapi_strict")
        or not gov.get("trace_valid")
    ):
        all_ok = False

    payload = {
        "schema_version": "supela-proof-envelope/v1",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "kernel_version": str(kernel_manifest.get("version", "1.15.0")),
        "overall_status": "PASS" if all_ok else "FAIL",
        "manifests": {
            "kernel_manifest_id": str(kernel_manifest.get("manifest_id", "")),
            "kernel_bundle_sha256": str(kernel_manifest.get("bundle_sha256", "")),
            "kernel_verified_files": len(kernel_manifest.get("files", {})),
            "boot_manifest_id": str(boot_manifest.get("manifest_id", "")),
            "boot_bundle_sha256": str(boot_manifest.get("bundle_sha256", "")),
            "boot_verified_files": len(boot_manifest.get("files", {})),
        },
        "raw_command_evidence": raw_evidence,
        "mathematical_information_observables": build_mathematical_observables(),
        "supela_non_math_observables": build_non_math_observables(boot_json),
        "unproven_assumptions": list(DEFAULT_UNPROVEN_ASSUMPTIONS),
    }
    return seal_envelope_dict(payload)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Pack or verify the sealed Supela proof envelope and non-standard-math observables."
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT_PATH),
        help="Destination path for generated supela_proof_envelope.json.",
    )
    parser.add_argument(
        "--stdout",
        action="store_true",
        help="Print generated JSON envelope to stdout.",
    )
    parser.add_argument(
        "--verify",
        metavar="ENVELOPE_PATH",
        help="Verify an existing proof envelope against envelope_schema_v1.json and its SHA-256 seal.",
    )
    args = parser.parse_args()

    if args.verify:
        env_path = Path(args.verify)
        if not env_path.exists():
            print(f"ENVELOPE MISSING: {env_path}")
            return 1
        envelope = json.loads(env_path.read_text(encoding="utf-8"))
        errs = validate_envelope_against_schema(envelope)
        if errs:
            print(f"ENVELOPE INVALID: {errs}")
            return 1
        print(
            f"ENVELOPE OK: status={envelope['overall_status']} version={envelope['kernel_version']} "
            f"envelope_sha256={envelope['envelope_sha256']}"
        )
        return 0 if envelope.get("overall_status") == "PASS" else 1

    envelope = generate_envelope()
    errs = validate_envelope_against_schema(envelope)
    out_path = Path(args.output)
    out_path.write_text(json.dumps(envelope, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.stdout:
        print(json.dumps(envelope, indent=2, ensure_ascii=False))
    else:
        print(
            f"ENVELOPE PACKED: path={out_path} status={envelope['overall_status']} "
            f"commands={len(envelope['raw_command_evidence'])} "
            f"envelope_sha256={envelope['envelope_sha256']}"
        )

    if errs:
        print(f"ENVELOPE SCHEMA ERRORS: {errs}")
        return 1
    return 0 if envelope.get("overall_status") == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
