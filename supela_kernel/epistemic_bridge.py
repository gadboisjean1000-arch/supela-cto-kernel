"""Bridge synchronizing SupelaEngine (P-3..Reopening) observations and conclusions into HardenedSupelaKernel."""

from __future__ import annotations

from typing import Any

from .kernel_v2_hardened import HardenedSupelaKernel
from .models import EmergenceStatus, Event, EventKind, SourceStatus


def _map_observation_status(engine: Any, obs: Any) -> SourceStatus:
    """Map sensor reliability and raw integrity check to kernel SourceStatus."""
    if not obs.verify_integrity():
        return SourceStatus.REFUTED
    sensor = engine.sensors.get(obs.sensor_id)
    if sensor is None or not sensor.available:
        return SourceStatus.UNVERIFIED
    reliability_val = getattr(sensor.reliability, "value", str(sensor.reliability))
    if reliability_val == "CALIBRATED" and sensor.calibration_verified and sensor.coverage_verified:
        return SourceStatus.ACTIVE
    if reliability_val in ("SUSPECT_DECEPTIVE", "DISCREDITED", "CONFLICTING"):
        return SourceStatus.REFUTED
    return SourceStatus.UNVERIFIED


def sync_epistemic_engine_to_kernel(
    engine: Any,
    kernel: HardenedSupelaKernel,
    *,
    verifier_id: str,
    action: str,
    resource: str,
    proof_ttl_seconds: float | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Synchronize raw observations and reversible conclusions from SupelaEngine into HardenedSupelaKernel."""
    snap = kernel.state_snapshot()
    existing_sources: dict[str, Any] = snap["sources"]
    existing_proofs: dict[str, Any] = snap["proofs"]

    sources_synced = 0
    sources_refuted = 0
    proofs_submitted = 0
    relations_synced = 0
    relations_contested = 0

    for obs_id, obs in sorted(engine.observations.items()):
        src_id = f"engine_obs:{obs_id}"
        mapped_status = _map_observation_status(engine, obs)

        if src_id not in existing_sources:
            kernel.apply_event(
                Event(
                    event_id=f"bridge-src-reg-{obs_id}-{kernel.epoch}",
                    kind=EventKind.REGISTER_SOURCE,
                    payload={
                        "source_id": src_id,
                        "origin": obs.provenance,
                        "status": mapped_status.value,
                    },
                )
            )
            sources_synced += 1
        elif mapped_status == SourceStatus.REFUTED and existing_sources[src_id]["status"] != SourceStatus.REFUTED.value:
            kernel.apply_event(
                Event(
                    event_id=f"bridge-src-ref-{obs_id}-{kernel.epoch}",
                    kind=EventKind.REFUTE_SOURCE,
                    payload={"source_id": src_id},
                )
            )
            sources_refuted += 1

    # Refresh snapshot after source updates
    snap = kernel.state_snapshot()
    existing_sources = snap["sources"]

    for cid, conc in sorted(engine.conclusions.items()):
        proof_id = f"proof:{cid}"
        conc_state_val = getattr(conc.state, "value", str(conc.state))

        # Locate latest evidence observation ref if any
        latest_refs = conc.history[-1].evidence_refs if conc.history else ()
        linked_obs_id: str | None = None
        for ref in latest_refs:
            if ref in engine.observations:
                linked_obs_id = ref
                break
        if linked_obs_id is None:
            for obs_id, obs in sorted(engine.observations.items()):
                if obs.sensor_id in conc.dependent_sensors:
                    linked_obs_id = obs_id
                    break

        src_id = f"engine_obs:{linked_obs_id}" if linked_obs_id else f"engine_conc:{cid}"
        if src_id not in existing_sources:
            kernel.apply_event(
                Event(
                    event_id=f"bridge-src-fallback-{cid}-{kernel.epoch}",
                    kind=EventKind.REGISTER_SOURCE,
                    payload={
                        "source_id": src_id,
                        "origin": f"supela_engine:{cid}",
                        "status": SourceStatus.UNVERIFIED.value,
                    },
                )
            )

        src_active = kernel.state_snapshot()["sources"][src_id]["status"] == SourceStatus.ACTIVE.value
        verified = conc_state_val == "SUPPORTED" and linked_obs_id is not None and src_active
        expires_at = (
            (float(now) + proof_ttl_seconds)
            if (proof_ttl_seconds is not None and now is not None)
            else None
        )

        # Avoid duplicate proof events if nothing changed
        prev_proof = existing_proofs.get(proof_id)
        if prev_proof is None or bool(prev_proof["verified"]) != verified or prev_proof["source_id"] != src_id:
            kernel.apply_event(
                Event(
                    event_id=f"bridge-proof-{cid}-{kernel.epoch}",
                    kind=EventKind.SUBMIT_PROOF,
                    payload={
                        "proof_id": proof_id,
                        "source_id": src_id,
                        "verifier_id": verifier_id,
                        "action": action,
                        "resource": resource,
                        "claim": conc.statement,
                        "verified": verified,
                        "expires_at": expires_at,
                    },
                )
            )
            proofs_submitted += 1

    # Sync relational emergences from SupelaEngine if present
    snap = kernel.state_snapshot()
    existing_relations: dict[str, Any] = snap.get("relations", {})
    rel_emergences: dict[str, Any] = getattr(engine, "relational_emergences", {})

    for rel_id, rel_res in sorted(rel_emergences.items()):
        if rel_id not in existing_relations:
            kernel.apply_event(
                Event(
                    event_id=f"bridge-rel-reg-{rel_id}-{kernel.epoch}",
                    kind=EventKind.REGISTER_RELATION,
                    payload={
                        "relation_id": rel_id,
                        "entity_a": rel_res.entity_a,
                        "entity_b": rel_res.entity_b,
                        "relation_type": "epistemic_cross_channel",
                        "description": f"Synchronized relational emergence {rel_id}",
                    },
                )
            )
            existing_relations = kernel.state_snapshot().get("relations", {})

        sensor_a = engine.sensors.get(rel_res.entity_a)
        sensor_b = engine.sensors.get(rel_res.entity_b)
        compromised = False
        for s in (sensor_a, sensor_b):
            if s is None or not s.available:
                compromised = True
                break
            rel_val = getattr(s.reliability, "value", str(s.reliability))
            if rel_val in ("SUSPECT_DECEPTIVE", "DISCREDITED", "CONFLICTING"):
                compromised = True
                break

        k_rel = existing_relations.get(rel_id)
        if compromised:
            if k_rel is not None and k_rel.get("status") != EmergenceStatus.REFUTED.value:
                kernel.apply_event(
                    Event(
                        event_id=f"bridge-rel-contest-{rel_id}-{kernel.epoch}",
                        kind=EventKind.CONTEST_RELATION,
                        payload={
                            "relation_id": rel_id,
                            "contester_id": verifier_id,
                            "reason": "engine_sensor_compromised_or_unavailable",
                        },
                    )
                )
                relations_contested += 1
            continue

        needs_test = (
            k_rel is None
            or k_rel.get("status") == EmergenceStatus.CANDIDATE.value
            or k_rel.get("conditions_hash") != rel_res.conditions_sha256
            or tuple(k_rel.get("possibilities_a", ())) != tuple(rel_res.possibilities_a)
            or tuple(k_rel.get("possibilities_b", ())) != tuple(rel_res.possibilities_b)
            or tuple(k_rel.get("possibilities_relation", ())) != tuple(rel_res.possibilities_relation)
        )
        if needs_test:
            cond = rel_res.conditions()
            kernel.apply_event(
                Event(
                    event_id=f"bridge-rel-test-{rel_id}-{kernel.epoch}",
                    kind=EventKind.TEST_RELATIONAL_EMERGENCE,
                    payload={
                        "relation_id": rel_id,
                        "conditions_a": cond,
                        "conditions_b": cond,
                        "conditions_relation": cond,
                        "possibilities_a": list(rel_res.possibilities_a),
                        "possibilities_b": list(rel_res.possibilities_b),
                        "possibilities_relation": list(rel_res.possibilities_relation),
                    },
                )
            )
            relations_synced += 1

    return {
        "sources_synced": sources_synced,
        "sources_refuted": sources_refuted,
        "proofs_submitted": proofs_submitted,
        "relations_synced": relations_synced,
        "relations_contested": relations_contested,
    }


def sync_collusion_signals_to_engine(kernel: HardenedSupelaKernel, engine: Any) -> int:
    """Forward kernel CollusionSignal alerts into SupelaEngine P-3 blind-spot signals."""
    existing_ids: set[str] = {
        rid
        for sig in getattr(engine, "blind_spot_signals", [])
        for rid in getattr(sig, "related_ids", ())
    }
    forwarded = 0
    for sig in kernel.collusion_signals_snapshot():
        if sig.signal_id in existing_ids:
            continue
        engine.register_blind_spot_friction(
            source=f"kernel_collusion:{sig.kind}",
            description=(
                f"{sig.severity}: {sig.kind} ({', '.join(sig.entity_ids)}) [{sig.note}]"
            ),
            related_ids=(sig.signal_id, *sig.entity_ids),
        )
        existing_ids.add(sig.signal_id)
        forwarded += 1
    return forwarded
