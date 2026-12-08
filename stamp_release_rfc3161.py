"""Horodatage RFC 3161 CTO-07 pour le manifeste v1.14.0 et l'enveloppe de preuves Supela."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import time
import urllib.parse

from supela_kernel import Event, EventKind, HardenedSupelaKernel
from supela_kernel.rfc3161_client import request_rfc3161_timestamp, start_local_mock_tsa_server

CTO_ROOT = Path(__file__).resolve().parent


def _grant_and_timestamp(tsa_url: str, target_sha256: str) -> dict[str, object]:
    kernel = HardenedSupelaKernel(require_dpapi=False)
    try:
        parsed = urllib.parse.urlsplit(tsa_url)
        port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
        base_resource = f"{parsed.scheme}://{parsed.hostname}:{port}"
        now_ts = time.time()
        kernel.apply_event(
            Event(
                "EV-REG-ROOT",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "human:root", "role": "steward", "key_fingerprint": "fp-root", "attested_by": "steward:org"},
            )
        )
        kernel.apply_event(
            Event(
                "EV-REG-ISSUER",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "human:issuer", "role": "steward", "key_fingerprint": "fp-issuer", "attested_by": "human:root"},
            )
        )
        kernel.apply_event(
            Event(
                "EV-REG-WORKER",
                EventKind.REGISTER_PRINCIPAL,
                {"principal_id": "actor:tsa_client", "role": "netprobe", "key_fingerprint": "fp-worker", "attested_by": "human:root"},
            )
        )
        kernel.apply_event(
            Event(
                "EV-AUTH-TSA",
                EventKind.GRANT_AUTHORITY,
                {
                    "authority_id": "AUTH-TSA",
                    "actor_id": "human:issuer",
                    "issuer_id": "human:root",
                    "action": "http:POST",
                    "resource": base_resource,
                },
            )
        )
        kernel.apply_event(
            Event(
                "EV-GRANT-TSA",
                EventKind.ISSUE_GRANT,
                {
                    "grant_id": "GRANT-TSA-STAMP",
                    "parent_authority_id": "AUTH-TSA",
                    "issuer_id": "human:issuer",
                    "beneficiary_id": "actor:tsa_client",
                    "action": "http:POST",
                    "scheme": parsed.scheme,
                    "host": parsed.hostname,
                    "port": port,
                    "provenance": "ratified:release_rfc3161",
                    "expires_at": now_ts + 300.0,
                },
            )
        )
        receipt = request_rfc3161_timestamp(
            kernel=kernel,
            actor_id="actor:tsa_client",
            grant_id="GRANT-TSA-STAMP",
            tsa_url=tsa_url,
            target_sha256_hex=target_sha256,
        )
        return receipt.to_dict()
    finally:
        kernel.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Horodate le manifeste et l'enveloppe Supela via RFC 3161 (CTO-07).")
    parser.add_argument("--manifest", default=str(CTO_ROOT / "MANIFEST_v1.14.0.sha256.json"))
    parser.add_argument("--envelope", default=str(CTO_ROOT / "supela_proof_envelope_v1.14.0.json"))
    parser.add_argument("--output", default=str(CTO_ROOT / "RFC3161_PROOF_v1.14.0.json"))
    parser.add_argument("--external-tsa", default=None, help="URL TSA externe optionnelle (ex: https://freetsa.org/tsr)")
    args = parser.parse_args(argv)

    manifest_path = Path(args.manifest).resolve()
    envelope_path = Path(args.envelope).resolve()
    manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    bundle_sha256 = str(manifest_data["bundle_sha256"])
    manifest_file_sha256 = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    envelope_sha256 = hashlib.sha256(envelope_path.read_bytes()).hexdigest()

    if args.external_tsa:
        receipt_bundle = _grant_and_timestamp(args.external_tsa, bundle_sha256)
        receipt_envelope = _grant_and_timestamp(args.external_tsa, envelope_sha256)
        mode = "external_tsa"
    else:
        server, tsa_url, _stats = start_local_mock_tsa_server(mode="ok")
        try:
            receipt_bundle = _grant_and_timestamp(tsa_url, bundle_sha256)
            receipt_envelope = _grant_and_timestamp(tsa_url, envelope_sha256)
        finally:
            server.shutdown()
            server.server_close()
        mode = "local_loopback_tsa"

    proof_doc = {
        "schema": "supela-rfc3161-proof/v1",
        "version": "1.14.0",
        "mode": mode,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "targets": {
            "manifest_path": manifest_path.name,
            "manifest_bundle_sha256": bundle_sha256,
            "manifest_file_sha256": manifest_file_sha256,
            "envelope_path": envelope_path.name,
            "envelope_file_sha256": envelope_sha256,
        },
        "receipts": {
            "manifest_bundle": receipt_bundle,
            "proof_envelope": receipt_envelope,
        },
        "honest_scope": (
            "Reçu RFC 3161 externe vérifié sur imprint/nonce/TSTInfo DER (cms_signature_verified=false sans racine PKIX externe)."
            if args.external_tsa
            else "Reçu RFC 3161 loopback CTO-07 (serveur TSA local éphémère, cms_signature_verified=false)."
        ),
    }
    out_path = Path(args.output).resolve()
    out_path.write_text(json.dumps(proof_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "stamped": True,
                "mode": mode,
                "output": str(out_path),
                "output_sha256": hashlib.sha256(out_path.read_bytes()).hexdigest(),
                "manifest_bundle_sha256": bundle_sha256,
                "envelope_file_sha256": envelope_sha256,
                "manifest_serial": receipt_bundle["serial_number"],
                "envelope_serial": receipt_envelope["serial_number"],
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
