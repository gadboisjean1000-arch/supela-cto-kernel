"""CTO-15 Option B: Fail-closed RFC 3161 Network TSA client gated by CTO-07 (authorize_network_call)."""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.server
import json
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

from .kernel_v2_hardened import HardenedSupelaKernel
from .models import AuthorityOriginBreach, AuthorityVerdict, Event, EventKind
from .section_x_exponential import (
    _SHA256_OID_BYTES,
    _der_encode_tlv,
    _der_read_tlv,
    _is_sha256_hex,
    build_rfc3161_tstinfo_der,
    verify_rfc3161_tstinfo_der,
)

_ID_SIGNED_DATA_OID = bytes.fromhex("2a864886f70d010702")        # 1.2.840.113549.1.7.2
_ID_CT_TSTINFO_OID = bytes.fromhex("2a864886f70d0109100104")      # 1.2.840.113549.1.9.16.1.4


@dataclass(frozen=True)
class RFC3161AnchorReceipt:
    """Verified RFC 3161 timestamp response receipt (with honest CMS signature boundary)."""

    tsa_url: str
    target_sha256_hex: str
    nonce: int
    pki_status: int
    serial_number: int
    gen_time_utc: str
    imprint_hex: str
    tstinfo_der_b64: str
    response_sha256: str
    cms_signature_verified: bool
    verification_scope: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "tsa_url": self.tsa_url,
            "target_sha256_hex": self.target_sha256_hex,
            "nonce": self.nonce,
            "pki_status": self.pki_status,
            "serial_number": self.serial_number,
            "gen_time_utc": self.gen_time_utc,
            "imprint_hex": self.imprint_hex,
            "tstinfo_der_b64": self.tstinfo_der_b64,
            "response_sha256": self.response_sha256,
            "cms_signature_verified": self.cms_signature_verified,
            "verification_scope": self.verification_scope,
        }


def build_rfc3161_timestamp_req_der(
    message_sha256_hex: str,
    *,
    nonce: int | None = None,
    cert_req: bool = True,
) -> tuple[bytes, int]:
    """Build RFC 3161 TimeStampReq DER (SHA-256 MessageImprint + nonce + certReq)."""
    if not _is_sha256_hex(message_sha256_hex):
        raise ValueError("message_sha256_hex must be 64 lowercase hex chars.")
    chosen_nonce = nonce if nonce is not None else (secrets.randbelow((1 << 62) - 1) + 1)
    if chosen_nonce < 0:
        raise ValueError("nonce must be non-negative.")

    ver = _der_encode_tlv(0x02, b"\x01")
    alg_id = _der_encode_tlv(0x30, _der_encode_tlv(0x06, _SHA256_OID_BYTES) + _der_encode_tlv(0x05, b""))
    msg_imprint = _der_encode_tlv(0x30, alg_id + _der_encode_tlv(0x04, bytes.fromhex(message_sha256_hex)))
    nonce_raw = chosen_nonce.to_bytes(max(1, (chosen_nonce.bit_length() + 8) // 8), "big")
    nonce_tlv = _der_encode_tlv(0x02, nonce_raw)
    body = ver + msg_imprint + nonce_tlv
    if cert_req:
        body += _der_encode_tlv(0x01, b"\xff")
    return _der_encode_tlv(0x30, body), chosen_nonce


def parse_rfc3161_timestamp_req_der(req_der: bytes) -> tuple[str, int | None]:
    """Parse RFC 3161 TimeStampReq DER returning (message_sha256_hex, nonce)."""
    top_t, top_b, end_p = _der_read_tlv(req_der, 0)
    if top_t != 0x30 or end_p != len(req_der):
        raise ValueError("REQ_NOT_SEQUENCE")
    pos = 0
    vt, vb, pos = _der_read_tlv(top_b, pos)
    if vt != 0x02 or int.from_bytes(vb, "big") != 1:
        raise ValueError("REQ_INVALID_VERSION")
    mt, mb, pos = _der_read_tlv(top_b, pos)
    if mt != 0x30:
        raise ValueError("REQ_MISSING_MESSAGE_IMPRINT")
    at, ab, mpos = _der_read_tlv(mb, 0)
    if at != 0x30:
        raise ValueError("REQ_INVALID_ALG_ID")
    ot, ob, _ = _der_read_tlv(ab, 0)
    if ot != 0x06 or ob != _SHA256_OID_BYTES:
        raise ValueError("REQ_UNSUPPORTED_HASH_OID")
    ht, hb, mpos = _der_read_tlv(mb, mpos)
    if ht != 0x04 or len(hb) != 32 or mpos != len(mb):
        raise ValueError("REQ_INVALID_HASH")

    parsed_nonce: int | None = None
    while pos < len(top_b):
        nt, nb, pos = _der_read_tlv(top_b, pos)
        if nt == 0x02 and parsed_nonce is None:
            parsed_nonce = int.from_bytes(nb, "big")
    return hb.hex(), parsed_nonce


def build_mock_rfc3161_response_der(
    *,
    message_sha256_hex: str,
    nonce: int | None = None,
    serial_number: int = 1,
    gen_time_utc: str = "20261201143000Z",
    pki_status: int = 0,
) -> bytes:
    """Build an RFC 3161 TimeStampResp DER wrapping a valid CMS SignedData + TSTInfo."""
    status_info = _der_encode_tlv(0x30, _der_encode_tlv(0x02, bytes([pki_status])))
    if pki_status not in (0, 1):
        return _der_encode_tlv(0x30, status_info)

    tstinfo_der = build_rfc3161_tstinfo_der(
        message_sha256_hex=message_sha256_hex,
        serial_number=serial_number,
        gen_time_utc=gen_time_utc,
        nonce=nonce,
    )
    encap_content = _der_encode_tlv(
        0x30,
        _der_encode_tlv(0x06, _ID_CT_TSTINFO_OID) + _der_encode_tlv(0xA0, _der_encode_tlv(0x04, tstinfo_der)),
    )
    digest_algs = _der_encode_tlv(
        0x31,
        _der_encode_tlv(0x30, _der_encode_tlv(0x06, _SHA256_OID_BYTES) + _der_encode_tlv(0x05, b"")),
    )
    signer_infos = _der_encode_tlv(0x31, b"")
    signed_data = _der_encode_tlv(
        0x30,
        _der_encode_tlv(0x02, b"\x03") + digest_algs + encap_content + signer_infos,
    )
    content_info = _der_encode_tlv(
        0x30,
        _der_encode_tlv(0x06, _ID_SIGNED_DATA_OID) + _der_encode_tlv(0xA0, signed_data),
    )
    return _der_encode_tlv(0x30, status_info + content_info)


def parse_and_verify_rfc3161_response_der(
    resp_der: bytes,
    *,
    expected_sha256_hex: str,
    expected_nonce: int | None = None,
) -> tuple[bool, dict[str, Any]]:
    """Parse RFC 3161 TimeStampResp DER -> CMS SignedData -> TSTInfo and verify imprint + nonce."""
    try:
        top_t, top_b, end_p = _der_read_tlv(resp_der, 0)
        if top_t != 0x30 or end_p != len(resp_der):
            return False, {"error": "RESP_NOT_SEQUENCE"}

        pos = 0
        st_tag, st_body, pos = _der_read_tlv(top_b, pos)
        if st_tag != 0x30:
            return False, {"error": "RESP_MISSING_PKISTATUSINFO"}
        s_tag, s_body, _ = _der_read_tlv(st_body, 0)
        if s_tag != 0x02:
            return False, {"error": "RESP_MISSING_PKISTATUS"}
        pki_status = int.from_bytes(s_body, "big")
        if pki_status not in (0, 1):
            return False, {"error": f"RFC3161_TSA_STATUS_REJECTED:{pki_status}", "pki_status": pki_status}
        if pos >= len(top_b):
            return False, {"error": "RESP_MISSING_TIMESTAMP_TOKEN"}

        ci_tag, ci_body, _ = _der_read_tlv(top_b, pos)
        if ci_tag != 0x30:
            return False, {"error": "CMS_CONTENTINFO_NOT_SEQUENCE"}
        ci_pos = 0
        ct_tag, ct_oid, ci_pos = _der_read_tlv(ci_body, ci_pos)
        if ct_tag != 0x06 or ct_oid != _ID_SIGNED_DATA_OID:
            return False, {"error": "CMS_NOT_SIGNED_DATA"}
        sd_wrap_tag, sd_wrap_body, _ = _der_read_tlv(ci_body, ci_pos)
        if sd_wrap_tag != 0xA0:
            return False, {"error": "CMS_MISSING_EXPLICIT_SIGNED_DATA"}
        sd_tag, sd_body, _ = _der_read_tlv(sd_wrap_body, 0)
        if sd_tag != 0x30:
            return False, {"error": "CMS_SIGNED_DATA_NOT_SEQUENCE"}

        sd_pos = 0
        _ver_t, _ver_b, sd_pos = _der_read_tlv(sd_body, sd_pos)   # version INTEGER
        _da_t, _da_b, sd_pos = _der_read_tlv(sd_body, sd_pos)     # digestAlgorithms SET
        ec_tag, ec_body, _ = _der_read_tlv(sd_body, sd_pos)       # encapContentInfo SEQUENCE
        if ec_tag != 0x30:
            return False, {"error": "CMS_MISSING_ENCAP_CONTENT"}

        ec_pos = 0
        ec_oid_tag, ec_oid, ec_pos = _der_read_tlv(ec_body, ec_pos)
        if ec_oid_tag != 0x06 or ec_oid != _ID_CT_TSTINFO_OID:
            return False, {"error": "CMS_ENCAP_NOT_TSTINFO"}
        ec_wrap_tag, ec_wrap_body, _ = _der_read_tlv(ec_body, ec_pos)
        if ec_wrap_tag != 0xA0:
            return False, {"error": "CMS_ENCAP_MISSING_EXPLICIT_CONTENT"}
        oct_tag, tstinfo_der, _ = _der_read_tlv(ec_wrap_body, 0)
        if oct_tag != 0x04:
            return False, {"error": "CMS_TSTINFO_NOT_OCTET_STRING"}

        ok_tst, tst_info = verify_rfc3161_tstinfo_der(
            tstinfo_der,
            expected_sha256_hex=expected_sha256_hex,
            expected_nonce=expected_nonce,
        )
        if not ok_tst:
            return False, tst_info

        return True, {
            "pki_status": pki_status,
            "serial_number": tst_info["serial_number"],
            "gen_time_utc": tst_info["gen_time_utc"],
            "imprint_hex": tst_info["imprint_hex"],
            "nonce": tst_info.get("nonce"),
            "tstinfo_der_b64": base64.b64encode(tstinfo_der).decode("ascii"),
            "response_sha256": hashlib.sha256(resp_der).hexdigest(),
            "cms_signature_verified": False,
            "verification_scope": "RFC3161_IMPRINT_AND_NONCE_VERIFIED_CMS_CHAIN_OFFLINE_UNCHECKED",
        }
    except Exception as exc:
        return False, {"error": f"RFC3161_RESP_PARSE_ERROR:{exc}"}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """SSRF defense: forbid any HTTP 3xx redirect (CTO-07 / CTO-12)."""

    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise AuthorityOriginBreach(f"RFC3161_REDIRECT_FORBIDDEN:{code}:{newurl}")


def request_rfc3161_timestamp(
    *,
    kernel: HardenedSupelaKernel,
    actor_id: str,
    grant_id: str | None,
    tsa_url: str,
    target_sha256_hex: str,
    timeout_s: float = 10.0,
    nonce: int | None = None,
) -> RFC3161AnchorReceipt:
    """Send an RFC 3161 TimeStampReq POST strictly gated by CTO-07 authorize_network_call (no redirects)."""
    dec = kernel.authorize_network_call(
        actor_id=actor_id,
        method="POST",
        url=tsa_url,
        grant_id=grant_id,
    )
    if dec.verdict != AuthorityVerdict.ALLOW or not dec.verified_origin:
        raise AuthorityOriginBreach(
            f"RFC3161 network call denied ({dec.verdict.value}): {dec.reason}",
            decision=dec,
            reason=dec.reason,
        )

    req_der, chosen_nonce = build_rfc3161_timestamp_req_der(target_sha256_hex, nonce=nonce, cert_req=True)
    http_req = urllib.request.Request(
        url=tsa_url,
        data=req_der,
        method="POST",
        headers={"Content-Type": "application/timestamp-query", "Accept": "application/timestamp-reply"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())
    with opener.open(http_req, timeout=timeout_s) as resp:
        if resp.status != 200:
            raise ValueError(f"RFC3161_HTTP_STATUS:{resp.status}")
        resp_der = resp.read()

    ok, info = parse_and_verify_rfc3161_response_der(
        resp_der,
        expected_sha256_hex=target_sha256_hex,
        expected_nonce=chosen_nonce,
    )
    if not ok:
        raise ValueError(f"RFC3161_RESPONSE_INVALID:{info.get('error', 'UNKNOWN')}")

    return RFC3161AnchorReceipt(
        tsa_url=tsa_url,
        target_sha256_hex=target_sha256_hex,
        nonce=chosen_nonce,
        pki_status=int(info["pki_status"]),
        serial_number=int(info["serial_number"]),
        gen_time_utc=str(info["gen_time_utc"]),
        imprint_hex=str(info["imprint_hex"]),
        tstinfo_der_b64=str(info["tstinfo_der_b64"]),
        response_sha256=str(info["response_sha256"]),
        cms_signature_verified=bool(info["cms_signature_verified"]),
        verification_scope=str(info["verification_scope"]),
    )


def start_local_mock_tsa_server(
    *,
    mode: str = "ok",
    redirect_target: str = "http://169.254.169.254/latest/meta-data/",
) -> tuple[http.server.ThreadingHTTPServer, str, dict[str, int]]:
    """Start an ephemeral localhost RFC 3161 HTTP TSA server for offline BREAK/BUILD verification."""
    stats = {"requests": 0}

    class _TSAHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            stats["requests"] += 1
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            if mode == "redirect":
                self.send_response(302)
                self.send_header("Location", redirect_target)
                self.end_headers()
                return
            try:
                msg_hex, nonce = parse_rfc3161_timestamp_req_der(raw)
            except Exception:
                self.send_response(400)
                self.end_headers()
                return

            if mode == "reject":
                resp_der = build_mock_rfc3161_response_der(message_sha256_hex=msg_hex, pki_status=2)
            elif mode == "bad_nonce":
                resp_der = build_mock_rfc3161_response_der(
                    message_sha256_hex=msg_hex, nonce=((nonce or 1) + 999), serial_number=77
                )
            elif mode == "bad_imprint":
                flipped = ("0" if msg_hex[0] != "0" else "1") + msg_hex[1:]
                resp_der = build_mock_rfc3161_response_der(message_sha256_hex=flipped, nonce=nonce, serial_number=78)
            else:
                resp_der = build_mock_rfc3161_response_der(message_sha256_hex=msg_hex, nonce=nonce, serial_number=101)

            self.send_response(200)
            self.send_header("Content-Type", "application/timestamp-reply")
            self.send_header("Content-Length", str(len(resp_der)))
            self.end_headers()
            self.wfile.write(resp_der)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TSAHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}/tsa", stats


def run_loopback_rfc3161_demo() -> RFC3161AnchorReceipt:
    """Execute a complete CTO-07-granted loopback RFC 3161 timestamp request and verification."""
    server, tsa_url, _stats = start_local_mock_tsa_server(mode="ok")
    kernel = HardenedSupelaKernel(require_dpapi=False)
    try:
        parsed = urllib.parse.urlsplit(tsa_url)
        base_resource = f"{parsed.scheme}://{parsed.hostname}:{parsed.port}"
        target_hex = hashlib.sha256(b"supela-cto15-loopback-anchor").hexdigest()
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
                    "grant_id": "GRANT-TSA-LOOPBACK",
                    "parent_authority_id": "AUTH-TSA",
                    "issuer_id": "human:issuer",
                    "beneficiary_id": "actor:tsa_client",
                    "action": "http:POST",
                    "scheme": parsed.scheme,
                    "host": parsed.hostname,
                    "port": parsed.port,
                    "provenance": "ratified:tsa_loopback",
                    "expires_at": now_ts + 300.0,
                },
            )
        )
        return request_rfc3161_timestamp(
            kernel=kernel,
            actor_id="actor:tsa_client",
            grant_id="GRANT-TSA-LOOPBACK",
            tsa_url=tsa_url,
            target_sha256_hex=target_hex,
        )
    finally:
        server.shutdown()
        server.server_close()
        kernel.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CTO-15 RFC 3161 fail-closed TSA client CLI.")
    parser.add_argument("--loopback-demo", action="store_true", help="Run offline CTO-07-granted loopback RFC 3161 demo.")
    args = parser.parse_args(argv)
    if args.loopback_demo:
        receipt = run_loopback_rfc3161_demo()
        print(
            f"RFC3161_LOOPBACK_OK: status={receipt.pki_status} serial={receipt.serial_number} "
            f"imprint={receipt.imprint_hex[:16]}... scope={receipt.verification_scope}"
        )
        return 0
    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
