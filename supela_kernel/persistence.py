"""Tamper-evident SQLite persistence with strict Windows DPAPI protection for HardenedSupelaKernel."""

from __future__ import annotations

import base64
import binascii
import ctypes
import ctypes.wintypes as wintypes
import hmac
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

from .models import PersistenceTamperError, TraceEntry, canonical_json, sha256_hex

_CRYPTPROTECT_UI_FORBIDDEN = 0x01
_DPAPI_ENTROPY = b"SUPELA-CTO-KERNEL-HMAC-V1"


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_byte)),
    ]


def _make_blob(data: bytes) -> tuple[_DATA_BLOB, Any]:
    buf = ctypes.create_string_buffer(data, len(data))
    ptr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte))
    return _DATA_BLOB(len(data), ptr), buf


def _dpapi_functions() -> tuple[Any, Any, Any]:
    if sys.platform != "win32":
        raise PersistenceTamperError(
            f"Windows DPAPI required in strict mode but unsupported on platform {sys.platform!r}."
        )
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    blob_ptr = ctypes.POINTER(_DATA_BLOB)

    crypt32.CryptProtectData.argtypes = [
        blob_ptr,
        wintypes.LPCWSTR,
        blob_ptr,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        blob_ptr,
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL

    crypt32.CryptUnprotectData.argtypes = [
        blob_ptr,
        ctypes.POINTER(wintypes.LPWSTR),
        blob_ptr,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        blob_ptr,
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL

    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    return crypt32.CryptProtectData, crypt32.CryptUnprotectData, kernel32.LocalFree


def dpapi_protect(data: bytes, entropy: bytes = _DPAPI_ENTROPY) -> bytes:
    """Protect secret bytes via Windows DPAPI; fail closed with PersistenceTamperError on failure."""
    if not data:
        raise PersistenceTamperError("Cannot DPAPI-protect empty HMAC secret.")
    protect_fn, _, local_free = _dpapi_functions()
    in_blob, _in_buf = _make_blob(data)
    ent_blob, _ent_buf = _make_blob(entropy)
    out_blob = _DATA_BLOB()
    try:
        ok = protect_fn(
            ctypes.byref(in_blob),
            "Supela CTO Kernel HMAC",
            ctypes.byref(ent_blob) if entropy else None,
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        if not ok or not out_blob.pbData or out_blob.cbData == 0:
            err = ctypes.get_last_error()
            raise PersistenceTamperError(f"DPAPI CryptProtectData failed (win32_error={err}).")
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            local_free(ctypes.cast(out_blob.pbData, ctypes.c_void_p))


def dpapi_unprotect(protected: bytes, entropy: bytes = _DPAPI_ENTROPY) -> bytes:
    """Unprotect secret bytes via Windows DPAPI; fail closed with PersistenceTamperError on failure."""
    if not protected:
        raise PersistenceTamperError("Cannot DPAPI-unprotect empty blob.")
    _, unprotect_fn, local_free = _dpapi_functions()
    in_blob, _in_buf = _make_blob(protected)
    ent_blob, _ent_buf = _make_blob(entropy)
    out_blob = _DATA_BLOB()
    try:
        ok = unprotect_fn(
            ctypes.byref(in_blob),
            None,
            ctypes.byref(ent_blob) if entropy else None,
            None,
            None,
            _CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        if not ok or not out_blob.pbData or out_blob.cbData == 0:
            err = ctypes.get_last_error()
            raise PersistenceTamperError(f"DPAPI CryptUnprotectData failed (win32_error={err}).")
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            local_free(ctypes.cast(out_blob.pbData, ctypes.c_void_p))


class SQLiteKernelStore:
    """ACID SQLite store with WAL mode, strict DPAPI/external HMAC handling, and integrity verification."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        require_dpapi: bool = True,
        external_hmac_secret: bytes | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._require_dpapi = bool(require_dpapi)
        self._external_hmac_secret = (
            bytes(external_hmac_secret) if external_hmac_secret is not None else None
        )
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=FULL;")
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)"
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS snapshot (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    payload_json TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS history (
                    seq INTEGER PRIMARY KEY,
                    entry_json TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS trace (
                    seq INTEGER PRIMARY KEY,
                    entry_json TEXT NOT NULL,
                    trace_hash TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS consumed_decisions (decision_id TEXT PRIMARY KEY)"
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS executed_actions (
                    seq INTEGER PRIMARY KEY,
                    request_id TEXT NOT NULL
                )
                """
            )

    def close(self) -> None:
        """Close underlying SQLite connection cleanly."""
        self._conn.close()

    def save_full_state(
        self,
        *,
        epoch: int,
        suspended: bool,
        hmac_secret: bytes,
        state_hash: str,
        effective_state: dict[str, Any],
        history: list[dict[str, Any]],
        trace: list[TraceEntry],
        consumed_decisions: set[str],
        executed_actions: list[str],
    ) -> None:
        """Persist complete kernel state atomically inside a single IMMEDIATE transaction."""
        payload_json = canonical_json(effective_state)
        payload_sha = sha256_hex(payload_json)
        meta_rows: list[tuple[str, str]] = [
            ("epoch", str(epoch)),
            ("suspended", "1" if suspended else "0"),
            ("state_hash", state_hash),
            ("snapshot_sha256", payload_sha),
        ]

        if self._external_hmac_secret is not None:
            meta_rows.append(("hmac_storage_mode", "external"))
        elif self._require_dpapi:
            protected = dpapi_protect(hmac_secret)
            meta_rows.append(("hmac_storage_mode", "dpapi"))
            meta_rows.append(("dpapi_hmac_secret_b64", base64.b64encode(protected).decode("ascii")))
        else:
            meta_rows.append(("hmac_storage_mode", "plaintext_insecure"))
            meta_rows.append(("hmac_secret_hex", hmac_secret.hex()))

        cur = self._conn.cursor()
        try:
            cur.execute("BEGIN IMMEDIATE")
            cur.execute("DELETE FROM meta")
            cur.executemany("INSERT INTO meta (k, v) VALUES (?, ?)", meta_rows)

            cur.execute("DELETE FROM snapshot")
            cur.execute(
                "INSERT INTO snapshot (id, payload_json, payload_sha256) VALUES (1, ?, ?)",
                (payload_json, payload_sha),
            )

            cur.execute("DELETE FROM history")
            cur.executemany(
                "INSERT INTO history (seq, entry_json) VALUES (?, ?)",
                [(idx + 1, canonical_json(item)) for idx, item in enumerate(history)],
            )

            cur.execute("DELETE FROM trace")
            cur.executemany(
                "INSERT INTO trace (seq, entry_json, trace_hash) VALUES (?, ?, ?)",
                [
                    (
                        entry.seq,
                        canonical_json(
                            {
                                "seq": entry.seq,
                                "stage": entry.stage,
                                "event_or_request_id": entry.event_or_request_id,
                                "outcome": entry.outcome,
                                "state_hash": entry.state_hash,
                                "prev_trace_hash": entry.prev_trace_hash,
                                "trace_hash": entry.trace_hash,
                                "details": entry.details,
                            }
                        ),
                        entry.trace_hash,
                    )
                    for entry in trace
                ],
            )

            cur.execute("DELETE FROM consumed_decisions")
            cur.executemany(
                "INSERT INTO consumed_decisions (decision_id) VALUES (?)",
                [(did,) for did in sorted(consumed_decisions)],
            )

            cur.execute("DELETE FROM executed_actions")
            cur.executemany(
                "INSERT INTO executed_actions (seq, request_id) VALUES (?, ?)",
                [(idx + 1, rid) for idx, rid in enumerate(executed_actions)],
            )
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise
        finally:
            cur.close()

    def _resolve_hmac_secret_from_meta(self, meta: dict[str, str]) -> bytes:
        if self._external_hmac_secret is not None:
            if meta.get("hmac_storage_mode") != "external":
                raise PersistenceTamperError(
                    "External HMAC mode expected hmac_storage_mode='external' in persisted store."
                )
            if "hmac_secret_hex" in meta or "dpapi_hmac_secret_b64" in meta:
                raise PersistenceTamperError(
                    "Unexpected persisted HMAC material found while external_hmac_secret is active."
                )
            return self._external_hmac_secret

        mode = meta.get("hmac_storage_mode")
        if mode == "dpapi":
            if "hmac_secret_hex" in meta:
                raise PersistenceTamperError("Unexpected plaintext hmac_secret_hex alongside DPAPI mode.")
            b64_blob = meta.get("dpapi_hmac_secret_b64", "")
            if not b64_blob:
                raise PersistenceTamperError("Missing dpapi_hmac_secret_b64 in persisted meta.")
            try:
                protected = base64.b64decode(b64_blob, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise PersistenceTamperError("Corrupted base64 in dpapi_hmac_secret_b64.") from exc
            return dpapi_unprotect(protected)

        if "hmac_secret_hex" in meta:
            if self._require_dpapi:
                raise PersistenceTamperError(
                    "Plaintext hmac_secret_hex rejected in strict DPAPI mode."
                )
            try:
                return bytes.fromhex(meta["hmac_secret_hex"])
            except ValueError as exc:
                raise PersistenceTamperError("Corrupted hmac_secret_hex in meta.") from exc

        raise PersistenceTamperError("Missing or unsupported HMAC storage mode in persisted meta.")

    def load_and_verify(self) -> dict[str, Any] | None:
        """Load persisted state and verify snapshot hash, metadata consistency, DPAPI HMAC, and trace chain."""
        meta_rows = self._conn.execute("SELECT k, v FROM meta").fetchall()
        if not meta_rows:
            return None
        meta = dict(meta_rows)
        required_keys = {"epoch", "suspended", "state_hash", "snapshot_sha256"}
        if not required_keys.issubset(meta.keys()):
            raise PersistenceTamperError("Missing required metadata keys in persisted store.")

        snap_row = self._conn.execute(
            "SELECT payload_json, payload_sha256 FROM snapshot WHERE id = 1"
        ).fetchone()
        if snap_row is None:
            raise PersistenceTamperError("Snapshot row missing in persisted store.")

        payload_json, payload_sha = snap_row
        if not hmac.compare_digest(sha256_hex(payload_json), payload_sha):
            raise PersistenceTamperError("Snapshot payload SHA-256 mismatch (tampering detected).")
        if not hmac.compare_digest(payload_sha, meta["snapshot_sha256"]):
            raise PersistenceTamperError("Meta snapshot_sha256 mismatch (tampering detected).")

        effective_state = json.loads(payload_json)
        recomputed_state_hash = sha256_hex(canonical_json(effective_state))
        if not hmac.compare_digest(recomputed_state_hash, meta["state_hash"]):
            raise PersistenceTamperError("Meta state_hash does not match effective state.")

        expected_suspended = "1" if effective_state.get("suspended") else "0"
        if meta["suspended"] != expected_suspended:
            raise PersistenceTamperError("Meta suspended flag disagrees with snapshot state.")

        try:
            epoch = int(meta["epoch"])
        except ValueError as exc:
            raise PersistenceTamperError("Corrupted epoch in meta.") from exc

        hmac_secret = self._resolve_hmac_secret_from_meta(meta)

        history_rows = self._conn.execute(
            "SELECT entry_json FROM history ORDER BY seq ASC"
        ).fetchall()
        history = [json.loads(row[0]) for row in history_rows]

        trace_rows = self._conn.execute(
            "SELECT seq, entry_json, trace_hash FROM trace ORDER BY seq ASC"
        ).fetchall()
        trace: list[TraceEntry] = []
        prev_hash = "0" * 64
        for expected_seq, (seq, entry_json, row_trace_hash) in enumerate(trace_rows, start=1):
            if seq != expected_seq:
                raise PersistenceTamperError("Non-contiguous trace sequence numbers.")
            raw_entry = json.loads(entry_json)
            if raw_entry.get("seq") != expected_seq:
                raise PersistenceTamperError("Trace entry seq mismatch.")
            if raw_entry.get("prev_trace_hash") != prev_hash:
                raise PersistenceTamperError("Trace prev_trace_hash chain broken.")
            recomputed = sha256_hex(
                canonical_json(
                    {
                        "seq": raw_entry["seq"],
                        "stage": raw_entry["stage"],
                        "ref_id": raw_entry["event_or_request_id"],
                        "outcome": raw_entry["outcome"],
                        "state_hash": raw_entry["state_hash"],
                        "prev_trace_hash": raw_entry["prev_trace_hash"],
                        "details": raw_entry["details"],
                    }
                )
            )
            if not hmac.compare_digest(recomputed, row_trace_hash) or not hmac.compare_digest(
                recomputed, raw_entry.get("trace_hash", "")
            ):
                raise PersistenceTamperError("Trace hash verification failed (tampering detected).")
            entry = TraceEntry(
                seq=raw_entry["seq"],
                stage=raw_entry["stage"],
                event_or_request_id=raw_entry["event_or_request_id"],
                outcome=raw_entry["outcome"],
                state_hash=raw_entry["state_hash"],
                prev_trace_hash=raw_entry["prev_trace_hash"],
                trace_hash=raw_entry["trace_hash"],
                details=raw_entry["details"],
            )
            trace.append(entry)
            prev_hash = entry.trace_hash

        if trace and not hmac.compare_digest(trace[-1].state_hash, meta["state_hash"]):
            raise PersistenceTamperError("Latest trace state_hash disagrees with meta state_hash.")

        consumed_rows = self._conn.execute(
            "SELECT decision_id FROM consumed_decisions"
        ).fetchall()
        consumed_decisions = {row[0] for row in consumed_rows}

        executed_rows = self._conn.execute(
            "SELECT request_id FROM executed_actions ORDER BY seq ASC"
        ).fetchall()
        executed_actions = [row[0] for row in executed_rows]

        return {
            "epoch": epoch,
            "suspended": bool(effective_state.get("suspended")),
            "hmac_secret": hmac_secret,
            "effective_state": effective_state,
            "history": history,
            "trace": trace,
            "consumed_decisions": consumed_decisions,
            "executed_actions": executed_actions,
        }
