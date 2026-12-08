"""CTO-17: Frontière Unicode déterministe, squelette UTS #39, DLQ SHA-256 et pont noyau/bus."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from typing import Any
import unicodedata


class Profile(str, Enum):
    """Profils fermés de validation Unicode selon la nature de l'entrée."""

    TECHNICAL_ASCII = "technical_ascii"
    MULTILINGUAL_ID = "multilingual_id"
    MATH_EXPRESSION = "math_expression"
    FREE_TEXT_SAFE = "free_text_safe"


@dataclass(frozen=True)
class ProfileLimits:
    """Bornes déterministes associées à chaque profil."""

    max_chars: int
    max_combining_marks: int
    allow_whitespace_controls: bool


PROFILE_LIMITS: dict[Profile, ProfileLimits] = {
    Profile.TECHNICAL_ASCII: ProfileLimits(max_chars=256, max_combining_marks=0, allow_whitespace_controls=False),
    Profile.MULTILINGUAL_ID: ProfileLimits(max_chars=128, max_combining_marks=2, allow_whitespace_controls=False),
    Profile.MATH_EXPRESSION: ProfileLimits(max_chars=512, max_combining_marks=2, allow_whitespace_controls=False),
    Profile.FREE_TEXT_SAFE: ProfileLimits(max_chars=16384, max_combining_marks=2, allow_whitespace_controls=True),
}

CONFUSABLES_MAP: dict[str, str] = {
    "\u0410": "A",
    "\u0430": "a",
    "\u0412": "B",
    "\u0421": "C",
    "\u0441": "c",
    "\u0415": "E",
    "\u0435": "e",
    "\u0454": "e",
    "\u041d": "H",
    "\u0456": "i",
    "\u0406": "I",
    "\u04cf": "l",
    "\u041a": "K",
    "\u043a": "k",
    "\u041c": "M",
    "\u041e": "O",
    "\u043e": "o",
    "\u0420": "P",
    "\u0440": "p",
    "\u0422": "T",
    "\u0443": "y",
    "\u0425": "X",
    "\u0445": "x",
    "\u050c": "G",
    "\u04bd": "e",
    "\u0391": "A",
    "\u03b1": "a",
    "\u0392": "B",
    "\u0395": "E",
    "\u03b5": "e",
    "\u0396": "Z",
    "\u0397": "H",
    "\u0399": "I",
    "\u03b9": "i",
    "\u039a": "K",
    "\u03ba": "k",
    "\u039c": "M",
    "\u039d": "N",
    "\u03bd": "v",
    "\u039f": "O",
    "\u03bf": "o",
    "\u03a1": "P",
    "\u03c1": "p",
    "\u03a4": "T",
    "\u03c4": "t",
    "\u03a7": "X",
    "\u03c7": "x",
    "\u0585": "o",
    "\u0581": "g",
    "\u13c0": "G",
    "\u0261": "g",
    "\u0262": "G",
    "\u026a": "I",
    "\u1d0f": "O",
    "\u217c": "l",
    "\u2170": "i",
}

CONFUSABLES_SHA256: str = hashlib.sha256(
    json.dumps(CONFUSABLES_MAP, sort_keys=True, ensure_ascii=True).encode("utf-8")
).hexdigest()

_SCRIPT_PREFIXES: tuple[tuple[str, str], ...] = (
    ("LATIN ", "LATIN"),
    ("CYRILLIC ", "CYRILLIC"),
    ("GREEK ", "GREEK"),
    ("ARMENIAN ", "ARMENIAN"),
    ("CHEROKEE ", "CHEROKEE"),
    ("ARABIC ", "ARABIC"),
    ("HEBREW ", "HEBREW"),
    ("HANGUL ", "CJK"),
    ("HIRAGANA ", "CJK"),
    ("KATAKANA ", "CJK"),
    ("CJK ", "CJK"),
)

FORBIDDEN_ALWAYS = {"Cf", "Cs", "Co", "Cn"}
ASCII_WHITELIST_RE = re.compile(r"^[A-Za-z0-9._/-]+$")
KERNEL_ID_RE = re.compile(r"^[A-Za-z0-9._:/-]+$")
MULTILINGUAL_PUNCT_ALLOWED = {"-", "_", "."}
SCRIPT_TAG_PATTERNS: tuple[re.Pattern[str], ...] = (re.compile(r"<\s*/?\s*script[^>]*>", re.IGNORECASE),)

KERNEL_ID_PAYLOAD_KEYS = frozenset(
    {
        "principal_id",
        "source_id",
        "proof_id",
        "authority_id",
        "permission_id",
        "actor_id",
        "issuer_id",
        "verifier_id",
        "action",
        "resource",
        "proposition_id",
        "relation_id",
        "grant_id",
        "beneficiary_id",
        "domain",
        "rule_id",
        "ai_id",
        "key_fingerprint",
        "parent_authority_id",
        "attested_by",
        "provider_id",
        "model_family",
        "target",
    }
)


def detect_script(ch: str) -> str:
    """Identifie de façon déterministe le script Unicode d'un point de code."""
    cat = unicodedata.category(ch)
    if cat in {"Mn", "Mc", "Me"}:
        return "INHERITED"
    if cat in {"Nd", "Zs", "Po", "Pd", "Pc", "Ps", "Pe", "Pi", "Pf", "Sc", "Sm", "Sk"}:
        return "COMMON"
    cp = ord(ch)
    if 0x4E00 <= cp <= 0x9FFF or 0x3400 <= cp <= 0x4DBF:
        return "CJK"
    name = unicodedata.name(ch, "")
    for prefix, script in _SCRIPT_PREFIXES:
        if name.startswith(prefix):
            return script
    return "OTHER"


def detect_scripts(text: str) -> set[str]:
    """Retourne l'ensemble des scripts alphabétiques distincts (hors COMMON/INHERITED)."""
    scripts: set[str] = set()
    for ch in text:
        script = detect_script(ch)
        if script not in {"COMMON", "INHERITED"}:
            scripts.add(script)
    return scripts


def compute_skeleton(text: str) -> str:
    """Calcule la clé squelette canonique déterministe et idempotente."""
    decomposed = unicodedata.normalize("NFD", text)
    mapped = "".join(CONFUSABLES_MAP.get(ch, ch) for ch in decomposed)
    compat = unicodedata.normalize("NFKC", mapped)
    folded = compat.casefold()
    return unicodedata.normalize("NFD", folded)


class FixedPointLimitError(ValueError):
    """Levée lorsque l'assainissement itératif dépasse le nombre maximal de passes."""


@dataclass(frozen=True)
class GuardDecision:
    """Décision immuable produite par UnicodeGuardEngine."""

    status: str  # ALLOW | REJECT | QUARANTINE
    profile: str
    reason_codes: tuple[str, ...]
    canonical_value: str | None
    skeleton_key: str | None
    raw_sha256: str
    raw_bytes_len: int
    char_len: int
    unicode_version: str
    confusables_sha256: str
    idempotent_verified: bool


def sanitize_fixed_point(
    text: str,
    patterns: tuple[re.Pattern[str], ...],
    max_iter: int = 16,
) -> tuple[str, int]:
    """Applique une suppression de motifs jusqu'au point fixe (anti-réinjection imbriquée)."""
    current = text
    for iteration in range(1, max_iter + 1):
        nxt = current
        for pattern in patterns:
            nxt = pattern.sub("", nxt)
        if nxt == current:
            return current, iteration
        current = nxt
    raise FixedPointLimitError(f"Point fixe non atteint après {max_iter} itérations")


def _max_consecutive_mn(text: str) -> int:
    best = 0
    cur = 0
    for ch in text:
        if unicodedata.category(ch) == "Mn":
            cur += 1
            if cur > best:
                best = cur
        else:
            cur = 0
    return best


class UnicodeGuardEngine:
    """Moteur déterministe de filtrage et canonisation Unicode fail-closed."""

    def evaluate(
        self,
        raw: str | bytes,
        profile: Profile | str,
        quarantine_on_reject: bool = False,
        max_bytes: int = 65536,
    ) -> GuardDecision:
        """Évalue une chaîne ou une séquence d'octets selon un profil fermé."""
        prof = Profile(profile)
        limits = PROFILE_LIMITS[prof]
        reject_status = "QUARANTINE" if quarantine_on_reject else "REJECT"

        if isinstance(raw, bytes):
            raw_bytes = raw
            raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
            if len(raw_bytes) > max_bytes:
                return self._reject(reject_status, prof, ("MAX_BYTES_EXCEEDED",), raw_sha256, len(raw_bytes), 0)
            try:
                text = raw_bytes.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                return self._reject(reject_status, prof, ("INVALID_UTF8_STRICT",), raw_sha256, len(raw_bytes), 0)
        else:
            text = raw
            try:
                raw_bytes = text.encode("utf-8", errors="strict")
            except UnicodeEncodeError:
                raw_sha256 = hashlib.sha256(repr(text).encode("ascii", errors="replace")).hexdigest()
                return self._reject(reject_status, prof, ("INVALID_UNICODE_SURROGATE",), raw_sha256, 0, len(text))
            raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
            if len(raw_bytes) > max_bytes:
                return self._reject(reject_status, prof, ("MAX_BYTES_EXCEEDED",), raw_sha256, len(raw_bytes), len(text))

        if not text:
            return self._reject(reject_status, prof, ("EMPTY_INPUT",), raw_sha256, len(raw_bytes), 0)
        if len(text) > limits.max_chars:
            return self._reject(reject_status, prof, ("MAX_CHARS_EXCEEDED",), raw_sha256, len(raw_bytes), len(text))

        reasons = self._collect_category_errors(text, limits.allow_whitespace_controls)
        if _max_consecutive_mn(text) > limits.max_combining_marks:
            reasons.append("EXCESSIVE_COMBINING_MARKS")

        canonical, profile_reasons = self._apply_profile_rules(text, prof)
        reasons.extend(profile_reasons)
        if reasons:
            uniq = tuple(dict.fromkeys(reasons))
            return self._reject(reject_status, prof, uniq, raw_sha256, len(raw_bytes), len(text))

        assert canonical is not None
        skel = compute_skeleton(canonical)
        if not self._recheck_idempotence(canonical, skel, prof):
            return self._reject(reject_status, prof, ("IDEMPOTENCY_CHECK_FAILED",), raw_sha256, len(raw_bytes), len(text))

        return GuardDecision(
            status="ALLOW",
            profile=prof.value,
            reason_codes=("OK",),
            canonical_value=canonical,
            skeleton_key=skel,
            raw_sha256=raw_sha256,
            raw_bytes_len=len(raw_bytes),
            char_len=len(text),
            unicode_version=unicodedata.unidata_version,
            confusables_sha256=CONFUSABLES_SHA256,
            idempotent_verified=True,
        )

    def _collect_category_errors(self, text: str, allow_ws_controls: bool) -> list[str]:
        reasons: list[str] = []
        for ch in text:
            cat = unicodedata.category(ch)
            if cat in FORBIDDEN_ALWAYS:
                reasons.append(f"FORBIDDEN_CATEGORY_{cat}")
            elif cat == "Cc" and not (allow_ws_controls and ch in {"\n", "\r", "\t"}):
                reasons.append("FORBIDDEN_CATEGORY_Cc")
        return reasons

    def _apply_profile_rules(self, text: str, prof: Profile) -> tuple[str | None, list[str]]:
        reasons: list[str] = []
        if prof == Profile.TECHNICAL_ASCII:
            if any(unicodedata.category(ch) == "No" for ch in text):
                reasons.append("COMPAT_NUMERIC_NO_FORBIDDEN")
            if not ASCII_WHITELIST_RE.match(text):
                reasons.append("OUTSIDE_ASCII_WHITELIST")
            if ".." in text:
                reasons.append("PATH_TRAVERSAL_DOTDOT")
            return (None if reasons else text), reasons

        if prof == Profile.MULTILINGUAL_ID:
            if any(unicodedata.category(ch) == "No" for ch in text):
                reasons.append("COMPAT_NUMERIC_NO_FORBIDDEN")
            if any(unicodedata.decomposition(ch).startswith("<") for ch in text):
                reasons.append("COMPATIBILITY_DECOMPOSITION_FORBIDDEN")
            for ch in text:
                cat = unicodedata.category(ch)
                if not (cat.startswith("L") or cat in {"Nd", "Mn"} or ch in MULTILINGUAL_PUNCT_ALLOWED):
                    reasons.append("DISALLOWED_CHAR_IN_MULTILINGUAL_ID")
                    break
            scripts = detect_scripts(text)
            if not scripts:
                reasons.append("NO_ALPHABETIC_SCRIPT")
            elif "OTHER" in scripts:
                reasons.append("UNSUPPORTED_SCRIPT_OTHER")
            elif len(scripts) > 1:
                reasons.append("MIXED_SCRIPTS_DETECTED")
            return (None if reasons else unicodedata.normalize("NFC", text)), reasons

        if prof == Profile.MATH_EXPRESSION:
            if any(unicodedata.category(ch) == "No" for ch in text):
                reasons.append("AMBIGUOUS_MATH_COMPAT_NO")
            for ch in text:
                cat = unicodedata.category(ch)
                if not (cat.startswith("L") or cat in {"Nd", "Sm", "Zs"} or ch in set("+-*/=^()[]{}.,_<>!")):
                    reasons.append("DISALLOWED_MATH_CHAR")
                    break
            return (None if reasons else text), reasons

        return unicodedata.normalize("NFC", text), []

    def _recheck_idempotence(self, canonical: str, skel: str, prof: Profile) -> bool:
        if compute_skeleton(skel) != skel:
            return False
        second_canonical, second_reasons = self._apply_profile_rules(canonical, prof)
        return not second_reasons and second_canonical == canonical

    @staticmethod
    def _reject(
        status: str,
        prof: Profile,
        reasons: tuple[str, ...],
        raw_sha256: str,
        raw_bytes_len: int,
        char_len: int,
    ) -> GuardDecision:
        return GuardDecision(
            status=status,
            profile=prof.value,
            reason_codes=reasons,
            canonical_value=None,
            skeleton_key=None,
            raw_sha256=raw_sha256,
            raw_bytes_len=raw_bytes_len,
            char_len=char_len,
            unicode_version=unicodedata.unidata_version,
            confusables_sha256=CONFUSABLES_SHA256,
            idempotent_verified=False,
        )


@dataclass(frozen=True)
class IngestResult:
    """Résultat déterministe d'une tentative d'ingestion en base."""

    outcome: str  # INSERTED | DUPLICATE_SKELETON | QUARANTINED
    decision: GuardDecision
    entity_id: int | None
    quarantine_seq: int | None


class CanonicalEntityStore:
    """Base SQLite à contrainte UNIQUE sur le squelette canonique et DLQ chaînée SHA-256."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        self.engine = UnicodeGuardEngine()
        self.conn = sqlite3.connect(self.db_path)
        if self.db_path != ":memory:":
            self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS entities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                profile TEXT NOT NULL,
                display_value TEXT NOT NULL,
                canonical_skeleton TEXT NOT NULL UNIQUE,
                raw_sha256 TEXT NOT NULL,
                created_utc TEXT NOT NULL
            )
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS quarantine_dlq (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                profile TEXT NOT NULL,
                raw_sha256 TEXT NOT NULL,
                reason_codes_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL,
                created_utc TEXT NOT NULL
            )
            """
        )
        self.conn.commit()

    def close(self) -> None:
        """Ferme la connexion SQLite."""
        self.conn.close()

    def ingest(self, raw: str | bytes, profile: Profile | str = Profile.MULTILINGUAL_ID) -> IngestResult:
        """Valide l'entrée puis l'insère de façon canonique ou la consigne en quarantaine."""
        decision = self.engine.evaluate(raw, profile, quarantine_on_reject=True)
        now = datetime.now(timezone.utc).isoformat()
        if decision.status != "ALLOW":
            seq = self._append_quarantine(decision.profile, decision.raw_sha256, list(decision.reason_codes), now)
            return IngestResult(outcome="QUARANTINED", decision=decision, entity_id=None, quarantine_seq=seq)

        assert decision.canonical_value is not None
        assert decision.skeleton_key is not None
        try:
            cur = self.conn.execute(
                """
                INSERT INTO entities (profile, display_value, canonical_skeleton, raw_sha256, created_utc)
                VALUES (?, ?, ?, ?, ?)
                """,
                (decision.profile, decision.canonical_value, decision.skeleton_key, decision.raw_sha256, now),
            )
            self.conn.commit()
            return IngestResult(outcome="INSERTED", decision=decision, entity_id=cur.lastrowid, quarantine_seq=None)
        except sqlite3.IntegrityError:
            seq = self._append_quarantine(decision.profile, decision.raw_sha256, ["DUPLICATE_CANONICAL_SKELETON"], now)
            return IngestResult(outcome="DUPLICATE_SKELETON", decision=decision, entity_id=None, quarantine_seq=seq)

    def record_quarantine(self, profile: str, raw_sha256: str, reason_codes: list[str]) -> int:
        """Consigne publiquement un rejet dans la file de quarantaine chaînée SHA-256."""
        return self._append_quarantine(profile, raw_sha256, reason_codes, datetime.now(timezone.utc).isoformat())

    def register_canonical_key(
        self,
        profile: str,
        display_value: str,
        canonical_skeleton: str,
        raw_sha256: str,
    ) -> tuple[bool, int | None]:
        """Enregistre une clé canonique unique ; consigne en quarantaine en cas de doublon."""
        now = datetime.now(timezone.utc).isoformat()
        try:
            self.conn.execute(
                """
                INSERT INTO entities (profile, display_value, canonical_skeleton, raw_sha256, created_utc)
                VALUES (?, ?, ?, ?, ?)
                """,
                (profile, display_value, canonical_skeleton, raw_sha256, now),
            )
            self.conn.commit()
            return True, None
        except sqlite3.IntegrityError:
            seq = self._append_quarantine(profile, raw_sha256, ["DUPLICATE_CANONICAL_SKELETON"], now)
            return False, seq

    def _append_quarantine(self, profile: str, raw_sha256: str, reason_codes: list[str], now: str) -> int:
        row = self.conn.execute("SELECT entry_hash FROM quarantine_dlq ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = row[0] if row else "0" * 64
        reasons_json = json.dumps(reason_codes, ensure_ascii=True)
        payload = f"{prev_hash}|{profile}|{raw_sha256}|{reasons_json}|{now}"
        entry_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        cur = self.conn.execute(
            """
            INSERT INTO quarantine_dlq (profile, raw_sha256, reason_codes_json, prev_hash, entry_hash, created_utc)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (profile, raw_sha256, reasons_json, prev_hash, entry_hash, now),
        )
        self.conn.commit()
        assert cur.lastrowid is not None
        return int(cur.lastrowid)

    def verify_quarantine_chain(self) -> bool:
        """Vérifie l'intégrité cryptographique de toute la file de quarantaine."""
        rows = self.conn.execute(
            "SELECT seq, profile, raw_sha256, reason_codes_json, prev_hash, entry_hash, created_utc "
            "FROM quarantine_dlq ORDER BY seq ASC"
        ).fetchall()
        expected_prev = "0" * 64
        for _, profile, raw_sha256, reasons_json, prev_hash, entry_hash, created_utc in rows:
            if prev_hash != expected_prev:
                return False
            payload = f"{prev_hash}|{profile}|{raw_sha256}|{reasons_json}|{created_utc}"
            if entry_hash != hashlib.sha256(payload.encode("utf-8")).hexdigest():
                return False
            expected_prev = entry_hash
        return True

    def counts(self) -> dict[str, int]:
        """Retourne les comptages actuels des tables entities et quarantine_dlq."""
        entities_count = self.conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0]
        dlq_count = self.conn.execute("SELECT COUNT(*) FROM quarantine_dlq").fetchone()[0]
        return {"entities": int(entities_count), "quarantine_dlq": int(dlq_count)}


class UnicodeBoundaryError(PermissionError):
    """Levée en mode fail-closed lorsqu'une entrée viole la frontière Unicode avant le noyau."""

    def __init__(
        self,
        message: str,
        *,
        field_name: str,
        decision: GuardDecision,
        quarantine_seq: int | None = None,
    ) -> None:
        super().__init__(message)
        self.field_name = field_name
        self.decision = decision
        self.quarantine_seq = quarantine_seq


def _build_reject_decision(profile_name: str, raw: str, reasons: tuple[str, ...]) -> GuardDecision:
    raw_bytes = raw.encode("utf-8", errors="replace")
    return GuardDecision(
        status="QUARANTINE",
        profile=profile_name,
        reason_codes=reasons,
        canonical_value=None,
        skeleton_key=None,
        raw_sha256=hashlib.sha256(raw_bytes).hexdigest(),
        raw_bytes_len=len(raw_bytes),
        char_len=len(raw),
        unicode_version=unicodedata.unidata_version,
        confusables_sha256=CONFUSABLES_SHA256,
        idempotent_verified=False,
    )


class _BaseKernelUnicodeValidator:
    def __init__(self, store: CanonicalEntityStore | None = None) -> None:
        self.engine = UnicodeGuardEngine()
        self.store = store if store is not None else CanonicalEntityStore(":memory:")

    def validate_kernel_id(self, value: str, field_name: str) -> str:
        """Valide un identifiant technique noyau (ASCII strict avec ':', sans '..' ni Cf/No)."""
        if not isinstance(value, str):
            dec = _build_reject_decision("kernel_id", str(value), ("NON_STRING_INPUT",))
            seq = self.store.record_quarantine("kernel_id", dec.raw_sha256, list(dec.reason_codes))
            raise UnicodeBoundaryError(f"Champ {field_name} non-chaîne rejeté.", field_name=field_name, decision=dec, quarantine_seq=seq)
        try:
            raw_bytes = value.encode("utf-8", errors="strict")
        except UnicodeEncodeError:
            dec = _build_reject_decision("kernel_id", value, ("INVALID_UNICODE_SURROGATE",))
            seq = self.store.record_quarantine("kernel_id", dec.raw_sha256, list(dec.reason_codes))
            raise UnicodeBoundaryError(f"Champ {field_name} UTF-8 invalide.", field_name=field_name, decision=dec, quarantine_seq=seq)

        reasons: list[str] = []
        if not value:
            reasons.append("EMPTY_INPUT")
        if len(value) > 256:
            reasons.append("MAX_CHARS_EXCEEDED")
        for ch in value:
            cat = unicodedata.category(ch)
            if cat in FORBIDDEN_ALWAYS or cat == "Cc":
                reasons.append(f"FORBIDDEN_CATEGORY_{cat}")
            elif cat == "No":
                reasons.append("COMPAT_NUMERIC_NO_FORBIDDEN")
        if value and not KERNEL_ID_RE.match(value):
            reasons.append("OUTSIDE_KERNEL_ASCII_WHITELIST")
        if ".." in value:
            reasons.append("PATH_TRAVERSAL_DOTDOT")

        if reasons:
            uniq = tuple(dict.fromkeys(reasons))
            dec = GuardDecision(
                status="QUARANTINE",
                profile="kernel_id",
                reason_codes=uniq,
                canonical_value=None,
                skeleton_key=None,
                raw_sha256=hashlib.sha256(raw_bytes).hexdigest(),
                raw_bytes_len=len(raw_bytes),
                char_len=len(value),
                unicode_version=unicodedata.unidata_version,
                confusables_sha256=CONFUSABLES_SHA256,
                idempotent_verified=False,
            )
            seq = self.store.record_quarantine("kernel_id", dec.raw_sha256, list(uniq))
            raise UnicodeBoundaryError(f"Champ {field_name} rejeté: {','.join(uniq)}", field_name=field_name, decision=dec, quarantine_seq=seq)
        return value

    def validate_kernel_text(self, value: str, field_name: str) -> str:
        """Valide un champ textuel noyau via FREE_TEXT_SAFE (NFC, zéro Cf/Trojan Source/Zalgo)."""
        if not isinstance(value, str):
            dec = _build_reject_decision(Profile.FREE_TEXT_SAFE.value, str(value), ("NON_STRING_INPUT",))
            seq = self.store.record_quarantine(Profile.FREE_TEXT_SAFE.value, dec.raw_sha256, list(dec.reason_codes))
            raise UnicodeBoundaryError(f"Champ {field_name} non-chaîne rejeté.", field_name=field_name, decision=dec, quarantine_seq=seq)

        dec = self.engine.evaluate(value, Profile.FREE_TEXT_SAFE, quarantine_on_reject=True)
        if dec.status != "ALLOW" or dec.canonical_value is None:
            seq = self.store.record_quarantine(dec.profile, dec.raw_sha256, list(dec.reason_codes))
            raise UnicodeBoundaryError(
                f"Champ texte {field_name} rejeté: {','.join(dec.reason_codes)}",
                field_name=field_name,
                decision=dec,
                quarantine_seq=seq,
            )
        return dec.canonical_value


class UnicodeGuardedSupelaKernel(_BaseKernelUnicodeValidator):
    """Enveloppe fail-closed protégeant HardenedSupelaKernel contre les vecteurs Unicode."""

    def __init__(self, kernel: Any, store: CanonicalEntityStore | None = None) -> None:
        super().__init__(store=store)
        self.kernel = kernel

    def apply_event(self, event: Any) -> Any:
        """Valide l'événement et ses champs Unicode avant toute mutation d'état du noyau."""
        clean_event_id = self.validate_kernel_id(event.event_id, "event_id")
        clean_payload: dict[str, Any] = {}
        for key, val in event.payload.items():
            if val is None or not isinstance(val, str):
                clean_payload[key] = val
            elif key in KERNEL_ID_PAYLOAD_KEYS:
                clean_payload[key] = self.validate_kernel_id(val, f"payload.{key}")
            else:
                clean_payload[key] = self.validate_kernel_text(val, f"payload.{key}")

        kind_val = event.kind.value if hasattr(event.kind, "value") else str(event.kind)
        if kind_val == "REGISTER_PRINCIPAL" and isinstance(clean_payload.get("principal_id"), str):
            self._enforce_unique("REGISTER_PRINCIPAL", clean_payload["principal_id"], "payload.principal_id")
        elif kind_val == "REGISTER_SOURCE" and isinstance(clean_payload.get("source_id"), str):
            self._enforce_unique("REGISTER_SOURCE", clean_payload["source_id"], "payload.source_id")

        clean_event = type(event)(event_id=clean_event_id, kind=event.kind, payload=clean_payload)
        return self.kernel.apply_event(clean_event)

    def _enforce_unique(self, namespace: str, ident: str, field_name: str) -> None:
        canonical_key = f"{namespace}:{compute_skeleton(ident)}"
        raw_sha256 = hashlib.sha256(ident.encode("utf-8")).hexdigest()
        inserted, seq = self.store.register_canonical_key(namespace, ident, canonical_key, raw_sha256)
        if not inserted:
            dec = _build_reject_decision(namespace, ident, ("DUPLICATE_CANONICAL_SKELETON",))
            raise UnicodeBoundaryError(
                f"Collision de squelette canonique pour {field_name}.",
                field_name=field_name,
                decision=dec,
                quarantine_seq=seq,
            )

    def _validate_request(self, request: Any) -> None:
        for attr in (
            "request_id",
            "actor_id",
            "action",
            "resource",
            "proof_id",
            "authority_id",
            "permission_id",
            "proposition_id",
            "relation_id",
        ):
            val = getattr(request, attr, None)
            if val is not None:
                self.validate_kernel_id(val, f"request.{attr}")

    def evaluate_gate(self, request: Any) -> Any:
        """Valide ActionRequest à la frontière Unicode puis délègue à kernel.evaluate_gate."""
        self._validate_request(request)
        return self.kernel.evaluate_gate(request)

    def execute_action(self, request: Any, decision: Any) -> Any:
        """Re-valide ActionRequest avant d'exécuter l'action sur le noyau."""
        self._validate_request(request)
        return self.kernel.execute_action(request, decision)

    def authorize_capability_call(
        self,
        *,
        actor_id: str,
        domain: str,
        action: str,
        target: str,
        argv: Sequence[str] | None = None,
        grant_id: str | None = None,
    ) -> Any:
        """Filtre les attaques Unicode (Cf/No/flags homoglyphes) avant authorize_capability_call."""
        clean_actor = self.validate_kernel_id(actor_id, "actor_id")
        clean_domain = self.validate_kernel_id(domain, "domain")
        clean_action = self.validate_kernel_id(action, "action")
        clean_grant = self.validate_kernel_id(grant_id, "grant_id") if grant_id is not None else None

        clean_target = self.validate_kernel_text(target, "target")
        target_reasons: list[str] = []
        if any(unicodedata.category(ch) == "No" for ch in clean_target):
            target_reasons.append("COMPAT_NUMERIC_NO_FORBIDDEN")
        if len(detect_scripts(clean_target)) > 1:
            target_reasons.append("MIXED_SCRIPTS_DETECTED")
        if target_reasons:
            dec = _build_reject_decision("capability_target", clean_target, tuple(target_reasons))
            seq = self.store.record_quarantine("capability_target", dec.raw_sha256, target_reasons)
            raise UnicodeBoundaryError(f"Cible capability rejetée: {','.join(target_reasons)}", field_name="target", decision=dec, quarantine_seq=seq)

        clean_argv: list[str] | None = None
        if argv is not None:
            clean_argv = []
            for idx, arg in enumerate(argv):
                field = f"argv[{idx}]"
                clean_arg = self.validate_kernel_text(arg, field)
                arg_reasons: list[str] = []
                if any(unicodedata.category(ch) == "No" for ch in clean_arg):
                    arg_reasons.append("COMPAT_NUMERIC_NO_FORBIDDEN")
                if clean_arg.startswith("-") and not clean_arg.isascii():
                    arg_reasons.append("NON_ASCII_FLAG_FORBIDDEN")
                if arg_reasons:
                    dec = _build_reject_decision("capability_argv", clean_arg, tuple(arg_reasons))
                    seq = self.store.record_quarantine("capability_argv", dec.raw_sha256, arg_reasons)
                    raise UnicodeBoundaryError(f"Argument {field} rejeté: {','.join(arg_reasons)}", field_name=field, decision=dec, quarantine_seq=seq)
                clean_argv.append(clean_arg)

        return self.kernel.authorize_capability_call(
            actor_id=clean_actor,
            domain=clean_domain,
            action=clean_action,
            target=clean_target,
            argv=clean_argv,
            grant_id=clean_grant,
        )


class UnicodeGuardedAdversarialBus(_BaseKernelUnicodeValidator):
    """Enveloppe fail-closed protégeant AdversarialEvidenceBus (CTO-10)."""

    def __init__(self, bus: Any, store: CanonicalEntityStore | None = None) -> None:
        super().__init__(store=store)
        self.bus = bus

    def publish_claim(
        self,
        *,
        msg_id: str,
        mandate_id: str,
        principal_id: str,
        summary_claim: str,
        evidence: Sequence[Any],
    ) -> Any:
        """Valide claim, identifiants et preuves avant publication sur le bus adversarial."""
        clean_msg = self.validate_kernel_id(msg_id, "msg_id")
        clean_mandate = self.validate_kernel_id(mandate_id, "mandate_id")
        clean_principal = self.validate_kernel_id(principal_id, "principal_id")
        clean_claim = self.validate_kernel_text(summary_claim, "summary_claim")

        try:
            stripped, _ = sanitize_fixed_point(clean_claim, SCRIPT_TAG_PATTERNS, max_iter=16)
        except FixedPointLimitError:
            dec = _build_reject_decision("adversarial_claim", clean_claim, ("FIXED_POINT_LIMIT_EXCEEDED",))
            seq = self.store.record_quarantine("adversarial_claim", dec.raw_sha256, list(dec.reason_codes))
            raise UnicodeBoundaryError("summary_claim dépasse la borne du point fixe.", field_name="summary_claim", decision=dec, quarantine_seq=seq)

        if stripped != clean_claim:
            dec = _build_reject_decision("adversarial_claim", clean_claim, ("NESTED_SCRIPT_INJECTION_FORBIDDEN",))
            seq = self.store.record_quarantine("adversarial_claim", dec.raw_sha256, list(dec.reason_codes))
            raise UnicodeBoundaryError("Balise <script> détectée au point fixe.", field_name="summary_claim", decision=dec, quarantine_seq=seq)

        for idx, ev in enumerate(evidence):
            self.validate_kernel_text(ev.command, f"evidence[{idx}].command")
            self.validate_kernel_text(ev.raw_output_ref, f"evidence[{idx}].raw_output_ref")

        return self.bus.publish_claim(
            msg_id=clean_msg,
            mandate_id=clean_mandate,
            principal_id=clean_principal,
            summary_claim=clean_claim,
            evidence=evidence,
        )


def scan_text_lines(text: str, profile: Profile | str = Profile.FREE_TEXT_SAFE) -> list[dict[str, Any]]:
    """Scanne chaque ligne sans fuiter de texte brut dangereux dans le rapport."""
    engine = UnicodeGuardEngine()
    findings: list[dict[str, Any]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not line:
            continue
        decision = engine.evaluate(line, profile, quarantine_on_reject=False)
        if decision.status != "ALLOW":
            findings.append(
                {
                    "line": line_no,
                    "status": decision.status,
                    "reason_codes": list(decision.reason_codes),
                    "line_sha256": hashlib.sha256(line.encode("utf-8")).hexdigest(),
                    "char_len": decision.char_len,
                }
            )
    return findings
