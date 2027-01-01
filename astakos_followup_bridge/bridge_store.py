"""SQLite WAL durable store for Astakos Follow-up Bridge (Milestone M1)."""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import random
import re
import sqlite3
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from uuid import uuid4
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .authz_bridge import (
    APPLICABLE_CHANNELS,
    BRIDGE_VISIBILITIES,
    AstakosReadOnlyClient,
    BridgeAccessContext,
    CandidateReadScope,
    _norm_channel,
    _norm_fact_channel,
    can_access_followup,
    can_bind_fact,
    can_link_fact,
    normalize_visibility,
)
from .secrets import (
    contains_secret,
    payload_contains_secret,
    redact_secrets,
    validate_transport_message_id,
)
from .structured_rules import validate_condition_rules

SCHEMA_VERSION = 6
LIFETIME_MAX_SENDS = 10
_LIFETIME_MAX_LINEAGE_NODES = 64
_LIFETIME_MAX_LINEAGE_STEPS = 256


@dataclass(frozen=True)
class LifetimeDeliveryAccount:
    """Unified lifetime delivery accounting snapshot across all related episode generations."""

    committed_sends: int
    reserved_attempts: int
    total_used: int
    lineage_complete: bool
    exhausted: bool
    followup_ids: Tuple[str, ...] = ()

OPEN_STATUSES = frozenset(
    {"proposed", "active", "blocked", "needs_recheck", "needs_rebind_review", "uncertain_sent"}
)
TERMINAL_STATUSES = frozenset({"completed", "cancelled", "expired"})
ALL_STATUSES = OPEN_STATUSES | TERMINAL_STATUSES

TRIGGER_KINDS = frozenset(
    {"deadline_no_reply", "waiting_external", "dependency_gate", "scheduled_recheck"}
)
LINK_ROLES = frozenset(
    {"primary", "previous_version", "merged_source", "split_candidate", "dependency"}
)
DELIVERY_ATTEMPT_STATUSES = frozenset({"claimed", "sent", "refused", "failed", "uncertain"})
EVIDENCE_KINDS = frozenset({"late_confirmed_receipt", "late_error_report", "late_timeout_report"})


def _is_race_induced_needs_recheck_tx(conn: sqlite3.Connection, followup_id: str) -> bool:
    """True only when the latest needs_recheck transition was a reconciler REBOUND_UPDATE/REBOUND_MERGE."""
    ev = conn.execute(
        """SELECT event_type, actor, old_status FROM followup_events
           WHERE followup_id = ? AND new_status = 'needs_recheck'
           ORDER BY id DESC LIMIT 1""",
        (followup_id,),
    ).fetchone()
    return bool(
        ev is not None
        and ev["actor"] == "reconciler"
        and ev["event_type"] in {"REBOUND_UPDATE", "REBOUND_MERGE"}
        and ev["old_status"] == "active"
    )


def successful_attempt_started_at(conn, followup, recipient):
    """Return the claim time of the exact finalized send, never of an uncertain attempt."""
    rows = conn.execute(
        """SELECT created_at_utc FROM delivery_attempts
           WHERE followup_id=? AND status='sent' AND bound_fact_id=?
             AND bound_revision=? AND message_id=? AND finished_at_utc=?
             AND target_channel=? AND target_recipient=? LIMIT 2""",
        (followup["id"], followup["last_sent_fact_id"], followup["last_sent_revision"],
         followup["last_sent_msg_id"], followup["last_sent_at_utc"],
         followup["delivery_channel"], recipient),
    ).fetchall()
    return rows[0][0] if len(rows) == 1 else None


class TimezoneDatabaseUnavailableError(ValueError):
    """Raised when non-UTC timezone validation is requested without an available tzdb."""


class LocalTimeRequiresOffsetError(ValueError):
    """The wall time is repeated or skipped and needs an explicit offset."""


def _tzdb_available() -> bool:
    try:
        ZoneInfo("UTC")
        return True
    except ZoneInfoNotFoundError:
        return False


def validate_timezone(tz_name: str) -> str:
    """Validate an IANA timezone name strictly against tzdb (fail closed if tzdb is missing)."""
    if not isinstance(tz_name, str):
        raise ValueError("timezone must be a string")
    clean = tz_name.strip()
    if not clean:
        raise ValueError("timezone must be non-empty")
    if clean == "UTC":
        return clean
    if _tzdb_available():
        try:
            return ZoneInfo(clean).key
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError(f"Unknown IANA timezone: {clean!r}") from exc
    raise TimezoneDatabaseUnavailableError(
        f"Timezone database unavailable; cannot validate non-UTC timezone: {clean!r}"
    )


def utc_now(now: Optional[datetime] = None) -> str:
    """Return canonical UTC ISO-8601 timestamp string."""
    dt = now or datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def normalize_utc_iso(value: str, *, tz_name: str = "UTC") -> str:
    """Parse an ISO-8601 timestamp and normalize it to UTC ISO-8601."""
    raw = str(value or "").strip()
    if not raw:
        raise ValueError("Timestamp must be non-empty")
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).isoformat()
    key = validate_timezone(tz_name)
    zone = timezone.utc if key == "UTC" else ZoneInfo(key)
    possible = (dt.replace(tzinfo=zone, fold=fold).astimezone(timezone.utc) for fold in (0, 1))
    valid = {utc for utc in possible if utc.astimezone(zone).replace(tzinfo=None) == dt}
    if len(valid) != 1:
        raise LocalTimeRequiresOffsetError("Local time is skipped or repeated; include an explicit UTC offset")
    return valid.pop().isoformat()


def schedule_after_hard_deadline(next_eval: str, deadline: Optional[str],
                                 trigger_kind: str, condition: Mapping[str, Any]) -> bool:
    """Reject an evaluation that the hard-expiry gate would immediately expire."""
    return bool(deadline and datetime.fromisoformat(next_eval) >= datetime.fromisoformat(deadline)
                and not (trigger_kind == "deadline_no_reply"
                         and condition.get("send_on_deadline_passed") is True))


def content_sha256(content: str) -> str:
    return hashlib.sha256((content or "").encode("utf-8")).hexdigest()


def compute_dedup_key(
    root_fact_id: str,
    trigger_kind: str,
    *,
    bound_slot_key: str = "",
    window_key: str = "",
) -> str:
    """Build a deterministic deduplication key for an open commitment."""
    parts = [
        str(root_fact_id or "").strip(),
        str(trigger_kind or "").strip(),
        str(bound_slot_key or "").strip().lower(),
        str(window_key or "").strip(),
    ]
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()
    return f"fu:{digest[:32]}"


def compute_delivery_idempotency_key(
    followup_id: str,
    bound_fact_id: str,
    bound_revision: int,
    eval_window: str,
) -> str:
    """Build a deterministic idempotency key for one evaluation window delivery."""
    raw = f"{followup_id}|{bound_fact_id}|{int(bound_revision)}|{eval_window}"
    return f"dlv:{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:32]}"


def _validated_json_obj(value: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if value is None:
        return {}
    if type(value) is not dict:
        raise ValueError("JSON value must be a dict")
    # Round-trip validates strict JSON serializability.
    encoded = json.dumps(value, ensure_ascii=False, allow_nan=False)
    return json.loads(encoded)


def _open_status_sql_list() -> str:
    return ",".join(f"'{s}'" for s in sorted(OPEN_STATUSES))


def _apply_migration_v1(conn: sqlite3.Connection, now_iso: str) -> None:
    """Create initial Bridge schema v1 atomically inside caller's BEGIN IMMEDIATE tx."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS cursor_meta (
            key        TEXT PRIMARY KEY,
            value      TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        f"""
        CREATE TABLE IF NOT EXISTS followups (
            id                      TEXT PRIMARY KEY,
            dedup_key               TEXT NOT NULL,
            profile_id              TEXT NOT NULL,
            owner_user_id           TEXT NOT NULL,
            visibility              TEXT NOT NULL CHECK(visibility IN ('global','user_private')),
            origin_channel          TEXT NOT NULL DEFAULT '',
            applicable_channel      TEXT,
            delivery_channel        TEXT NOT NULL,
            root_fact_id            TEXT NOT NULL,
            bound_fact_id           TEXT NOT NULL,
            bound_revision          INTEGER NOT NULL,
            bound_slot_key          TEXT NOT NULL DEFAULT '',
            bound_content_sha256    TEXT NOT NULL,
            bound_valid_until_utc   TEXT,
            title                   TEXT NOT NULL,
            trigger_kind            TEXT NOT NULL CHECK(trigger_kind IN (
                                        'deadline_no_reply',
                                        'waiting_external',
                                        'dependency_gate',
                                        'scheduled_recheck'
                                    )),
            condition_json          TEXT NOT NULL DEFAULT '{{}}',
            dependency_followup_id  TEXT REFERENCES followups(id),
            dependency_fact_id      TEXT,
            timezone                TEXT NOT NULL,
            next_eval_at_utc        TEXT NOT NULL,
            deadline_utc            TEXT,
            status                  TEXT NOT NULL CHECK(status IN (
                                        'proposed',
                                        'active',
                                        'blocked',
                                        'needs_recheck',
                                        'needs_rebind_review',
                                        'uncertain_sent',
                                        'completed',
                                        'cancelled',
                                        'expired'
                                    )),
            close_reason            TEXT NOT NULL DEFAULT '',
            closed_from_channel     TEXT NOT NULL DEFAULT '',
            sends_count             INTEGER NOT NULL DEFAULT 0,
            max_sends               INTEGER NOT NULL DEFAULT 2,
            last_sent_at_utc        TEXT,
            last_sent_msg_id        TEXT,
            last_sent_fact_id       TEXT,
            last_sent_revision      INTEGER,
            last_sent_summary       TEXT NOT NULL DEFAULT '',
            backoff_step            INTEGER NOT NULL DEFAULT 0,
            lease_owner             TEXT,
            lease_until_utc         TEXT,
            created_at_utc          TEXT NOT NULL,
            updated_at_utc          TEXT NOT NULL
        )
        """
    )
    conn.execute(
        f"""
        CREATE UNIQUE INDEX IF NOT EXISTS idx_followups_open_dedup
        ON followups(profile_id, owner_user_id, dedup_key)
        WHERE status IN ({_open_status_sql_list()})
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_followups_bound_fact ON followups(profile_id, bound_fact_id, status)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_followups_due ON followups(status, next_eval_at_utc)"
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS followup_fact_links (
            followup_id   TEXT NOT NULL REFERENCES followups(id) ON DELETE RESTRICT,
            fact_id       TEXT NOT NULL,
            role          TEXT NOT NULL CHECK(role IN (
                              'primary',
                              'previous_version',
                              'merged_source',
                              'split_candidate',
                              'dependency'
                          )),
            fact_revision INTEGER NOT NULL DEFAULT 1,
            linked_at_utc TEXT NOT NULL,
            PRIMARY KEY (followup_id, fact_id, role)
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS followup_events (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            followup_id     TEXT NOT NULL REFERENCES followups(id) ON DELETE RESTRICT,
            ts_utc          TEXT NOT NULL,
            event_type      TEXT NOT NULL,
            actor           TEXT NOT NULL,
            source_channel  TEXT NOT NULL DEFAULT '',
            curator_log_id  INTEGER,
            old_status      TEXT,
            new_status      TEXT,
            detail_json     TEXT NOT NULL DEFAULT '{}'
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_followup_events_fid ON followup_events(followup_id, id)"
    )
    conn.execute(
        """
        CREATE TRIGGER IF NOT EXISTS trg_followup_events_no_update
        BEFORE UPDATE ON followup_events
        BEGIN
            SELECT RAISE(ABORT, 'followup_events is immutable');
        END
        """
    )
    conn.execute(
        """
        CREATE TRIGGER IF NOT EXISTS trg_followup_events_no_delete
        BEFORE DELETE ON followup_events
        BEGIN
            SELECT RAISE(ABORT, 'followup_events is immutable');
        END
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS delivery_attempts (
            attempt_id       TEXT PRIMARY KEY,
            followup_id      TEXT NOT NULL REFERENCES followups(id) ON DELETE RESTRICT,
            idempotency_key  TEXT NOT NULL UNIQUE,
            bound_fact_id    TEXT NOT NULL,
            bound_revision   INTEGER NOT NULL,
            target_channel   TEXT NOT NULL,
            status           TEXT NOT NULL CHECK(status IN ('claimed','sent','refused','failed','uncertain')),
            message_id       TEXT,
            error_code       TEXT,
            created_at_utc   TEXT NOT NULL,
            finished_at_utc  TEXT
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_delivery_attempts_fid ON delivery_attempts(followup_id, created_at_utc)"
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS kv (
            k TEXT PRIMARY KEY,
            v TEXT NOT NULL
        )
        """
    )
    conn.execute(
        "INSERT OR IGNORE INTO cursor_meta(key, value, updated_at) VALUES ('last_curator_log_id', '0', ?)",
        (now_iso,),
    )
    conn.execute(
        "INSERT OR IGNORE INTO cursor_meta(key, value, updated_at) VALUES ('last_mutation_seq', '0', ?)",
        (now_iso,),
    )
    conn.execute(
        """
        INSERT INTO cursor_meta(key, value, updated_at) VALUES ('schema_version', '1', ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
        """,
        (now_iso,),
    )


def _apply_migration_v2(conn: sqlite3.Connection, now_iso: str) -> None:
    """Upgrade Bridge schema v1 -> v2 with lease fencing and delivery attempt worker ownership."""
    fu_cols = {
        row[1]
        for row in conn.execute("PRAGMA table_info(followups)").fetchall()
    }
    if "lease_generation" not in fu_cols:
        conn.execute(
            "ALTER TABLE followups ADD COLUMN lease_generation INTEGER NOT NULL DEFAULT 0"
        )

    dlv_cols = {
        row[1]
        for row in conn.execute("PRAGMA table_info(delivery_attempts)").fetchall()
    }
    if "worker_id" not in dlv_cols:
        conn.execute(
            "ALTER TABLE delivery_attempts ADD COLUMN worker_id TEXT NOT NULL DEFAULT ''"
        )
    if "lease_generation" not in dlv_cols:
        conn.execute(
            "ALTER TABLE delivery_attempts ADD COLUMN lease_generation INTEGER NOT NULL DEFAULT 0"
        )

    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_delivery_attempts_worker "
        "ON delivery_attempts(followup_id, status, worker_id, lease_generation)"
    )
    conn.execute(
        """
        INSERT INTO cursor_meta(key, value, updated_at) VALUES ('schema_version', '2', ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
        """,
        (now_iso,),
    )


def _apply_migration_v3(conn: sqlite3.Connection, now_iso: str) -> None:
    """Upgrade Bridge schema v2 -> v3 with CAS state_version and structured binding metadata."""
    fu_cols = {
        row[1]
        for row in conn.execute("PRAGMA table_info(followups)").fetchall()
    }
    if "bound_valid_from_utc" not in fu_cols:
        conn.execute("ALTER TABLE followups ADD COLUMN bound_valid_from_utc TEXT")
    if "bound_structured_sha256" not in fu_cols:
        conn.execute(
            "ALTER TABLE followups ADD COLUMN bound_structured_sha256 TEXT NOT NULL DEFAULT ''"
        )
    if "bound_entity" not in fu_cols:
        conn.execute(
            "ALTER TABLE followups ADD COLUMN bound_entity TEXT NOT NULL DEFAULT ''"
        )
    if "bound_attribute" not in fu_cols:
        conn.execute(
            "ALTER TABLE followups ADD COLUMN bound_attribute TEXT NOT NULL DEFAULT ''"
        )
    if "state_version" not in fu_cols:
        conn.execute(
            "ALTER TABLE followups ADD COLUMN state_version INTEGER NOT NULL DEFAULT 1"
        )
    conn.execute(
        """
        INSERT INTO cursor_meta(key, value, updated_at) VALUES ('schema_version', '3', ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
        """,
        (now_iso,),
    )


def _apply_migration_v4(conn: sqlite3.Connection, now_iso: str) -> None:
    """Upgrade Bridge schema v3 -> v4 with append-only late delivery_receipt_evidence."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS delivery_receipt_evidence (
            id               INTEGER PRIMARY KEY AUTOINCREMENT,
            attempt_id       TEXT NOT NULL REFERENCES delivery_attempts(attempt_id) ON DELETE RESTRICT,
            followup_id      TEXT NOT NULL REFERENCES followups(id) ON DELETE RESTRICT,
            worker_id        TEXT NOT NULL,
            lease_generation INTEGER NOT NULL,
            target_channel   TEXT NOT NULL,
            target_recipient TEXT NOT NULL DEFAULT '',
            evidence_kind    TEXT NOT NULL CHECK(evidence_kind IN (
                                 'late_confirmed_receipt',
                                 'late_error_report',
                                 'late_timeout_report'
                             )),
            message_id       TEXT,
            error_code       TEXT,
            raw_outcome      TEXT NOT NULL DEFAULT '',
            observed_at_utc  TEXT NOT NULL,
            recorded_at_utc  TEXT NOT NULL
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_delivery_receipt_evidence_att "
        "ON delivery_receipt_evidence(attempt_id, id)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_delivery_receipt_evidence_fid "
        "ON delivery_receipt_evidence(followup_id, id)"
    )
    conn.execute(
        """
        CREATE TRIGGER IF NOT EXISTS trg_delivery_receipt_evidence_no_update
        BEFORE UPDATE ON delivery_receipt_evidence
        BEGIN
            SELECT RAISE(ABORT, 'delivery_receipt_evidence is immutable');
        END
        """
    )
    conn.execute(
        """
        CREATE TRIGGER IF NOT EXISTS trg_delivery_receipt_evidence_no_delete
        BEFORE DELETE ON delivery_receipt_evidence
        BEGIN
            SELECT RAISE(ABORT, 'delivery_receipt_evidence is immutable');
        END
        """
    )
    conn.execute(
        """
        INSERT INTO cursor_meta(key, value, updated_at) VALUES ('schema_version', '4', ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
        """,
        (now_iso,),
    )


def _apply_migration_v5(conn: sqlite3.Connection, now_iso: str) -> None:
    """Upgrade Bridge schema v4 -> v5 with owner delivery reservations & attempt recipient binding."""
    dlv_cols = {
        row[1]
        for row in conn.execute("PRAGMA table_info(delivery_attempts)").fetchall()
    }
    if "target_recipient" not in dlv_cols:
        conn.execute(
            "ALTER TABLE delivery_attempts ADD COLUMN target_recipient TEXT NOT NULL DEFAULT ''"
        )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS owner_delivery_reservations (
            profile_id        TEXT NOT NULL,
            owner_user_id     TEXT NOT NULL,
            worker_id         TEXT NOT NULL,
            reservation_token TEXT NOT NULL,
            reservation_gen   INTEGER NOT NULL DEFAULT 1,
            delivery_channel  TEXT NOT NULL DEFAULT '',
            followup_ids_json TEXT NOT NULL DEFAULT '[]',
            status            TEXT NOT NULL CHECK(status IN ('reserved','dispatched','released','quarantined')),
            reserved_at_utc   TEXT NOT NULL,
            lease_until_utc   TEXT NOT NULL,
            updated_at_utc    TEXT NOT NULL,
            PRIMARY KEY (profile_id, owner_user_id)
        )
        """
    )
    conn.execute(
        """
        INSERT INTO cursor_meta(key, value, updated_at) VALUES ('schema_version', '5', ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
        """,
        (now_iso,),
    )


def _apply_migration_v6(conn: sqlite3.Connection, now_iso: str) -> None:
    conn.execute("""
        CREATE TABLE IF NOT EXISTS candidate_cases (
            id TEXT PRIMARY KEY,
            scope TEXT NOT NULL,
            case_key TEXT NOT NULL,
            source_fact_id TEXT NOT NULL,
            source_revision INTEGER NOT NULL,
            semantic TEXT NOT NULL DEFAULT '',
            category TEXT NOT NULL DEFAULT '',
            trigger_kind TEXT NOT NULL DEFAULT '',
            decision TEXT NOT NULL CHECK(decision IN
                ('detected','rejected','proposed','accepted','enrolled','stale','revoked','suppressed')),
            reason TEXT NOT NULL,
            classifier TEXT NOT NULL,
            schedule_policy TEXT NOT NULL DEFAULT '',
            next_eval_at TEXT,
            deadline TEXT,
            policy_epoch INTEGER NOT NULL,
            state_version INTEGER NOT NULL DEFAULT 1,
            followup_id TEXT REFERENCES followups(id),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(scope, case_key)
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS candidate_fact_links (
            scope TEXT NOT NULL,
            fact_id TEXT NOT NULL,
            candidate_id TEXT NOT NULL REFERENCES candidate_cases(id),
            PRIMARY KEY(scope, fact_id)
        )
    """)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_candidates_scope_id ON candidate_cases(scope, id)")
    conn.execute(
        "UPDATE cursor_meta SET value = '6', updated_at = ? WHERE key = 'schema_version'", (now_iso,),
    )


class BridgeStore:
    """Single-file SQLite WAL store for Astakos Follow-up Bridge."""

    def __init__(
        self,
        db_path: Path,
        *,
        busy_timeout_ms: int = 15000,
        fault_hook: Optional[Callable[[str], None]] = None,
        astakos_client: Optional[AstakosReadOnlyClient] = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.busy_timeout_ms = max(500, int(busy_timeout_ms))
        self._lock = threading.RLock()
        self._closed = False
        self._fault_hook: Optional[Callable[[str], None]] = fault_hook
        self._astakos_client: Optional[AstakosReadOnlyClient] = astakos_client

        self._conn = sqlite3.connect(
            str(self.db_path),
            timeout=max(5.0, self.busy_timeout_ms / 1000.0),
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        try:
            with self._lock:
                self._conn.execute("PRAGMA journal_mode=WAL")
                self._conn.execute("PRAGMA synchronous=FULL")
                self._conn.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms}")
                self._conn.execute("PRAGMA foreign_keys=ON")
                self._init_schema()
        except Exception:
            self.close()
            raise

    def __enter__(self) -> "BridgeStore":
        return self

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                self._conn.close()
            except Exception:
                pass

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("BridgeStore is closed")

    def _resolve_astakos_client(
        self,
        override: Optional[AstakosReadOnlyClient],
    ) -> Optional[AstakosReadOnlyClient]:
        return override if override is not None else self._astakos_client

    def _write_tx(
        self,
        op_name: str,
        fn: Callable[[sqlite3.Connection], Any],
        *,
        max_retries: int = 8,
    ) -> Any:
        """Run mutating SQL inside an atomic BEGIN IMMEDIATE transaction with busy retry."""
        self._ensure_open()
        for attempt in range(max_retries):
            with self._lock:
                self._ensure_open()
                try:
                    self._conn.execute("BEGIN IMMEDIATE")
                    result = fn(self._conn)
                    if self._fault_hook is not None:
                        self._fault_hook(op_name)
                    self._conn.execute("COMMIT")
                    return result
                except sqlite3.OperationalError as exc:
                    try:
                        if self._conn.in_transaction:
                            self._conn.execute("ROLLBACK")
                    except Exception:
                        pass
                    msg = str(exc).lower()
                    if ("locked" in msg or "busy" in msg) and attempt + 1 < max_retries:
                        delay = 0.01 * (2 ** min(attempt, 5)) + random.uniform(0.0, 0.015)
                    else:
                        raise
                except Exception:
                    try:
                        if self._conn.in_transaction:
                            self._conn.execute("ROLLBACK")
                    except Exception:
                        pass
                    raise
            time.sleep(delay)
        raise RuntimeError(f"BridgeStore transaction {op_name} exhausted SQLITE_BUSY retries")

    def _init_schema(self) -> None:
        def _detect_version(conn: sqlite3.Connection) -> int:
            has_meta = (
                conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='cursor_meta'"
                ).fetchone()
                is not None
            )
            if not has_meta:
                return 0
            row = conn.execute(
                "SELECT value FROM cursor_meta WHERE key = 'schema_version'"
            ).fetchone()
            if row is None:
                return 0
            try:
                return int(row["value"])
            except (TypeError, ValueError) as exc:
                raise RuntimeError(f"Corrupt bridge schema_version: {row['value']!r}") from exc

        def _migrate(conn: sqlite3.Connection) -> None:
            current = _detect_version(conn)
            if current == SCHEMA_VERSION:
                return
            if current > SCHEMA_VERSION:
                raise RuntimeError(
                    f"BridgeStore database version {current} is newer than supported {SCHEMA_VERSION}"
                )
            now_iso = utc_now()
            if current < 1:
                _apply_migration_v1(conn, now_iso)
            if current < 2:
                _apply_migration_v2(conn, now_iso)
            if current < 3:
                _apply_migration_v3(conn, now_iso)
            if current < 4:
                _apply_migration_v4(conn, now_iso)
            if current < 5:
                _apply_migration_v5(conn, now_iso)
            if current < 6:
                _apply_migration_v6(conn, now_iso)

        self._write_tx("migrate_schema", _migrate)
        # Idempotent startup compatibility: settle verified legacy uncertain attempts
        # left behind by origin/main's resolve_uncertain_delivery(confirm_sent).
        with self._lock:
            has_legacy_candidate = (
                self._conn.execute(
                    """SELECT 1 FROM delivery_attempts da
                       JOIN followups f ON f.id = da.followup_id
                       WHERE da.status = 'uncertain' AND f.status = 'completed'
                       LIMIT 1"""
                ).fetchone()
                is not None
            )
        if has_legacy_candidate:
            self._write_tx(
                "reconcile_legacy_settled_uncertain_attempts",
                self._reconcile_legacy_settled_uncertain_attempts_tx,
            )

    def get_schema_version(self) -> int:
        self._ensure_open()
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM cursor_meta WHERE key = 'schema_version'"
            ).fetchone()
            return int(row["value"]) if row else 0

    def quick_check(self) -> str:
        self._ensure_open()
        with self._lock:
            return str(self._conn.execute("PRAGMA quick_check").fetchone()[0])

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        try:
            d["condition"] = json.loads(d.get("condition_json") or "{}")
        except Exception:
            d["condition"] = {}
        return d

    @staticmethod
    def _append_event(
        conn: sqlite3.Connection,
        *,
        followup_id: str,
        event_type: str,
        actor: str,
        source_channel: str = "",
        curator_log_id: Optional[int] = None,
        old_status: Optional[str] = None,
        new_status: Optional[str] = None,
        detail: Optional[Dict[str, Any]] = None,
        ts_utc: Optional[str] = None,
    ) -> int:
        detail_obj = _validated_json_obj(detail)
        if payload_contains_secret(detail_obj) or contains_secret(event_type) or contains_secret(actor):
            raise ValueError("secret_detected_in_event")
        cur = conn.execute(
            """
            INSERT INTO followup_events (
                followup_id, ts_utc, event_type, actor, source_channel,
                curator_log_id, old_status, new_status, detail_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                followup_id,
                ts_utc or utc_now(),
                event_type.strip(),
                actor.strip() or "system",
                source_channel.strip().lower(),
                curator_log_id,
                old_status,
                new_status,
                json.dumps(detail_obj, ensure_ascii=False),
            ),
        )
        return int(cur.lastrowid)

    @staticmethod
    def _parse_aware_utc(raw: Any) -> Optional[datetime]:
        text = str(raw or "").strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            return None
        if dt.tzinfo is None:
            return None
        return dt.astimezone(timezone.utc)

    @classmethod
    def _verified_legacy_settled_uncertain_attempts_tx(
        cls,
        conn: sqlite3.Connection,
        followup_ids: Sequence[str],
    ) -> Dict[str, Tuple[str, str, str]]:
        """Identify legacy origin/main 'uncertain' attempt rows already settled by UNCERTAIN_RESOLVED_SENT.

        Returns {attempt_id: (followup_id, message_id, finished_at_iso)} ONLY when exact persisted
        receipt evidence proves the reservation was already committed to followups.sends_count.
        Fails closed on any ambiguity, conflict, or missing proof.
        """
        clean_ids = [str(fid).strip() for fid in followup_ids if str(fid or "").strip()]
        if not clean_ids:
            return {}
        ph = ",".join("?" for _ in clean_ids)
        cand_rows = conn.execute(
            f"""SELECT attempt_id, followup_id, bound_fact_id, bound_revision,
                       target_channel, created_at_utc, finished_at_utc
                FROM delivery_attempts
                WHERE followup_id IN ({ph}) AND status = 'uncertain'
                ORDER BY created_at_utc ASC, attempt_id ASC""",
            clean_ids,
        ).fetchall()
        if not cand_rows:
            return {}

        unc_by_fu: Dict[str, List[sqlite3.Row]] = {}
        for ar in cand_rows:
            unc_by_fu.setdefault(str(ar["followup_id"]), []).append(ar)

        verified: Dict[str, Tuple[str, str, str]] = {}
        for fid, unc_rows in unc_by_fu.items():
            fu = conn.execute(
                """SELECT status, sends_count, last_sent_msg_id, last_sent_at_utc,
                          last_sent_fact_id, last_sent_revision, bound_fact_id,
                          bound_revision, delivery_channel
                   FROM followups WHERE id = ?""",
                (fid,),
            ).fetchone()
            if fu is None or str(fu["status"] or "") != "completed":
                continue
            if int(fu["sends_count"] or 0) < 1:
                continue
            rec_msg = str(fu["last_sent_msg_id"] or "").strip()
            if not rec_msg:
                continue

            ev_row = conn.execute(
                """SELECT ts_utc, detail_json FROM followup_events
                   WHERE followup_id = ?
                     AND event_type = 'UNCERTAIN_RESOLVED_SENT'
                     AND old_status = 'uncertain_sent'
                     AND new_status = 'completed'
                   ORDER BY id DESC LIMIT 1""",
                (fid,),
            ).fetchone()
            if ev_row is None:
                continue
            try:
                detail = json.loads(ev_row["detail_json"] or "{}")
            except (ValueError, TypeError):
                continue
            if not isinstance(detail, dict):
                continue
            if str(detail.get("message_id") or "").strip() != rec_msg:
                continue
            # New-format resolutions already record settled_attempt_id; never exempt unrelated rows.
            if str(detail.get("settled_attempt_id") or "").strip():
                continue

            already_sent = conn.execute(
                """SELECT 1 FROM delivery_attempts
                   WHERE followup_id = ? AND status = 'sent' AND message_id = ?
                   LIMIT 1""",
                (fid, rec_msg),
            ).fetchone()
            if already_sent is not None:
                continue

            unc_by_id = {str(ar["attempt_id"]): ar for ar in unc_rows}
            eff_finished = str(fu["last_sent_at_utc"] or ev_row["ts_utc"] or "").strip()
            ev_id_raw = detail.get("evidence_id")

            # Case A: explicit receipt evidence_id bound to an exact attempt row.
            if ev_id_raw is not None:
                if not (isinstance(ev_id_raw, int) and not isinstance(ev_id_raw, bool) and ev_id_raw > 0):
                    continue
                dre = conn.execute(
                    """SELECT attempt_id, target_channel, message_id
                       FROM delivery_receipt_evidence
                       WHERE id = ? AND followup_id = ? AND evidence_kind = 'late_confirmed_receipt'""",
                    (ev_id_raw, fid),
                ).fetchone()
                if dre is None or str(dre["message_id"] or "").strip() != rec_msg:
                    continue
                att_id = str(dre["attempt_id"] or "").strip()
                ar = unc_by_id.get(att_id)
                if ar is None:
                    continue
                if str(dre["target_channel"] or "").strip().lower() != str(ar["target_channel"] or "").strip().lower():
                    continue
                verified[att_id] = (fid, rec_msg, eff_finished)
                continue

            # Case B: legacy direct message_id resolution (no evidence_id recorded in event detail).
            dre_matches = conn.execute(
                """SELECT DISTINCT attempt_id, target_channel
                   FROM delivery_receipt_evidence
                   WHERE followup_id = ? AND evidence_kind = 'late_confirmed_receipt' AND message_id = ?""",
                (fid, rec_msg),
            ).fetchall()
            matched_ids = [
                str(r["attempt_id"] or "").strip()
                for r in dre_matches
                if str(r["attempt_id"] or "").strip() in unc_by_id
                and str(r["target_channel"] or "").strip().lower()
                == str(unc_by_id[str(r["attempt_id"] or "").strip()]["target_channel"] or "").strip().lower()
            ]
            if dre_matches:
                unique_ids = sorted(set(matched_ids))
                if len(unique_ids) == 1:
                    verified[unique_ids[0]] = (fid, rec_msg, eff_finished)
                continue

            if len(unc_rows) != 1:
                continue
            ar = unc_rows[0]
            exp_fact_id = str(fu["last_sent_fact_id"] or fu["bound_fact_id"] or "")
            exp_rev = fu["last_sent_revision"] if fu["last_sent_revision"] is not None else fu["bound_revision"]
            if exp_rev is None:
                continue
            if str(ar["bound_fact_id"] or "") != exp_fact_id:
                continue
            if int(ar["bound_revision"]) != int(exp_rev):
                continue
            if str(ar["target_channel"] or "").strip().lower() != str(fu["delivery_channel"] or "").strip().lower():
                continue
            ev_dt = cls._parse_aware_utc(ev_row["ts_utc"])
            att_dt = cls._parse_aware_utc(ar["created_at_utc"])
            if ev_dt is None or att_dt is None or ev_dt < att_dt:
                continue
            att_id = str(ar["attempt_id"])
            verified[att_id] = (fid, rec_msg, eff_finished)

        return verified

    @classmethod
    def _reconcile_legacy_settled_uncertain_attempts_tx(cls, conn: sqlite3.Connection) -> int:
        rows = conn.execute(
            """SELECT DISTINCT da.followup_id
               FROM delivery_attempts da
               JOIN followups f ON f.id = da.followup_id
               WHERE da.status = 'uncertain' AND f.status = 'completed'"""
        ).fetchall()
        if not rows:
            return 0
        verified = cls._verified_legacy_settled_uncertain_attempts_tx(
            conn, [str(r["followup_id"]) for r in rows]
        )
        settled = 0
        for att_id, (fid, rec_msg, eff_ts) in verified.items():
            upd = conn.execute(
                """UPDATE delivery_attempts
                   SET status = 'sent',
                       message_id = ?,
                       finished_at_utc = COALESCE(finished_at_utc, ?)
                   WHERE attempt_id = ? AND followup_id = ? AND status = 'uncertain'""",
                (rec_msg, eff_ts, att_id, fid),
            )
            settled += int(upd.rowcount or 0)
        return settled

    @classmethod
    def _lifetime_delivery_account_tx(
        cls,
        conn: sqlite3.Connection,
        *,
        profile_id: str,
        owner_user_id: str,
        delivery_channel: str,
        dedup_key: str = "",
        predecessor_followup_id: Optional[str] = None,
        followup_id: Optional[str] = None,
        authorized_attempt: Optional[Tuple[str, str, str, int]] = None,
    ) -> LifetimeDeliveryAccount:
        """Compute unified committed + reserved delivery count across all related generations.

        Fails closed (lineage_complete=False, exhausted=True) on truncation, corrupt condition_json,
        or dangling predecessor_followup_id references. Exempts at most one exact verified claimed
        reservation when called from post-claim verification.
        """
        seen: Dict[str, int] = {}
        seen_dedup_keys: set[str] = set()
        seen_children_of: set[str] = set()
        seen_preds: set[str] = set()
        queue: List[Tuple[str, str]] = []
        lineage_complete = True

        def _parse_cond(raw: Any) -> Tuple[Optional[Dict[str, Any]], bool]:
            if raw is None or raw == "":
                return {}, True
            if isinstance(raw, dict):
                return raw, True
            if not isinstance(raw, str):
                return None, False
            try:
                obj = json.loads(raw)
            except (ValueError, TypeError):
                return None, False
            if not isinstance(obj, dict):
                return None, False
            return obj, True

        def _enqueue_from_row(r: sqlite3.Row) -> None:
            nonlocal lineage_complete
            rid = str(r["id"])
            if rid in seen:
                return
            if len(seen) >= _LIFETIME_MAX_LINEAGE_NODES:
                lineage_complete = False
                return
            seen[rid] = max(0, int(r["sends_count"] or 0))
            rdk = str(r["dedup_key"] or "").strip() if "dedup_key" in r.keys() else ""
            if rdk and rdk not in seen_dedup_keys:
                seen_dedup_keys.add(rdk)
                queue.append(("dk", rdk))
            c_obj, ok_cond = _parse_cond(r["condition_json"])
            if not ok_cond or c_obj is None:
                lineage_complete = False
            else:
                raw_pred = c_obj.get("predecessor_followup_id")
                if raw_pred is not None and not isinstance(raw_pred, str):
                    lineage_complete = False
                else:
                    pred = str(raw_pred or "").strip()
                    if pred and pred not in seen and pred not in seen_preds:
                        seen_preds.add(pred)
                        queue.append(("pred", pred))
            if rid not in seen_children_of:
                seen_children_of.add(rid)
                queue.append(("child", rid))

        clean_fid = str(followup_id or "").strip()
        if clean_fid:
            r0 = conn.execute(
                """SELECT id, dedup_key, sends_count, condition_json FROM followups
                   WHERE id = ? AND profile_id = ? AND owner_user_id = ? AND delivery_channel = ?""",
                (clean_fid, profile_id, owner_user_id, delivery_channel),
            ).fetchone()
            if r0 is not None:
                _enqueue_from_row(r0)

        clean_dk = str(dedup_key or "").strip()
        if clean_dk and clean_dk not in seen_dedup_keys:
            seen_dedup_keys.add(clean_dk)
            queue.append(("dk", clean_dk))

        clean_pred0 = str(predecessor_followup_id or "").strip()
        if clean_pred0 and clean_pred0 not in seen and clean_pred0 not in seen_preds:
            seen_preds.add(clean_pred0)
            queue.append(("pred", clean_pred0))

        steps = 0
        while queue and steps < _LIFETIME_MAX_LINEAGE_STEPS:
            kind, target = queue.pop(0)
            steps += 1
            if kind == "dk":
                rows = conn.execute(
                    """SELECT id, dedup_key, sends_count, condition_json FROM followups
                       WHERE profile_id = ? AND owner_user_id = ? AND delivery_channel = ? AND dedup_key = ?""",
                    (profile_id, owner_user_id, delivery_channel, target),
                ).fetchall()
                for r in rows:
                    _enqueue_from_row(r)
                    if not lineage_complete and len(seen) >= _LIFETIME_MAX_LINEAGE_NODES:
                        break
            elif kind == "pred":
                if target in seen:
                    continue
                r = conn.execute(
                    """SELECT id, dedup_key, sends_count, condition_json FROM followups
                       WHERE id = ? AND profile_id = ? AND owner_user_id = ? AND delivery_channel = ?""",
                    (target, profile_id, owner_user_id, delivery_channel),
                ).fetchone()
                if r is None:
                    # Missing/dangling predecessor cannot prove full history -> fail closed.
                    lineage_complete = False
                else:
                    _enqueue_from_row(r)
            elif kind == "child":
                try:
                    crows = conn.execute(
                        """SELECT id, dedup_key, sends_count, condition_json FROM followups
                           WHERE profile_id = ? AND owner_user_id = ? AND delivery_channel = ?
                             AND json_extract(condition_json, '$.predecessor_followup_id') = ?""",
                        (profile_id, owner_user_id, delivery_channel, target),
                    ).fetchall()
                except sqlite3.OperationalError:
                    crows = []
                    all_rows = conn.execute(
                        """SELECT id, dedup_key, sends_count, condition_json FROM followups
                           WHERE profile_id = ? AND owner_user_id = ? AND delivery_channel = ?""",
                        (profile_id, owner_user_id, delivery_channel),
                    ).fetchall()
                    for ar in all_rows:
                        c_obj, ok_cond = _parse_cond(ar["condition_json"])
                        if not ok_cond or c_obj is None:
                            lineage_complete = False
                            continue
                        if str(c_obj.get("predecessor_followup_id") or "").strip() == target:
                            crows.append(ar)
                for cr in crows:
                    _enqueue_from_row(cr)
                    if not lineage_complete and len(seen) >= _LIFETIME_MAX_LINEAGE_NODES:
                        break

        if queue:
            lineage_complete = False

        committed_sends = sum(seen.values())
        reserved_attempts = 0
        if seen:
            ids = list(seen.keys())
            ph = ",".join("?" for _ in ids)
            att_rows = conn.execute(
                f"""SELECT attempt_id, followup_id, status, worker_id, lease_generation
                    FROM delivery_attempts
                    WHERE followup_id IN ({ph}) AND status IN ('claimed', 'uncertain')""",
                ids,
            ).fetchall()
            legacy_settled = cls._verified_legacy_settled_uncertain_attempts_tx(conn, ids)
            exempted = False
            auth_att_id = auth_fu_id = auth_worker = ""
            auth_gen = -1
            if authorized_attempt is not None:
                auth_att_id = str(authorized_attempt[0] or "").strip()
                auth_fu_id = str(authorized_attempt[1] or "").strip()
                auth_worker = str(authorized_attempt[2] or "").strip()
                auth_gen = int(authorized_attempt[3])
            for ar in att_rows:
                ar_status = str(ar["status"] or "")
                ar_att_id = str(ar["attempt_id"] or "")
                if (
                    authorized_attempt is not None
                    and not exempted
                    and ar_status == "claimed"
                    and ar_att_id == auth_att_id
                    and str(ar["followup_id"] or "") == auth_fu_id
                    and str(ar["worker_id"] or "").strip() == auth_worker
                    and int(ar["lease_generation"] or 0) == auth_gen
                ):
                    exempted = True
                    continue
                if ar_status == "uncertain" and ar_att_id in legacy_settled:
                    continue
                reserved_attempts += 1

        total_used = committed_sends + reserved_attempts
        exhausted = (not lineage_complete) or (total_used >= LIFETIME_MAX_SENDS)
        return LifetimeDeliveryAccount(
            committed_sends=committed_sends,
            reserved_attempts=reserved_attempts,
            total_used=total_used,
            lineage_complete=lineage_complete,
            exhausted=exhausted,
            followup_ids=tuple(sorted(seen.keys())),
        )

    @classmethod
    def _cumulative_lifetime_sends_tx(
        cls,
        conn: sqlite3.Connection,
        *,
        profile_id: str,
        owner_user_id: str,
        delivery_channel: str,
        dedup_key: str,
        predecessor_followup_id: Optional[str] = None,
        followup_id: Optional[str] = None,
        authorized_attempt: Optional[Tuple[str, str, str, int]] = None,
    ) -> int:
        """Compatibility wrapper over _lifetime_delivery_account_tx; fails closed on incomplete lineage."""
        acct = cls._lifetime_delivery_account_tx(
            conn,
            profile_id=profile_id,
            owner_user_id=owner_user_id,
            delivery_channel=delivery_channel,
            dedup_key=dedup_key,
            predecessor_followup_id=predecessor_followup_id,
            followup_id=followup_id,
            authorized_attempt=authorized_attempt,
        )
        return max(LIFETIME_MAX_SENDS, acct.total_used) if not acct.lineage_complete else acct.total_used

    def get_lifetime_delivery_account(
        self,
        fu: Mapping[str, Any],
        *,
        ctx: BridgeAccessContext,
        channel: Optional[str] = None,
        authorized_attempt: Optional[Tuple[str, str, str, int]] = None,
    ) -> LifetimeDeliveryAccount:
        """Read-only unified lifetime delivery account authorized against the persisted follow-up."""
        self._ensure_open()
        fid = str(fu.get("id") or "").strip() if isinstance(fu, Mapping) else ""
        if not fid or not ctx.profile_id or not ctx.owner_user_id:
            return LifetimeDeliveryAccount(0, 0, 0, False, True, ())
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM followups WHERE id = ?",
                (fid,),
            ).fetchone()
            if row is None:
                return LifetimeDeliveryAccount(0, 0, 0, False, True, ())
            persisted = self._row_to_dict(row)
            ok, _ = can_access_followup(ctx, persisted, channel=channel)
            if not ok:
                return LifetimeDeliveryAccount(0, 0, 0, False, True, ())
            try:
                raw_cond = json.loads(str(row["condition_json"] or "{}"))
                if not isinstance(raw_cond, dict):
                    return LifetimeDeliveryAccount(0, 0, 0, False, True, (fid,))
            except (ValueError, TypeError):
                return LifetimeDeliveryAccount(0, 0, 0, False, True, (fid,))
            raw_pred = raw_cond.get("predecessor_followup_id")
            if raw_pred is not None and not isinstance(raw_pred, str):
                return LifetimeDeliveryAccount(0, 0, 0, False, True, (fid,))
            pred_id = str(raw_pred or "").strip() or None
            return self._lifetime_delivery_account_tx(
                self._conn,
                profile_id=str(row["profile_id"] or ""),
                owner_user_id=str(row["owner_user_id"] or ""),
                delivery_channel=str(row["delivery_channel"] or ""),
                dedup_key=str(row["dedup_key"] or ""),
                predecessor_followup_id=pred_id,
                followup_id=fid,
                authorized_attempt=authorized_attempt,
            )

    def get_cumulative_lifetime_sends(
        self,
        fu: Mapping[str, Any],
        *,
        ctx: BridgeAccessContext,
        channel: Optional[str] = None,
        authorized_attempt: Optional[Tuple[str, str, str, int]] = None,
    ) -> int:
        """Read-only cumulative committed + reserved sends; returns >= LIFETIME_MAX_SENDS if denied or incomplete."""
        acct = self.get_lifetime_delivery_account(
            fu,
            ctx=ctx,
            channel=channel,
            authorized_attempt=authorized_attempt,
        )
        return max(LIFETIME_MAX_SENDS, acct.total_used) if not acct.lineage_complete else acct.total_used

    @staticmethod
    def _verify_fact_optimistic_match(
        fact: Mapping[str, Any],
        *,
        auth_id: str,
        auth_profile_id: str,
        auth_owner_user_id: str,
        auth_status: str,
        auth_vis: str,
        auth_app_ch: Optional[str],
        auth_origin_ch: str,
        auth_slot_key: str,
        auth_valid_until_utc: Optional[str],
        auth_rev: int,
        auth_content: str,
        auth_sha: str,
    ) -> Optional[str]:
        """Reject any caller-supplied fact field diverging from the authoritative Astakos DB row."""
        if "id" in fact and fact["id"] is not None:
            if not isinstance(fact["id"], str) or fact["id"].strip() != auth_id:
                return "primary_fact_id_mismatch"
        if "profile_id" in fact and fact["profile_id"] is not None:
            if not isinstance(fact["profile_id"], str) or fact["profile_id"] != auth_profile_id:
                return "primary_fact_profile_mismatch"
        if "owner_user_id" in fact and fact["owner_user_id"] is not None:
            if not isinstance(fact["owner_user_id"], str) or fact["owner_user_id"] != auth_owner_user_id:
                return "primary_fact_owner_mismatch"
        if "status" in fact and fact["status"] is not None:
            if not isinstance(fact["status"], str) or fact["status"].strip() != auth_status:
                return "primary_fact_status_mismatch"
        if "visibility" in fact or "scope" in fact:
            if "visibility" in fact and fact["visibility"] is not None:
                claimed_vis = normalize_visibility(fact["visibility"], fact.get("scope"))
            elif "scope" in fact and fact["scope"] is not None:
                claimed_vis = normalize_visibility(None, fact["scope"])
            else:
                claimed_vis = normalize_visibility(None, None)
            if claimed_vis != auth_vis:
                return "primary_fact_visibility_mismatch"
        if "applicable_channel" in fact:
            claimed_ch, ch_ok = _norm_fact_channel(fact["applicable_channel"])
            if not ch_ok or claimed_ch != auth_app_ch:
                return "primary_fact_applicable_channel_mismatch"
        if "origin_channel" in fact:
            raw_oc = fact["origin_channel"]
            if raw_oc is not None and not isinstance(raw_oc, str):
                return "primary_fact_origin_channel_mismatch"
            if str(raw_oc or "").strip().lower() != auth_origin_ch:
                return "primary_fact_origin_channel_mismatch"
        if "slot_key" in fact:
            raw_sk = fact["slot_key"]
            if raw_sk is not None and not isinstance(raw_sk, str):
                return "primary_fact_slot_key_mismatch"
            if str(raw_sk or "").strip() != auth_slot_key:
                return "primary_fact_slot_key_mismatch"
        if "valid_until" in fact:
            raw_vu = fact["valid_until"]
            if raw_vu is None:
                claimed_vu: Optional[str] = None
            elif not isinstance(raw_vu, str):
                return "primary_fact_valid_until_mismatch"
            elif not raw_vu.strip():
                claimed_vu = None
            else:
                try:
                    claimed_vu = normalize_utc_iso(raw_vu, tz_name="UTC")
                except (ValueError, TypeError):
                    return "primary_fact_valid_until_mismatch"
            if claimed_vu != auth_valid_until_utc:
                return "primary_fact_valid_until_mismatch"
        if "revision" in fact and fact["revision"] is not None:
            if type(fact["revision"]) is not int or fact["revision"] != auth_rev:
                return "primary_fact_revision_mismatch"
        if "content" in fact and fact["content"] is not None:
            if not isinstance(fact["content"], str) or fact["content"] != auth_content:
                return "primary_fact_content_mismatch"
        if "content_sha256" in fact and fact["content_sha256"] is not None:
            if (
                not isinstance(fact["content_sha256"], str)
                or fact["content_sha256"].strip().lower() != auth_sha
            ):
                return "content_hash_mismatch"
        return None

    def create_followup(
        self,
        *,
        ctx: BridgeAccessContext,
        fact: Optional[Mapping[str, Any]] = None,
        fact_id: Optional[str] = None,
        title: str,
        trigger_kind: str,
        next_eval_at: str,
        delivery_channel: str,
        timezone_name: str = "UTC",
        deadline: Optional[str] = None,
        condition: Optional[Dict[str, Any]] = None,
        dedup_key: Optional[str] = None,
        window_key: str = "",
        dependency_followup_id: Optional[str] = None,
        dependency_fact_id: Optional[str] = None,
        max_sends: int = 2,
        initial_status: Optional[str] = None,
        actor: str = "user_tool",
        source_channel: str = "",
        astakos_client: Optional[AstakosReadOnlyClient] = None,
        now: Optional[datetime] = None,
        _candidate_transaction: Optional[sqlite3.Connection] = None,
    ) -> Dict[str, Any]:
        """Create a fact-bound follow-up verified strictly against Astakos DB as single source of truth."""
        if _candidate_transaction is not None and (
            _candidate_transaction is not self._conn or not self._conn.in_transaction
            or not ctx.scheduled_review_only or actor != "m5_policy"
        ):
            raise RuntimeError("invalid_candidate_transaction")
        if not ctx.profile_id:
            return {"status": "rejected", "reason": "missing_profile_context"}
        if not ctx.owner_user_id:
            return {"status": "rejected", "reason": "missing_owner_identity"}
        caller_ch = _norm_channel(ctx.verified_channel)
        if caller_ch is None:
            return {"status": "rejected", "reason": "missing_or_invalid_verified_channel"}
        deliv_ch = _norm_channel(delivery_channel)
        if deliv_ch is None:
            return {"status": "rejected", "reason": "invalid_delivery_channel"}

        verifier = self._resolve_astakos_client(astakos_client)
        if verifier is None:
            return {"status": "rejected", "reason": "astakos_verifier_required"}

        if fact is not None and not isinstance(fact, Mapping):
            return {"status": "rejected", "reason": "invalid_fact_payload"}
        id_from_arg = str(fact_id or "").strip() if fact_id is None or isinstance(fact_id, str) else ""
        if fact_id is not None and not isinstance(fact_id, str):
            return {"status": "rejected", "reason": "missing_fact_id"}
        id_from_dict = ""
        if fact is not None and fact.get("id") is not None:
            if not isinstance(fact.get("id"), str):
                return {"status": "rejected", "reason": "missing_fact_id"}
            id_from_dict = fact["id"].strip()
        if id_from_arg and id_from_dict and id_from_arg != id_from_dict:
            return {"status": "rejected", "reason": "primary_fact_id_mismatch"}
        root_fact_id = id_from_arg or id_from_dict
        if not root_fact_id:
            return {"status": "rejected", "reason": "missing_fact_id"}

        clean_title = " ".join(str(title or "").split())
        if not clean_title or len(clean_title) > 300:
            return {"status": "rejected", "reason": "invalid_title"}
        if trigger_kind not in TRIGGER_KINDS:
            return {"status": "rejected", "reason": "invalid_trigger_kind"}
        if type(max_sends) is not int or max_sends < 1 or max_sends > 10:
            return {"status": "rejected", "reason": "invalid_max_sends"}

        try:
            clean_tz = validate_timezone(timezone_name)
            next_eval_utc = normalize_utc_iso(next_eval_at, tz_name=clean_tz)
            deadline_utc = normalize_utc_iso(deadline, tz_name=clean_tz) if deadline is not None else None
            cond_obj = _validated_json_obj(condition)
            cond_obj = validate_condition_rules(
                cond_obj,
                default_timezone=clean_tz,
                tz_validator=validate_timezone,
            )
        except (ValueError, TypeError):
            return {"status": "rejected", "reason": "invalid_schedule_or_condition"}

        if schedule_after_hard_deadline(next_eval_utc, deadline_utc, trigger_kind, cond_obj):
            return {"status": "rejected", "reason": "evaluation_at_or_after_deadline"}

        verified_primary = verifier.get_authorized_fact(
            root_fact_id,
            ctx,
            delivery_channel=deliv_ch,
            now=now,
        )
        if verified_primary is None:
            return {"status": "rejected", "reason": "primary_fact_unauthorized"}

        ok, reason = can_bind_fact(ctx, verified_primary, delivery_channel=deliv_ch)
        if not ok:
            return {"status": "rejected", "reason": reason}

        from .candidate_rules import source_notification_suppressed

        if source_notification_suppressed(verified_primary.get("structured_value")):
            return {"status": "rejected", "reason": "source_notification_suppressed"}

        auth_id = str(verified_primary.get("id") or "").strip()
        raw_content = verified_primary.get("content")
        if not auth_id:
            return {"status": "rejected", "reason": "missing_fact_id"}
        if not isinstance(raw_content, str) or not raw_content.strip():
            return {"status": "rejected", "reason": "missing_fact_content"}
        auth_content = raw_content
        auth_rev = verified_primary.get("revision")
        if type(auth_rev) is not int or auth_rev < 1:
            return {"status": "rejected", "reason": "invalid_fact_revision"}
        auth_sha = content_sha256(auth_content)
        if str(verified_primary.get("content_sha256") or "") != auth_sha:
            return {"status": "rejected", "reason": "content_hash_mismatch"}

        auth_vis = normalize_visibility(verified_primary.get("visibility"), verified_primary.get("scope"))
        if auth_vis not in BRIDGE_VISIBILITIES:
            return {"status": "rejected", "reason": "unknown_visibility"}
        auth_app_ch, auth_app_ch_ok = _norm_fact_channel(verified_primary.get("applicable_channel"))
        if not auth_app_ch_ok:
            return {"status": "rejected", "reason": "invalid_fact_applicable_channel"}
        auth_slot_key = str(verified_primary.get("slot_key") or "").strip()
        auth_origin_ch = str(verified_primary.get("origin_channel") or "").strip().lower()
        auth_struct_sha = str(verified_primary.get("structured_sha256") or "").strip()
        auth_entity = str(verified_primary.get("entity") or "").strip()
        auth_attribute = str(verified_primary.get("attribute") or "").strip()
        raw_auth_vf = verified_primary.get("valid_from")
        try:
            auth_valid_from_utc = normalize_utc_iso(str(raw_auth_vf), tz_name="UTC") if raw_auth_vf else None
        except (ValueError, TypeError):
            return {"status": "rejected", "reason": "invalid_fact_valid_from"}
        raw_auth_vu = verified_primary.get("valid_until")
        try:
            auth_valid_until_utc = normalize_utc_iso(str(raw_auth_vu), tz_name="UTC") if raw_auth_vu else None
        except (ValueError, TypeError):
            return {"status": "rejected", "reason": "invalid_fact_valid_until"}

        if _candidate_transaction is not None and (
            not fact or fact.get("structured_sha256") != auth_struct_sha
            or verified_primary.get("verification_state") != "user_confirmed"
        ):
            return {"status": "rejected", "reason": "candidate_source_changed"}
        if fact is not None:
            mismatch = self._verify_fact_optimistic_match(
                fact,
                auth_id=auth_id,
                auth_profile_id=str(verified_primary.get("profile_id") or ""),
                auth_owner_user_id=str(verified_primary.get("owner_user_id") or ""),
                auth_status=str(verified_primary.get("status") or ""),
                auth_vis=auth_vis,
                auth_app_ch=auth_app_ch,
                auth_origin_ch=auth_origin_ch,
                auth_slot_key=auth_slot_key,
                auth_valid_until_utc=auth_valid_until_utc,
                auth_rev=auth_rev,
                auth_content=auth_content,
                auth_sha=auth_sha,
            )
            if mismatch is not None:
                return {"status": "rejected", "reason": mismatch}

        root_fact_id = auth_id
        fact_rev = auth_rev
        slot_key = auth_slot_key
        vis = auth_vis
        app_ch = auth_app_ch
        origin_ch = auth_origin_ch
        fact_sha = auth_sha
        valid_until_utc = auth_valid_until_utc
        event_source_ch = (source_channel or caller_ch or auth_origin_ch).strip().lower()

        eff_dedup = (
            str(dedup_key).strip()
            if dedup_key is not None and str(dedup_key).strip()
            else compute_dedup_key(
                root_fact_id,
                trigger_kind,
                bound_slot_key=slot_key,
                window_key=window_key,
            )
        )
        clean_dep_fact_id = str(dependency_fact_id or "").strip() or None
        if (
            contains_secret(clean_title)
            or contains_secret(auth_content)
            or contains_secret(eff_dedup)
            or contains_secret(slot_key)
            or (clean_dep_fact_id and contains_secret(clean_dep_fact_id))
            or payload_contains_secret(cond_obj)
        ):
            return {"status": "rejected", "reason": "secret_detected"}

        dep_fact_rev: Optional[int] = None
        if clean_dep_fact_id is not None:
            dep_fact = verifier.get_authorized_fact(
                clean_dep_fact_id,
                ctx,
                delivery_channel=deliv_ch,
                now=now,
            )
            if dep_fact is None:
                return {"status": "rejected", "reason": "dependency_fact_unauthorized"}
            dep_bind_ok, dep_bind_reason = can_bind_fact(ctx, dep_fact, delivery_channel=deliv_ch)
            if not dep_bind_ok:
                return {"status": "rejected", "reason": f"dependency_{dep_bind_reason}"}
            dep_fact_rev = int(dep_fact.get("revision") or 1)

        if initial_status is not None and initial_status not in {"proposed", "active", "blocked"}:
            return {"status": "rejected", "reason": "invalid_initial_status"}

        now_iso = utc_now(now)
        fid = uuid4().hex

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            eff_status = initial_status or "active"
            pred_id_raw = str(cond_obj.get("predecessor_followup_id") or "").strip() or None
            if actor == "m5_policy" or pred_id_raw:
                acct = self._lifetime_delivery_account_tx(
                    conn,
                    profile_id=ctx.profile_id,
                    owner_user_id=ctx.owner_user_id,
                    delivery_channel=deliv_ch,
                    dedup_key=eff_dedup,
                    predecessor_followup_id=pred_id_raw,
                )
                if not acct.lineage_complete or acct.total_used + max_sends > LIFETIME_MAX_SENDS:
                    return {"status": "rejected", "reason": "lifetime_send_limit_reached"}
            if dependency_followup_id:
                dep_row = conn.execute(
                    "SELECT * FROM followups WHERE id = ?",
                    (dependency_followup_id,),
                ).fetchone()
                if dep_row is None:
                    return {"status": "rejected", "reason": "dependency_followup_not_found"}
                dep = dict(dep_row)
                dep_ok, dep_reason = can_access_followup(ctx, dep, channel=deliv_ch)
                if not dep_ok:
                    return {"status": "rejected", "reason": f"dependency_{dep_reason}"}
                if dep["status"] in OPEN_STATUSES and initial_status is None:
                    eff_status = "blocked"
            elif clean_dep_fact_id and initial_status is None:
                eff_status = "blocked"

            open_placeholders = _open_status_sql_list()
            existing = conn.execute(
                f"""
                SELECT id FROM followups
                WHERE profile_id = ? AND owner_user_id = ? AND dedup_key = ?
                  AND status IN ({open_placeholders})
                """,
                (ctx.profile_id, ctx.owner_user_id, eff_dedup),
            ).fetchone()
            if existing is not None:
                return {
                    "status": "rejected",
                    "reason": "duplicate_open_followup",
                    "existing_id": existing["id"],
                }

            try:
                conn.execute(
                    """
                    INSERT INTO followups (
                        id, dedup_key, profile_id, owner_user_id, visibility,
                        origin_channel, applicable_channel, delivery_channel,
                        root_fact_id, bound_fact_id, bound_revision, bound_slot_key,
                        bound_content_sha256, bound_valid_from_utc, bound_valid_until_utc,
                        bound_structured_sha256, bound_entity, bound_attribute, state_version,
                        title, trigger_kind, condition_json,
                        dependency_followup_id, dependency_fact_id,
                        timezone, next_eval_at_utc, deadline_utc,
                        status, close_reason, closed_from_channel,
                        sends_count, max_sends, created_at_utc, updated_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', 0, ?, ?, ?)
                    """,
                    (
                        fid,
                        eff_dedup,
                        ctx.profile_id,
                        ctx.owner_user_id,
                        vis,
                        origin_ch,
                        app_ch,
                        deliv_ch,
                        root_fact_id,
                        root_fact_id,
                        fact_rev,
                        slot_key,
                        fact_sha,
                        auth_valid_from_utc,
                        valid_until_utc,
                        auth_struct_sha,
                        auth_entity,
                        auth_attribute,
                        clean_title,
                        trigger_kind,
                        json.dumps(cond_obj, ensure_ascii=False),
                        dependency_followup_id,
                        clean_dep_fact_id,
                        clean_tz,
                        next_eval_utc,
                        deadline_utc,
                        eff_status,
                        max_sends,
                        now_iso,
                        now_iso,
                    ),
                )
            except sqlite3.IntegrityError:
                row_dup = conn.execute(
                    f"""
                    SELECT id FROM followups
                    WHERE profile_id = ? AND owner_user_id = ? AND dedup_key = ?
                      AND status IN ({open_placeholders})
                    """,
                    (ctx.profile_id, ctx.owner_user_id, eff_dedup),
                ).fetchone()
                return {
                    "status": "rejected",
                    "reason": "duplicate_open_followup",
                    "existing_id": row_dup["id"] if row_dup else None,
                }

            conn.execute(
                """
                INSERT INTO followup_fact_links (followup_id, fact_id, role, fact_revision, linked_at_utc)
                VALUES (?, ?, 'primary', ?, ?)
                """,
                (fid, root_fact_id, fact_rev, now_iso),
            )
            if clean_dep_fact_id:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO followup_fact_links (followup_id, fact_id, role, fact_revision, linked_at_utc)
                    VALUES (?, ?, 'dependency', ?, ?)
                    """,
                    (fid, clean_dep_fact_id, int(dep_fact_rev or 1), now_iso),
                )
            self._append_event(
                conn,
                followup_id=fid,
                event_type="CREATED",
                actor=actor,
                source_channel=event_source_ch,
                old_status=None,
                new_status=eff_status,
                detail={"root_fact_id": root_fact_id, "revision": fact_rev, "trigger_kind": trigger_kind},
                ts_utc=now_iso,
            )
            return {
                "status": "created",
                "id": fid,
                "followup_status": eff_status,
                "dedup_key": eff_dedup,
            }

        if _candidate_transaction is not None:
            return _tx(_candidate_transaction)
        return self._write_tx("create_followup", _tx)

    def get_followup(
        self,
        followup_id: str,
        *,
        ctx: BridgeAccessContext,
        channel: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        self._ensure_open()
        if not followup_id or not ctx.profile_id or not ctx.owner_user_id:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM followups WHERE id = ?",
                (followup_id,),
            ).fetchone()
        if row is None:
            return None
        d = self._row_to_dict(row)
        ok, _ = can_access_followup(ctx, d, channel=channel)
        return d if ok else None

    def list_followups(
        self,
        *,
        ctx: BridgeAccessContext,
        statuses: Optional[Sequence[str]] = None,
        bound_fact_id: Optional[str] = None,
        channel: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        self._ensure_open()
        caller_ch = _norm_channel(ctx.verified_channel)
        if not ctx.profile_id or not ctx.owner_user_id or caller_ch is None:
            return []
        req_ch: Optional[str] = None
        if channel is not None:
            req_ch = _norm_channel(channel)
            if req_ch is None:
                return []

        where = ["profile_id = ?", "owner_user_id = ?"]
        params: List[Any] = [ctx.profile_id, ctx.owner_user_id]
        if ctx.scheduled_review_only:
            where.append("delivery_channel = ? AND json_type(condition_json, '$.bridge_m4_review') = 'true'")
            where.append("(json_extract(condition_json, '$.bridge_m5_grant') IS NULL OR "
                         "(? != '' AND json_extract(condition_json, '$.bridge_m5_grant') = ?))")
            params.extend((caller_ch, ctx.candidate_grant, ctx.candidate_grant))
        if statuses:
            valid = [s for s in statuses if s in ALL_STATUSES]
            if not valid:
                return []
            ph = ",".join("?" for _ in valid)
            where.append(f"status IN ({ph})")
            params.extend(valid)
        if bound_fact_id:
            where.append("bound_fact_id = ?")
            params.append(bound_fact_id)

        if req_ch is not None and req_ch != caller_ch:
            where.append("applicable_channel IS NULL")
        else:
            where.append("(applicable_channel IS NULL OR applicable_channel = ?)")
            params.append(caller_ch)

        safe_limit = max(1, min(500, int(limit)))
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM followups WHERE {' AND '.join(where)} ORDER BY next_eval_at_utc ASC, created_at_utc ASC LIMIT ?",
                (*params, safe_limit),
            ).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            d = self._row_to_dict(r)
            if can_access_followup(ctx, d, channel=channel)[0]:
                out.append(d)
        return out

    def list_open_followups_page(
        self,
        *,
        ctx: BridgeAccessContext,
        after_id: str = "",
        limit: int = 100,
        channel: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Deterministic keyset-paginated read of all authorized open follow-ups."""
        self._ensure_open()
        caller_ch = _norm_channel(ctx.verified_channel)
        if not ctx.profile_id or not ctx.owner_user_id or caller_ch is None:
            return []
        req_ch: Optional[str] = None
        if channel is not None:
            req_ch = _norm_channel(channel)
            if req_ch is None:
                return []

        open_list = sorted(OPEN_STATUSES)
        ph = ",".join("?" for _ in open_list)
        where = ["profile_id = ?", "owner_user_id = ?", f"status IN ({ph})"]
        params: List[Any] = [ctx.profile_id, ctx.owner_user_id, *open_list]
        if ctx.scheduled_review_only:
            where.append("delivery_channel = ? AND json_type(condition_json, '$.bridge_m4_review') = 'true'")
            where.append("(json_extract(condition_json, '$.bridge_m5_grant') IS NULL OR "
                         "(? != '' AND json_extract(condition_json, '$.bridge_m5_grant') = ?))")
            params.extend((caller_ch, ctx.candidate_grant, ctx.candidate_grant))
        if after_id:
            where.append("id > ?")
            params.append(str(after_id))
        if req_ch is not None and req_ch != caller_ch:
            where.append("applicable_channel IS NULL")
        else:
            where.append("(applicable_channel IS NULL OR applicable_channel = ?)")
            params.append(caller_ch)

        safe_limit = max(1, min(500, int(limit)))
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM followups WHERE {' AND '.join(where)} ORDER BY id ASC LIMIT ?",
                (*params, safe_limit),
            ).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            d = self._row_to_dict(r)
            if can_access_followup(ctx, d, channel=channel)[0]:
                out.append(d)
        return out

    def add_fact_link(
        self,
        followup_id: str,
        fact_id: str,
        *,
        role: str,
        fact_revision: Optional[int] = None,
        ctx: BridgeAccessContext,
        astakos_client: Optional[AstakosReadOnlyClient] = None,
        channel: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        if role not in LINK_ROLES:
            return {"status": "rejected", "reason": "invalid_link_role"}
        clean_fact_id = str(fact_id or "").strip()
        if not clean_fact_id or contains_secret(clean_fact_id):
            return {"status": "rejected", "reason": "invalid_fact_id"}
        if fact_revision is not None and (type(fact_revision) is not int or fact_revision < 1):
            return {"status": "rejected", "reason": "invalid_fact_revision"}
        verifier = self._resolve_astakos_client(astakos_client)
        if verifier is None:
            return {"status": "rejected", "reason": "astakos_verifier_required"}
        now_iso = utc_now(now)

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            row = conn.execute("SELECT * FROM followups WHERE id = ?", (followup_id,)).fetchone()
            if row is None:
                return {"status": "rejected", "reason": "not_found"}
            fu = dict(row)
            ok, reason = can_access_followup(ctx, fu, channel=channel)
            if not ok:
                return {"status": "rejected", "reason": reason}

            fact_snap = verifier.get_fact_lineage_snapshot(
                clean_fact_id,
                ctx,
                delivery_channel=fu["delivery_channel"],
            )
            if fact_snap is None:
                return {"status": "rejected", "reason": "fact_not_found_or_unauthorized"}

            link_ok, link_reason = can_link_fact(ctx, fact_snap, followup=fu, role=role)
            if not link_ok:
                return {"status": "rejected", "reason": link_reason}

            auth_rev = int(fact_snap["revision"])
            if fact_revision is not None and auth_rev != fact_revision:
                return {"status": "rejected", "reason": "fact_revision_mismatch"}

            conn.execute(
                """
                INSERT OR IGNORE INTO followup_fact_links (followup_id, fact_id, role, fact_revision, linked_at_utc)
                VALUES (?, ?, ?, ?, ?)
                """,
                (followup_id, clean_fact_id, role, auth_rev, now_iso),
            )
            return {
                "status": "linked",
                "followup_id": followup_id,
                "fact_id": clean_fact_id,
                "role": role,
                "fact_revision": auth_rev,
            }

        return self._write_tx("add_fact_link", _tx)

    def get_fact_links(
        self,
        followup_id: str,
        *,
        ctx: BridgeAccessContext,
        channel: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        if self.get_followup(followup_id, ctx=ctx, channel=channel) is None:
            return []
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM followup_fact_links WHERE followup_id = ? ORDER BY linked_at_utc ASC, role ASC",
                (followup_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_events(
        self,
        followup_id: str,
        *,
        ctx: BridgeAccessContext,
        channel: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        if self.get_followup(followup_id, ctx=ctx, channel=channel) is None:
            return []
        safe_limit = max(1, min(1000, int(limit)))
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM followup_events WHERE followup_id = ? ORDER BY id ASC LIMIT ?",
                (followup_id, safe_limit),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["detail"] = json.loads(d.get("detail_json") or "{}")
            except Exception:
                d["detail"] = {}
            out.append(d)
        return out

    def has_pending_restore_divergence(
        self,
        followup_id: str,
        *,
        ctx: BridgeAccessContext,
        channel: Optional[str] = None,
    ) -> bool:
        """Return True if an authorized open follow-up has an unresolved restore divergence hold."""
        fu = self.get_followup(followup_id, ctx=ctx, channel=channel)
        if fu is None or str(fu.get("status") or "") in TERMINAL_STATUSES:
            return False
        marker_events = (
            "ASTAKOS_RESTORE_DETECTED",
            "RESTORE_DIVERGENCE_RESOLVED",
            "RESTORE_DIVERGENCE_RESOLVED_RESCHEDULED",
            "RESTORE_DIVERGENCE_RESOLVED_NEEDS_RECHECK",
            "RESTORE_DIVERGENCE_RESOLVED_FUTURE_VALID",
            "RESTORE_DIVERGENCE_CANCELLED",
            "REBIND_RESOLVED",
            "REBIND_RESOLVED_RESCHEDULED",
            "REBIND_RESOLVED_NEEDS_RECHECK",
            "REBIND_RESOLVED_FUTURE_VALID",
            "STRUCTURED_STATUS_COMPLETED",
            "STRUCTURED_STATUS_CANCELLED",
            "DEADLINE_EXPIRED",
            "FACT_FORGOTTEN",
            "COMPLETED",
            "CANCELLED",
            "EXPIRED",
        )
        placeholders = ",".join("?" for _ in marker_events)
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT event_type FROM followup_events
                WHERE followup_id = ? AND event_type IN ({placeholders})
                ORDER BY id DESC
                LIMIT 1
                """,
                (followup_id, *marker_events),
            ).fetchone()
        return row is not None and str(row["event_type"] or "") == "ASTAKOS_RESTORE_DETECTED"

    def _check_cas_and_lease_tx(
        self,
        conn: sqlite3.Connection,
        cur: Dict[str, Any],
        now_iso: str,
        *,
        expected_bound_fact_id: Optional[str],
        expected_bound_revision: Optional[int],
        expected_status: Optional[str],
        expected_state_version: Optional[int],
        respect_active_lease: bool,
        actor: str,
        source_channel: str,
    ) -> Optional[Dict[str, Any]]:
        if expected_bound_fact_id is not None and str(cur["bound_fact_id"]) != str(expected_bound_fact_id):
            return {
                "status": "rejected",
                "reason": "cas_conflict",
                "field": "bound_fact_id",
                "current_status": cur["status"],
                "current_state_version": int(cur.get("state_version") or 1),
            }
        if expected_bound_revision is not None and int(cur["bound_revision"]) != int(expected_bound_revision):
            return {
                "status": "rejected",
                "reason": "cas_conflict",
                "field": "bound_revision",
                "current_status": cur["status"],
                "current_state_version": int(cur.get("state_version") or 1),
            }
        if expected_status is not None and str(cur["status"]) != str(expected_status):
            return {
                "status": "rejected",
                "reason": "cas_conflict",
                "field": "status",
                "current_status": cur["status"],
                "current_state_version": int(cur.get("state_version") or 1),
            }
        if expected_state_version is not None and int(cur.get("state_version") or 1) != int(expected_state_version):
            return {
                "status": "rejected",
                "reason": "cas_conflict",
                "field": "state_version",
                "current_status": cur["status"],
                "current_state_version": int(cur.get("state_version") or 1),
            }

        if respect_active_lease:
            lease_active = bool(
                cur.get("lease_owner")
                and cur.get("lease_until_utc")
                and str(cur["lease_until_utc"]) > now_iso
            )
            in_flight = conn.execute(
                "SELECT attempt_id FROM delivery_attempts WHERE followup_id = ? AND status = 'claimed' LIMIT 1",
                (cur["id"],),
            ).fetchone()
            if in_flight is not None:
                if lease_active:
                    return {
                        "status": "rejected",
                        "reason": "delivery_attempt_in_flight",
                        "existing_attempt_id": in_flight["attempt_id"],
                    }
                quarantined = self._quarantine_orphaned_claimed_attempts_tx(
                    conn,
                    cur,
                    now_iso,
                    actor=actor,
                    source_channel=source_channel,
                )
                if quarantined is not None:
                    return {
                        "status": "rejected",
                        "reason": "orphaned_attempt_marked_uncertain",
                        "attempt_id": quarantined["attempt_id"],
                        "followup_status": quarantined["followup_status"],
                    }
            if lease_active:
                return {"status": "rejected", "reason": "active_lease_held"}
        return None

    def transition_status(
        self,
        followup_id: str,
        new_status: str,
        *,
        ctx: BridgeAccessContext,
        actor: str,
        event_type: Optional[str] = None,
        source_channel: str = "",
        reason: str = "",
        detail: Optional[Dict[str, Any]] = None,
        curator_log_id: Optional[int] = None,
        channel: Optional[str] = None,
        next_eval_at_utc: Optional[str] = None,
        deadline_utc: Optional[str] = None,
        clear_deadline: bool = False,
        expected_bound_fact_id: Optional[str] = None,
        expected_bound_revision: Optional[int] = None,
        expected_status: Optional[str] = None,
        expected_state_version: Optional[int] = None,
        respect_active_lease: bool = False,
        record_event_if_same_status: bool = False,
        scheduled_review: Optional[bool] = None,
        condition: Optional[Dict[str, Any]] = None,
        now: Optional[datetime] = None,
        verify_bound_fact_unchanged: bool = False,
        expected_fact_snapshot: Optional[Mapping[str, Any]] = None,
        astakos_client: Optional[AstakosReadOnlyClient] = None,
        _candidate_transaction: Optional[sqlite3.Connection] = None,
    ) -> Dict[str, Any]:
        is_grant_reconcile = (
            event_type == "CANDIDATE_GRANT_RECONCILED"
            and condition is not None
            and expected_status is not None
            and new_status == expected_status
            and new_status in {"active", "snoozed", "needs_recheck"}
            and next_eval_at_utc is None
            and deadline_utc is None
            and not clear_deadline
        )
        if _candidate_transaction is not None and (
            _candidate_transaction is not self._conn or not self._conn.in_transaction
            or actor != "m5_policy" or not ctx.scheduled_review_only
            or (new_status not in {"completed", "cancelled", "expired", "needs_recheck"} and not is_grant_reconcile)
        ):
            raise RuntimeError("invalid_candidate_transaction")
        if condition is not None and (_candidate_transaction is None or scheduled_review is not None):
            raise RuntimeError("invalid_candidate_transaction")
        if new_status not in ALL_STATUSES:
            return {"status": "rejected", "reason": "invalid_status"}
        if scheduled_review is not None and (type(scheduled_review) is not bool or ctx.scheduled_review_only):
            return {"status": "rejected", "reason": "invalid_review_enrollment"}
        clean_reason = " ".join(str(reason or "").split())
        try:
            cond_obj = _validated_json_obj(condition) if condition is not None else None
            detail_obj = _validated_json_obj(detail)
            norm_next_eval = (
                normalize_utc_iso(next_eval_at_utc, tz_name="UTC") if next_eval_at_utc is not None else None
            )
            norm_deadline = (
                normalize_utc_iso(deadline_utc, tz_name="UTC") if deadline_utc is not None else None
            )
        except (ValueError, TypeError):
            return {"status": "rejected", "reason": "invalid_detail"}
        if (
            contains_secret(clean_reason)
            or payload_contains_secret(detail_obj)
            or (cond_obj is not None and payload_contains_secret(cond_obj))
        ):
            return {"status": "rejected", "reason": "secret_detected"}

        now_iso = utc_now(now)
        eff_event = event_type or new_status.upper()
        closed_ch = (source_channel or ctx.verified_channel or ctx.origin_channel or "").strip().lower()

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            row = conn.execute("SELECT * FROM followups WHERE id = ?", (followup_id,)).fetchone()
            if row is None:
                return {"status": "rejected", "reason": "not_found"}
            cur = dict(row)
            ok, auth_err = can_access_followup(ctx, cur, channel=channel)
            if not ok:
                return {"status": "rejected", "reason": auth_err}
            guard_err = self._check_cas_and_lease_tx(
                conn,
                cur,
                now_iso,
                expected_bound_fact_id=expected_bound_fact_id,
                expected_bound_revision=expected_bound_revision,
                expected_status=expected_status,
                expected_state_version=expected_state_version,
                respect_active_lease=respect_active_lease,
                actor=actor,
                source_channel=closed_ch,
            )
            if guard_err is not None:
                return guard_err
            old_status = cur["status"]
            if old_status in TERMINAL_STATUSES:
                return {"status": "rejected", "reason": f"terminal_status_immutable:{old_status}"}
            if verify_bound_fact_unchanged:
                verifier = self._resolve_astakos_client(astakos_client)
                if verifier is None:
                    return {"status": "rejected", "reason": "astakos_verifier_required"}
                live_snap = verifier.get_fact_lineage_snapshot(
                    str(cur["bound_fact_id"]),
                    ctx,
                    delivery_channel=str(cur["delivery_channel"]),
                )
                exp_rev = (
                    int(expected_fact_snapshot.get("revision") or 0)
                    if expected_fact_snapshot is not None
                    else int(cur["bound_revision"])
                )
                exp_sha = (
                    str(expected_fact_snapshot.get("content_sha256") or "")
                    if expected_fact_snapshot is not None
                    else str(cur["bound_content_sha256"])
                )
                exp_struct_sha = (
                    str(expected_fact_snapshot.get("structured_sha256") or "")
                    if expected_fact_snapshot is not None
                    else str(cur.get("bound_structured_sha256") or "")
                )
                if (
                    live_snap is None
                    or str(live_snap.get("status") or "") != "active"
                    or int(live_snap.get("revision") or 0) != exp_rev
                    or str(live_snap.get("content_sha256") or "") != exp_sha
                    or (
                        (expected_fact_snapshot is not None or bool(cur.get("bound_structured_sha256")))
                        and str(live_snap.get("structured_sha256") or "") != exp_struct_sha
                    )
                ):
                    return {"status": "rejected", "reason": "bound_fact_changed_before_expiry"}
            if (
                old_status == "uncertain_sent"
                and new_status != "uncertain_sent"
                and new_status not in (TERMINAL_STATUSES | {"needs_rebind_review"})
            ):
                return {"status": "rejected", "reason": "uncertain_sent_requires_manual_resolution"}
            eff_next_eval = norm_next_eval if norm_next_eval is not None else cur["next_eval_at_utc"]
            eff_deadline = None if clear_deadline else (norm_deadline if norm_deadline is not None else cur["deadline_utc"])
            schedule_changed = (
                eff_next_eval != cur["next_eval_at_utc"] or eff_deadline != cur["deadline_utc"]
            )
            # Owner edits and enrollment must not perpetuate an impossible schedule.
            # Do not impede cancellation, unenrollment, or internal lifecycle recovery.
            if (new_status in OPEN_STATUSES and (
                    (schedule_changed and eff_event == "OWNER_SCHEDULE_CHANGED") or scheduled_review is True
                ) and schedule_after_hard_deadline(
                    eff_next_eval, eff_deadline, cur["trigger_kind"], json.loads(cur["condition_json"])
                )):
                return {"status": "rejected", "reason": "evaluation_at_or_after_deadline"}
            enroll_cond = json.loads(cur["condition_json"]) if scheduled_review is not None else {}
            enrollment_changed = scheduled_review is not None and (
                enroll_cond.get("bridge_m4_review") is True
            ) != scheduled_review
            if scheduled_review is not None and "bridge_m5_grant" in enroll_cond:
                enrollment_changed = True
                enroll_cond.pop("bridge_m5_grant")
            if enrollment_changed:
                enroll_cond["bridge_m4_review"] = scheduled_review
                enroll_cond["bridge_m4_enrollment"] = cur["state_version"] + 1
            condition_changed = cond_obj is not None and cond_obj != json.loads(cur["condition_json"])
            if is_grant_reconcile:
                old_cond_obj = json.loads(cur["condition_json"])
                old_rest = {k: v for k, v in old_cond_obj.items() if k not in {"bridge_m5_grant", "bridge_m4_review"}}
                new_rest = {k: v for k, v in (cond_obj or {}).items() if k not in {"bridge_m5_grant", "bridge_m4_review"}}
                if old_rest != new_rest or not str((cond_obj or {}).get("bridge_m5_grant") or "").strip():
                    raise RuntimeError("invalid_candidate_transaction")
            if old_status == new_status and not (
                schedule_changed or record_event_if_same_status or enrollment_changed or condition_changed
            ):
                return {"status": "unchanged", "id": followup_id, "followup_status": old_status}

            clear_lease = new_status in TERMINAL_STATUSES
            lease_owner = None if clear_lease else cur["lease_owner"]
            lease_until = None if clear_lease else cur["lease_until_utc"]
            next_gen = int(cur.get("lease_generation") or 0) + (1 if clear_lease else 0)
            eff_close_reason = clean_reason if new_status in TERMINAL_STATUSES else cur["close_reason"]
            eff_closed_ch = closed_ch if new_status in TERMINAL_STATUSES else cur["closed_from_channel"]

            conn.execute(
                """
                UPDATE followups
                SET status = ?, close_reason = ?, closed_from_channel = ?,
                    next_eval_at_utc = ?, deadline_utc = ?,
                    lease_owner = ?, lease_until_utc = ?, lease_generation = ?,
                    state_version = state_version + 1, updated_at_utc = ?, condition_json = ?
                WHERE id = ?
                """,
                (
                    new_status,
                    eff_close_reason,
                    eff_closed_ch,
                    eff_next_eval,
                    eff_deadline,
                    lease_owner,
                    lease_until,
                    next_gen,
                    now_iso,
                    json.dumps(cond_obj, ensure_ascii=False)
                    if cond_obj is not None
                    else (json.dumps(enroll_cond, ensure_ascii=False) if enrollment_changed else cur["condition_json"]),
                    followup_id,
                ),
            )
            ev_detail = {**detail_obj}
            if clean_reason:
                ev_detail["reason"] = clean_reason
            self._append_event(
                conn,
                followup_id=followup_id,
                event_type=eff_event,
                actor=actor,
                source_channel=closed_ch,
                curator_log_id=curator_log_id,
                old_status=old_status,
                new_status=new_status,
                detail=ev_detail,
                ts_utc=now_iso,
            )
            return {
                "status": "transitioned",
                "id": followup_id,
                "old_status": old_status,
                "new_status": new_status,
            }

        if _candidate_transaction is not None:
            return _tx(_candidate_transaction)
        return self._write_tx("transition_status", _tx)

    def rebind_followup(
        self,
        followup_id: str,
        new_fact_id: str,
        *,
        ctx: BridgeAccessContext,
        actor: str,
        event_type: str = "REBOUND_UPDATE",
        new_status: Optional[str] = "needs_recheck",
        previous_link_role: str = "previous_version",
        intermediate_fact_ids: Sequence[Tuple[str, int]] = (),
        curator_log_id: Optional[int] = None,
        reason: str = "",
        detail: Optional[Dict[str, Any]] = None,
        next_eval_at_utc: Optional[str] = None,
        deadline_utc: Optional[str] = None,
        clear_deadline: bool = False,
        expected_bound_fact_id: Optional[str] = None,
        expected_bound_revision: Optional[int] = None,
        expected_status: Optional[str] = None,
        expected_state_version: Optional[int] = None,
        expected_target_revision: Optional[int] = None,
        expected_target_sha256: Optional[str] = None,
        expected_target_structured_sha256: Optional[str] = None,
        respect_active_lease: bool = False,
        astakos_client: Optional[AstakosReadOnlyClient] = None,
        source_channel: str = "",
        condition: Optional[Dict[str, Any]] = None,
        title: Optional[str] = None,
        now: Optional[datetime] = None,
        extend_send_budget: bool = False,
        _rearm_scope: Optional[CandidateReadScope] = None,
        _rearm_recipient: Optional[str] = None,
        _candidate_transaction: Optional[sqlite3.Connection] = None,
    ) -> Dict[str, Any]:
        """Atomically rebind an open follow-up to a verified replacement Astakos fact with CAS protection."""
        if _candidate_transaction is not None and (
            _candidate_transaction is not self._conn or not self._conn.in_transaction
            or actor != "m5_policy" or not ctx.scheduled_review_only
        ):
            raise RuntimeError("invalid_candidate_transaction")
        if type(extend_send_budget) is not bool or (extend_send_budget and (
            _candidate_transaction is None or not isinstance(_rearm_scope, CandidateReadScope)
            or _rearm_scope.grant != ctx.candidate_grant
            or _rearm_scope.ctx.profile_id != ctx.profile_id
            or _rearm_scope.ctx.owner_user_id != ctx.owner_user_id
            or _rearm_scope.ctx.verified_channel != ctx.verified_channel
            or not isinstance(_rearm_recipient, str)
            or not _rearm_recipient
            or _rearm_recipient != _rearm_recipient.strip()
            or contains_secret(_rearm_recipient)
            or not _rearm_scope.verified_recipient
            or _rearm_recipient != _rearm_scope.verified_recipient
            or not _rearm_recipient.startswith(f"{ctx.verified_channel}:")
            or len(_rearm_recipient) <= len(f"{ctx.verified_channel}:")
        )):
            return {"status": "rejected", "reason": "invalid_send_budget_extension"}
        clean_new_id = str(new_fact_id or "").strip() if isinstance(new_fact_id, str) else ""
        if not clean_new_id or contains_secret(clean_new_id):
            return {"status": "rejected", "reason": "invalid_fact_id"}
        if previous_link_role not in {"previous_version", "merged_source"}:
            return {"status": "rejected", "reason": "invalid_link_role"}
        if new_status is not None and new_status not in (ALL_STATUSES - {"uncertain_sent"}):
            return {"status": "rejected", "reason": "invalid_status"}
        clean_title = " ".join(title.split()) if isinstance(title, str) else None
        if title is not None and (not clean_title or len(clean_title) > 300 or contains_secret(clean_title)):
            return {"status": "rejected", "reason": "invalid_title"}
        clean_event = " ".join(str(event_type or "").split())[:80] or "REBOUND_UPDATE"
        clean_reason = " ".join(str(reason or "").split())
        if contains_secret(clean_event) or contains_secret(str(actor or "")) or contains_secret(clean_reason):
            return {"status": "rejected", "reason": "secret_detected"}
        try:
            cond_obj = _validated_json_obj(condition) if condition is not None else None
            detail_obj = _validated_json_obj(detail)
            norm_next_eval = (
                normalize_utc_iso(next_eval_at_utc, tz_name="UTC") if next_eval_at_utc is not None else None
            )
            norm_deadline = (
                normalize_utc_iso(deadline_utc, tz_name="UTC") if deadline_utc is not None else None
            )
        except (ValueError, TypeError):
            return {"status": "rejected", "reason": "invalid_detail"}
        if payload_contains_secret(detail_obj) or (cond_obj is not None and payload_contains_secret(cond_obj)):
            return {"status": "rejected", "reason": "secret_detected"}

        verifier = self._resolve_astakos_client(astakos_client)
        if verifier is None:
            return {"status": "rejected", "reason": "astakos_verifier_required"}

        now_iso = utc_now(now)
        src_ch = (source_channel or ctx.verified_channel or "").strip().lower()

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            row = conn.execute("SELECT * FROM followups WHERE id = ?", (followup_id,)).fetchone()
            if row is None:
                return {"status": "rejected", "reason": "not_found"}
            fu = dict(row)
            ok, auth_err = can_access_followup(ctx, fu)
            if not ok:
                return {"status": "rejected", "reason": auth_err}
            guard_err = self._check_cas_and_lease_tx(
                conn,
                fu,
                now_iso,
                expected_bound_fact_id=expected_bound_fact_id,
                expected_bound_revision=expected_bound_revision,
                expected_status=expected_status,
                expected_state_version=expected_state_version,
                respect_active_lease=respect_active_lease,
                actor=actor,
                source_channel=src_ch,
            )
            if guard_err is not None:
                return guard_err

            old_status = str(fu["status"])
            if old_status in TERMINAL_STATUSES:
                return {"status": "rejected", "reason": f"terminal_status_immutable:{old_status}"}
            if old_status == "uncertain_sent":
                return {"status": "rejected", "reason": "followup_uncertain_immutable"}

            target = verifier.get_authorized_fact(
                clean_new_id,
                ctx,
                delivery_channel=fu["delivery_channel"],
                now=now,
            )
            if target is None:
                return {"status": "rejected", "reason": "target_fact_unauthorized"}
            bind_ok, bind_err = can_bind_fact(ctx, target, delivery_channel=fu["delivery_channel"])
            if not bind_ok:
                return {"status": "rejected", "reason": bind_err}
            if _candidate_transaction is not None and target.get("verification_state") != "user_confirmed":
                return {"status": "rejected", "reason": "candidate_source_changed"}

            auth_id = str(target.get("id") or "").strip()
            auth_content = target.get("content")
            if not auth_id or not isinstance(auth_content, str) or not auth_content.strip():
                return {"status": "rejected", "reason": "missing_fact_content"}
            auth_rev = target.get("revision")
            if type(auth_rev) is not int or auth_rev < 1:
                return {"status": "rejected", "reason": "invalid_fact_revision"}
            auth_sha = content_sha256(auth_content)
            if str(target.get("content_sha256") or "") != auth_sha:
                return {"status": "rejected", "reason": "content_hash_mismatch"}
            auth_struct_sha = str(target.get("structured_sha256") or "").strip()
            if expected_target_revision is not None and auth_rev != int(expected_target_revision):
                return {"status": "rejected", "reason": "target_fact_stale"}
            if expected_target_sha256 is not None and auth_sha != str(expected_target_sha256):
                return {"status": "rejected", "reason": "target_fact_stale"}
            if expected_target_structured_sha256 is not None and auth_struct_sha != str(expected_target_structured_sha256):
                return {"status": "rejected", "reason": "target_fact_stale"}

            auth_vis = normalize_visibility(target.get("visibility"), target.get("scope"))
            if auth_vis not in BRIDGE_VISIBILITIES:
                return {"status": "rejected", "reason": "unknown_visibility"}
            auth_app_ch, app_ch_ok = _norm_fact_channel(target.get("applicable_channel"))
            if not app_ch_ok:
                return {"status": "rejected", "reason": "invalid_fact_applicable_channel"}
            auth_slot = str(target.get("slot_key") or "").strip()
            auth_origin_ch = str(target.get("origin_channel") or "").strip().lower()
            auth_entity = str(target.get("entity") or "").strip()
            auth_attribute = str(target.get("attribute") or "").strip()
            raw_vf = target.get("valid_from")
            raw_vu = target.get("valid_until")
            try:
                auth_vf = normalize_utc_iso(str(raw_vf), tz_name="UTC") if raw_vf else None
                auth_vu = normalize_utc_iso(str(raw_vu), tz_name="UTC") if raw_vu else None
            except (ValueError, TypeError):
                return {"status": "rejected", "reason": "invalid_fact_valid_until"}

            if contains_secret(auth_content) or contains_secret(auth_slot):
                return {"status": "rejected", "reason": "secret_detected"}

            old_bound_id = str(fu["bound_fact_id"])
            old_bound_rev = int(fu["bound_revision"])

            # Re-verify every intermediate fact link against Astakos before writing
            verified_mids: List[Tuple[str, int]] = []
            for mid_id, _mid_rev in intermediate_fact_ids:
                clean_mid = str(mid_id or "").strip()
                if not clean_mid or clean_mid == auth_id or clean_mid == old_bound_id:
                    continue
                mid_snap = verifier.get_fact_lineage_snapshot(
                    clean_mid,
                    ctx,
                    delivery_channel=fu["delivery_channel"],
                )
                if mid_snap is None:
                    return {"status": "rejected", "reason": "unauthorized_intermediate_fact"}
                link_ok, _ = can_link_fact(ctx, mid_snap, followup=fu, role="previous_version")
                if not link_ok:
                    return {"status": "rejected", "reason": "unauthorized_intermediate_fact"}
                verified_mids.append((clean_mid, max(1, int(mid_snap.get("revision") or 1))))

            eff_status = new_status if new_status is not None else old_status
            if extend_send_budget:
                from .candidate_rules import confirmed_recheck_anchor, confirmed_reschedule_anchor

                if not fu["last_sent_msg_id"] or not fu["last_sent_at_utc"]:
                    return {"status": "rejected", "reason": "invalid_send_budget_extension"}
                if not _rearm_recipient.startswith(f"{fu['delivery_channel']}:"):
                    return {"status": "rejected", "reason": "invalid_send_budget_extension"}
                raw_fu_cond = json.loads(fu.get("condition_json") or "{}")
                fu_cond = raw_fu_cond if isinstance(raw_fu_cond, dict) else {}
                stored_recip = str(fu_cond.get("recipient") or "").strip()
                if stored_recip and stored_recip != _rearm_recipient:
                    return {"status": "rejected", "reason": "invalid_send_budget_extension"}
                attempt_started_at = successful_attempt_started_at(conn, fu, _rearm_recipient)
                if attempt_started_at is None:
                    return {"status": "rejected", "reason": "invalid_send_budget_extension"}

                # Independently reread the same bounded, owner-granted
                # structured lineage used by candidate reconciliation.
                def read_rearm_fact(fid):
                    return verifier.get_candidate_fact(
                        replace(_rearm_scope, fact_ids=frozenset({fid})), fid,
                        allow_unscoped_lineage=True,
                    )

                current = read_rearm_fact(auth_id)
                tick_at = datetime.fromisoformat(now_iso)
                lineage_ok = (
                    current is not None
                    and current["revision"] == auth_rev
                    and current["structured_sha256"] == auth_struct_sha
                )
                requested_at = (
                    confirmed_recheck_anchor(
                        current, fu, tick_at, read_rearm_fact,
                        attempt_started_at=attempt_started_at,
                    )
                    if lineage_ok else None
                )
                reschedule_sig = (
                    confirmed_reschedule_anchor(
                        current, fu, tick_at, read_rearm_fact,
                        attempt_started_at=attempt_started_at,
                    )
                    if requested_at is None and lineage_ok else None
                )
                if requested_at is not None:
                    if norm_next_eval is None or datetime.fromisoformat(norm_next_eval) != max(tick_at, requested_at):
                        return {"status": "rejected", "reason": "invalid_send_budget_extension"}
                elif reschedule_sig is None or norm_next_eval is None or datetime.fromisoformat(norm_next_eval) < tick_at:
                    return {"status": "rejected", "reason": "invalid_send_budget_extension"}
            if extend_send_budget:
                try:
                    raw_fu_cond_cap = json.loads(fu.get("condition_json") or "{}")
                    cond_ok = isinstance(raw_fu_cond_cap, dict)
                    fu_cond_cap = raw_fu_cond_cap if cond_ok else {}
                except (ValueError, TypeError):
                    cond_ok = False
                    fu_cond_cap = {}
                acct = self._lifetime_delivery_account_tx(
                    conn,
                    profile_id=str(fu["profile_id"]),
                    owner_user_id=str(fu["owner_user_id"]),
                    delivery_channel=str(fu["delivery_channel"]),
                    dedup_key=str(fu["dedup_key"]),
                    predecessor_followup_id=str(fu_cond_cap.get("predecessor_followup_id") or "").strip() or None,
                    followup_id=str(fu["id"]),
                )
                if not cond_ok or acct.exhausted:
                    return {"status": "rejected", "reason": "invalid_send_budget_extension"}
            rearm_status_ok = (
                old_status == "active"
                or (old_status == "needs_recheck" and actor == "m5_policy" and _is_race_induced_needs_recheck_tx(conn, str(fu["id"])))
            )
            if extend_send_budget and (
                not rearm_status_ok or eff_status != "active"
                or target.get("verification_state") != "user_confirmed"
                or int(fu["sends_count"]) != int(fu["max_sends"])
                or int(fu["max_sends"]) >= LIFETIME_MAX_SENDS
                or not fu["last_sent_revision"] or auth_rev <= int(fu["last_sent_revision"])
                or auth_id == fu["last_sent_fact_id"]
                or norm_next_eval is None
                or datetime.fromisoformat(norm_next_eval) < datetime.fromisoformat(now_iso)
            ):
                return {"status": "rejected", "reason": "invalid_send_budget_extension"}
            eff_next_eval = norm_next_eval if norm_next_eval is not None else fu["next_eval_at_utc"]
            eff_deadline = None if clear_deadline else (norm_deadline if norm_deadline is not None else fu["deadline_utc"])
            eff_close_reason = clean_reason if eff_status in TERMINAL_STATUSES else fu["close_reason"]
            eff_closed_ch = src_ch if eff_status in TERMINAL_STATUSES else fu["closed_from_channel"]

            conn.execute(
                """
                UPDATE followups
                SET bound_fact_id = ?, bound_revision = ?, bound_slot_key = ?,
                    bound_content_sha256 = ?, bound_valid_from_utc = ?, bound_valid_until_utc = ?,
                    bound_structured_sha256 = ?, bound_entity = ?, bound_attribute = ?,
                    visibility = ?, applicable_channel = ?, origin_channel = ?,
                    status = ?, close_reason = ?, closed_from_channel = ?,
                    next_eval_at_utc = ?, deadline_utc = ?, condition_json = ?,
                    title = COALESCE(?, title), max_sends = max_sends + ?,
                    lease_owner = NULL, lease_until_utc = NULL,
                    lease_generation = lease_generation + 1,
                    state_version = state_version + 1,
                    updated_at_utc = ?
                WHERE id = ?
                """,
                (
                    auth_id,
                    auth_rev,
                    auth_slot,
                    auth_sha,
                    auth_vf,
                    auth_vu,
                    auth_struct_sha,
                    auth_entity,
                    auth_attribute,
                    auth_vis,
                    auth_app_ch,
                    auth_origin_ch,
                    eff_status,
                    eff_close_reason,
                    eff_closed_ch,
                    eff_next_eval,
                    eff_deadline,
                    json.dumps(cond_obj, ensure_ascii=False) if cond_obj is not None else fu["condition_json"],
                    clean_title,
                    int(extend_send_budget),
                    now_iso,
                    followup_id,
                ),
            )

            if old_bound_id != auth_id:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO followup_fact_links (followup_id, fact_id, role, fact_revision, linked_at_utc)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (followup_id, old_bound_id, previous_link_role, old_bound_rev, now_iso),
                )
            for clean_mid, verified_mid_rev in verified_mids:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO followup_fact_links (followup_id, fact_id, role, fact_revision, linked_at_utc)
                    VALUES (?, ?, 'previous_version', ?, ?)
                    """,
                    (followup_id, clean_mid, verified_mid_rev, now_iso),
                )
            conn.execute(
                "DELETE FROM followup_fact_links WHERE followup_id = ? AND role = 'primary' AND fact_id != ?",
                (followup_id, auth_id),
            )
            conn.execute(
                """
                INSERT INTO followup_fact_links (followup_id, fact_id, role, fact_revision, linked_at_utc)
                VALUES (?, ?, 'primary', ?, ?)
                ON CONFLICT(followup_id, fact_id, role) DO UPDATE SET
                    fact_revision = excluded.fact_revision,
                    linked_at_utc = excluded.linked_at_utc
                """,
                (followup_id, auth_id, auth_rev, now_iso),
            )

            ev_detail = {
                **detail_obj,
                "old_fact_id": old_bound_id,
                "new_fact_id": auth_id,
                "old_revision": old_bound_rev,
                "new_revision": auth_rev,
            }
            if clean_reason:
                ev_detail["reason"] = clean_reason
            if extend_send_budget:
                ev_detail["explicit_check_rearmed"] = True
            self._append_event(
                conn,
                followup_id=followup_id,
                event_type=clean_event,
                actor=actor,
                source_channel=src_ch,
                curator_log_id=curator_log_id,
                old_status=old_status,
                new_status=eff_status,
                detail=ev_detail,
                ts_utc=now_iso,
            )
            return {
                "status": "rebound",
                "id": followup_id,
                "old_fact_id": old_bound_id,
                "new_fact_id": auth_id,
                "old_revision": old_bound_rev,
                "new_revision": auth_rev,
                "old_status": old_status,
                "new_status": eff_status,
                "next_eval_at_utc": eff_next_eval,
                "deadline_utc": eff_deadline,
            }

        if _candidate_transaction is not None:
            return _tx(_candidate_transaction)
        return self._write_tx("rebind_followup", _tx)

    def _quarantine_orphaned_claimed_attempts_tx(
        self,
        conn: sqlite3.Connection,
        fu: Dict[str, Any],
        now_iso: str,
        *,
        actor: str,
        source_channel: str = "",
    ) -> Optional[Dict[str, Any]]:
        """Atomically quarantine expired orphaned 'claimed' attempts to uncertain/uncertain_sent."""
        orphaned = conn.execute(
            """
            SELECT attempt_id, worker_id, lease_generation, target_channel
            FROM delivery_attempts
            WHERE followup_id = ? AND status = 'claimed'
            ORDER BY created_at_utc ASC, attempt_id ASC
            """,
            (fu["id"],),
        ).fetchall()
        if not orphaned:
            return None

        attempt_ids = [str(row["attempt_id"]) for row in orphaned]
        conn.execute(
            """
            UPDATE delivery_attempts
            SET status = 'uncertain', error_code = 'lease_expired_uncertain', finished_at_utc = ?
            WHERE followup_id = ? AND status = 'claimed'
            """,
            (now_iso, fu["id"]),
        )
        old_status = str(fu["status"])
        new_status = old_status if old_status in TERMINAL_STATUSES else "uncertain_sent"
        conn.execute(
            """
            UPDATE followups
            SET status = ?, lease_owner = NULL, lease_until_utc = NULL,
                lease_generation = lease_generation + 1,
                state_version = state_version + 1,
                updated_at_utc = ?
            WHERE id = ?
            """,
            (new_status, now_iso, fu["id"]),
        )
        prev_worker = str(fu.get("lease_owner") or orphaned[0]["worker_id"] or "").strip()
        src_ch = (source_channel or str(orphaned[0]["target_channel"] or "")).strip().lower()
        self._append_event(
            conn,
            followup_id=fu["id"],
            event_type="SEND_UNCERTAIN",
            actor=actor,
            source_channel=src_ch,
            old_status=old_status,
            new_status=new_status,
            detail={
                "reason": "lease_expired_with_claimed_attempt",
                "attempt_ids": attempt_ids,
                "previous_worker_id": prev_worker,
                "previous_lease_generation": int(fu.get("lease_generation") or 0),
            },
            ts_utc=now_iso,
        )
        return {
            "attempt_id": attempt_ids[0],
            "attempt_ids": attempt_ids,
            "followup_status": new_status,
        }

    def claim_due_followup(
        self,
        followup_id: str,
        *,
        ctx: BridgeAccessContext,
        worker_id: str,
        lease_seconds: int = 120,
        channel: Optional[str] = None,
        now: Optional[datetime] = None,
        expected_state_version: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Atomically acquire a Windows-safe SQLite lease on a specific due active follow-up."""
        clean_worker = str(worker_id or "").strip()
        if not clean_worker or contains_secret(clean_worker):
            return {"status": "not_claimed", "reason": "invalid_worker_id"}
        if type(lease_seconds) is not int or lease_seconds < 1 or lease_seconds > 3600:
            return {"status": "not_claimed", "reason": "invalid_lease_seconds"}

        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_iso = now_dt.astimezone(timezone.utc).isoformat()
        lease_until_iso = (now_dt.astimezone(timezone.utc) + timedelta(seconds=lease_seconds)).isoformat()

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            row = conn.execute("SELECT * FROM followups WHERE id = ?", (followup_id,)).fetchone()
            if row is None:
                return {"status": "not_claimed", "reason": "not_found"}
            d = dict(row)
            ok, auth_err = can_access_followup(ctx, d, channel=channel)
            if not ok:
                return {"status": "not_claimed", "reason": auth_err}
            if expected_state_version is not None and d["state_version"] != expected_state_version:
                return {"status": "not_claimed", "reason": "stale_state_version"}
            if d["status"] != "active":
                return {"status": "not_claimed", "reason": f"not_active:{d['status']}"}
            if d["next_eval_at_utc"] > now_iso:
                return {"status": "not_claimed", "reason": "not_due"}
            if d["lease_until_utc"] is not None and d["lease_until_utc"] > now_iso:
                return {"status": "not_claimed", "reason": "already_leased"}
            try:
                _lc = json.loads(d.get("condition_json") or "{}")
                _lc_ok = isinstance(_lc, dict)
                _lpred = str(_lc.get("predecessor_followup_id") or "").strip() or None if _lc_ok else None
            except (ValueError, TypeError):
                _lc_ok = False
                _lpred = None
            if (
                not _lc_ok
                or int(d["sends_count"]) >= LIFETIME_MAX_SENDS
                or self._lifetime_delivery_account_tx(
                    conn,
                    profile_id=str(d["profile_id"]),
                    owner_user_id=str(d["owner_user_id"]),
                    delivery_channel=str(d["delivery_channel"]),
                    dedup_key=str(d["dedup_key"]),
                    predecessor_followup_id=_lpred,
                    followup_id=followup_id,
                ).exhausted
            ):
                return {"status": "not_claimed", "reason": "lifetime_send_limit_reached"}

            quarantined = self._quarantine_orphaned_claimed_attempts_tx(
                conn,
                d,
                now_iso,
                actor=clean_worker,
                source_channel=channel or ctx.verified_channel or "",
            )
            if quarantined is not None:
                return {
                    "status": "not_claimed",
                    "reason": "orphaned_attempt_marked_uncertain",
                    "attempt_id": quarantined["attempt_id"],
                    "followup_status": quarantined["followup_status"],
                }

            new_gen = int(d.get("lease_generation") or 0) + 1
            cur = conn.execute(
                """
                UPDATE followups
                SET lease_owner = ?, lease_until_utc = ?,
                    lease_generation = lease_generation + 1,
                    state_version = state_version + 1,
                    updated_at_utc = ?
                WHERE id = ?
                  AND status = 'active'
                  AND next_eval_at_utc <= ?
                  AND (lease_until_utc IS NULL OR lease_until_utc <= ?)
                """,
                (clean_worker, lease_until_iso, now_iso, followup_id, now_iso, now_iso),
            )
            if cur.rowcount != 1:
                return {"status": "not_claimed", "reason": "already_leased"}

            self._append_event(
                conn,
                followup_id=followup_id,
                event_type="CLAIMED",
                actor=clean_worker,
                source_channel=(channel or ctx.verified_channel or "").strip().lower(),
                old_status="active",
                new_status="active",
                detail={
                    "worker_id": clean_worker,
                    "lease_generation": new_gen,
                    "lease_until_utc": lease_until_iso,
                },
                ts_utc=now_iso,
            )
            return {
                "status": "claimed",
                "id": followup_id,
                "worker_id": clean_worker,
                "lease_generation": new_gen,
                "lease_until_utc": lease_until_iso,
            }

        return self._write_tx("claim_due_followup", _tx)

    def claim_next_due(
        self,
        *,
        ctx: BridgeAccessContext,
        worker_id: str,
        delivery_channel: Optional[str] = None,
        lease_seconds: int = 120,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Atomically pick and claim the earliest due unleased follow-up for this caller."""
        clean_worker = str(worker_id or "").strip()
        if not clean_worker or contains_secret(clean_worker):
            return {"status": "not_claimed", "reason": "invalid_worker_id"}
        if not ctx.profile_id or not ctx.owner_user_id:
            return {"status": "not_claimed", "reason": "missing_owner_identity"}
        caller_ch = _norm_channel(ctx.verified_channel)
        if caller_ch is None:
            return {"status": "not_claimed", "reason": "missing_or_invalid_verified_channel"}
        req_deliv: Optional[str] = None
        if delivery_channel is not None:
            req_deliv = _norm_channel(delivery_channel)
            if req_deliv is None:
                return {"status": "not_claimed", "reason": "invalid_delivery_channel"}
        if type(lease_seconds) is not int or lease_seconds < 1 or lease_seconds > 3600:
            return {"status": "not_claimed", "reason": "invalid_lease_seconds"}

        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_iso = now_dt.astimezone(timezone.utc).isoformat()
        lease_until_iso = (now_dt.astimezone(timezone.utc) + timedelta(seconds=lease_seconds)).isoformat()

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            extra_sql = ""
            ch_args: List[Any] = []
            if req_deliv is not None and req_deliv != caller_ch:
                ch_sql = "applicable_channel IS NULL"
            else:
                ch_sql = "(applicable_channel IS NULL OR applicable_channel = ?)"
                ch_args.append(caller_ch)
            if req_deliv is not None:
                extra_sql = " AND delivery_channel = ?"
                ch_args.append(req_deliv)

            rows = conn.execute(
                f"""
                SELECT * FROM followups
                WHERE profile_id = ?
                  AND owner_user_id = ?
                  AND status = 'active'
                  AND next_eval_at_utc <= ?
                  AND (lease_until_utc IS NULL OR lease_until_utc <= ?)
                  AND {ch_sql}{extra_sql}
                ORDER BY next_eval_at_utc ASC, created_at_utc ASC, id ASC
                LIMIT 50
                """,
                (ctx.profile_id, ctx.owner_user_id, now_iso, now_iso, *ch_args),
            ).fetchall()
            for r in rows:
                d = dict(r)
                if not can_access_followup(ctx, d, channel=req_deliv)[0]:
                    continue
                quarantined = self._quarantine_orphaned_claimed_attempts_tx(
                    conn,
                    d,
                    now_iso,
                    actor=clean_worker,
                    source_channel=caller_ch,
                )
                if quarantined is not None:
                    continue
                try:
                    _sc = json.loads(d.get("condition_json") or "{}")
                    _sc_ok = isinstance(_sc, dict)
                    _spred = str(_sc.get("predecessor_followup_id") or "").strip() or None if _sc_ok else None
                except (ValueError, TypeError):
                    _sc_ok = False
                    _spred = None
                if (
                    not _sc_ok
                    or int(d["sends_count"]) >= LIFETIME_MAX_SENDS
                    or self._lifetime_delivery_account_tx(
                        conn,
                        profile_id=str(d["profile_id"]),
                        owner_user_id=str(d["owner_user_id"]),
                        delivery_channel=str(d["delivery_channel"]),
                        dedup_key=str(d["dedup_key"]),
                        predecessor_followup_id=_spred,
                        followup_id=str(d["id"]),
                    ).exhausted
                ):
                    continue
                new_gen = int(d.get("lease_generation") or 0) + 1
                cur = conn.execute(
                    """
                    UPDATE followups
                    SET lease_owner = ?, lease_until_utc = ?,
                        lease_generation = lease_generation + 1,
                        state_version = state_version + 1,
                        updated_at_utc = ?
                    WHERE id = ?
                      AND status = 'active'
                      AND next_eval_at_utc <= ?
                      AND (lease_until_utc IS NULL OR lease_until_utc <= ?)
                    """,
                    (clean_worker, lease_until_iso, now_iso, d["id"], now_iso, now_iso),
                )
                if cur.rowcount == 1:
                    self._append_event(
                        conn,
                        followup_id=d["id"],
                        event_type="CLAIMED",
                        actor=clean_worker,
                        source_channel=caller_ch,
                        old_status="active",
                        new_status="active",
                        detail={
                            "worker_id": clean_worker,
                            "lease_generation": new_gen,
                            "lease_until_utc": lease_until_iso,
                        },
                        ts_utc=now_iso,
                    )
                    return {
                        "status": "claimed",
                        "id": d["id"],
                        "worker_id": clean_worker,
                        "lease_generation": new_gen,
                        "lease_until_utc": lease_until_iso,
                    }
            return {"status": "none_due"}

        return self._write_tx("claim_next_due", _tx)

    def release_lease(
        self,
        followup_id: str,
        *,
        ctx: BridgeAccessContext,
        worker_id: str,
        lease_generation: Optional[int] = None,
        channel: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        clean_worker = str(worker_id or "").strip()
        if not clean_worker:
            return {"status": "rejected", "reason": "invalid_worker_id"}
        if lease_generation is not None and (type(lease_generation) is not int or lease_generation < 1):
            return {"status": "rejected", "reason": "invalid_lease_generation"}
        now_iso = utc_now(now)

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            row = conn.execute("SELECT * FROM followups WHERE id = ?", (followup_id,)).fetchone()
            if row is None:
                return {"status": "rejected", "reason": "not_found"}
            d = dict(row)
            ok, auth_err = can_access_followup(ctx, d, channel=channel)
            if not ok:
                return {"status": "rejected", "reason": auth_err}
            if d["lease_owner"] != clean_worker:
                return {"status": "rejected", "reason": "not_lease_owner"}
            if lease_generation is not None and int(d.get("lease_generation") or 0) != lease_generation:
                return {"status": "rejected", "reason": "stale_lease_generation"}
            if not d["lease_until_utc"] or d["lease_until_utc"] <= now_iso:
                return {"status": "rejected", "reason": "lease_expired"}
            in_flight = conn.execute(
                "SELECT attempt_id FROM delivery_attempts WHERE followup_id = ? AND status = 'claimed' LIMIT 1",
                (followup_id,),
            ).fetchone()
            if in_flight is not None:
                return {
                    "status": "rejected",
                    "reason": "delivery_attempt_in_flight",
                    "existing_attempt_id": in_flight["attempt_id"],
                }
            cur = conn.execute(
                """
                UPDATE followups
                SET lease_owner = NULL, lease_until_utc = NULL,
                    lease_generation = lease_generation + 1,
                    state_version = state_version + 1,
                    updated_at_utc = ?
                WHERE id = ? AND lease_owner = ? AND lease_generation = ?
                """,
                (now_iso, followup_id, clean_worker, int(d.get("lease_generation") or 0)),
            )
            if cur.rowcount != 1:
                return {"status": "rejected", "reason": "not_lease_owner"}
            return {"status": "released", "id": followup_id}

        return self._write_tx("release_lease", _tx)

    def reclaim_expired_leases(
        self, *, now: Optional[datetime] = None, defer_dispatched_reservations: bool = False,
        recover_live_dispatch: Optional[Tuple[str, str]] = None,
    ) -> int:
        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_dt = now_dt.astimezone(timezone.utc)
        now_iso = now_dt.isoformat()

        def _tx(conn: sqlite3.Connection) -> int:
            expired_rows = conn.execute(
                """
                SELECT * FROM followups
                WHERE lease_until_utc IS NOT NULL AND lease_until_utc <= ?
                ORDER BY lease_until_utc ASC, id ASC
                """,
                (now_iso,),
            ).fetchall()
            reclaimed_count = 0
            for row in expired_rows:
                fu = dict(row)
                quarantined = self._quarantine_orphaned_claimed_attempts_tx(
                    conn,
                    fu,
                    now_iso,
                    actor="lease_reclaimer",
                )
                if quarantined is None:
                    conn.execute(
                        """
                        UPDATE followups
                        SET lease_owner = NULL, lease_until_utc = NULL,
                            lease_generation = lease_generation + 1,
                            state_version = state_version + 1,
                            updated_at_utc = ?
                        WHERE id = ?
                        """,
                        (now_iso, fu["id"]),
                    )
                    self._append_event(
                        conn,
                        followup_id=fu["id"],
                        event_type="LEASE_EXPIRED_RECLAIMED",
                        actor="lease_reclaimer",
                        source_channel="",
                        old_status=fu["status"],
                        new_status=fu["status"],
                        detail={
                            "previous_worker_id": fu["lease_owner"],
                            "previous_lease_generation": int(fu.get("lease_generation") or 0),
                        },
                        ts_utc=now_iso,
                    )
                reclaimed_count += 1

            expired_res = conn.execute(
                """
                SELECT * FROM owner_delivery_reservations
                WHERE status IN ('reserved', 'dispatched') AND lease_until_utc <= ?
                ORDER BY lease_until_utc ASC
                """,
                (now_iso,),
            ).fetchall()
            for rrow in expired_res:
                if defer_dispatched_reservations and rrow["status"] == "dispatched":
                    identity = (rrow["profile_id"], rrow["owner_user_id"])
                    if identity != recover_live_dispatch or not rrow["worker_id"].startswith("bridge-live-"):
                        continue
                new_st = "quarantined" if str(rrow["status"]) == "dispatched" else "released"
                conn.execute(
                    """
                    UPDATE owner_delivery_reservations
                    SET status = ?, reservation_gen = reservation_gen + 1, updated_at_utc = ?
                    WHERE profile_id = ? AND owner_user_id = ? AND reservation_gen = ?
                    """,
                    (
                        new_st,
                        now_iso,
                        rrow["profile_id"],
                        rrow["owner_user_id"],
                        int(rrow["reservation_gen"]),
                    ),
                )
                if new_st == "quarantined":
                    self._set_last_send_ts_tx(
                        conn,
                        str(rrow["profile_id"]),
                        str(rrow["owner_user_id"]),
                        now_dt.timestamp(),
                    )
                reclaimed_count += 1
            return reclaimed_count

        return int(self._write_tx("reclaim_expired_leases", _tx))

    def claim_delivery_attempt(
        self,
        followup_id: str,
        *,
        ctx: BridgeAccessContext,
        worker_id: str,
        idempotency_key: str,
        bound_fact_id: str,
        bound_revision: int,
        target_channel: str,
        target_recipient: str = "",
        lease_generation: Optional[int] = None,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Atomically enforce delivery lifecycle invariants and claim a unique delivery attempt."""
        clean_worker = str(worker_id or "").strip() if isinstance(worker_id, str) else ""
        clean_key = str(idempotency_key or "").strip() if isinstance(idempotency_key, str) else ""
        clean_ch = str(target_channel or "").strip().lower()
        clean_fact_id = str(bound_fact_id or "").strip()
        clean_recip = str(target_recipient or "").strip()[:160]
        if (
            not clean_worker
            or contains_secret(clean_worker)
            or not clean_key
            or contains_secret(clean_key)
            or contains_secret(clean_recip)
            or clean_ch not in APPLICABLE_CHANNELS
            or not clean_fact_id
            or type(bound_revision) is not int
            or bound_revision < 1
            or (lease_generation is not None and (type(lease_generation) is not int or lease_generation < 1))
        ):
            return {"status": "rejected", "reason": "invalid_delivery_attempt_args"}
        now_iso = utc_now(now)
        attempt_id = uuid4().hex

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            row = conn.execute("SELECT * FROM followups WHERE id = ?", (followup_id,)).fetchone()
            if row is None:
                return {"status": "rejected", "reason": "not_found"}
            d = dict(row)
            ok, auth_err = can_access_followup(ctx, d, channel=clean_ch)
            if not ok:
                return {"status": "rejected", "reason": auth_err}

            existing = conn.execute(
                "SELECT attempt_id, followup_id, status, message_id FROM delivery_attempts WHERE idempotency_key = ?",
                (clean_key,),
            ).fetchone()
            if existing is not None:
                if existing["followup_id"] != followup_id:
                    return {"status": "rejected", "reason": "idempotency_key_conflict"}
                return {
                    "status": "duplicate_attempt",
                    "existing_attempt_id": existing["attempt_id"],
                    "existing_status": existing["status"],
                    "message_id": existing["message_id"],
                }

            if d["status"] != "active":
                return {"status": "rejected", "reason": f"followup_not_deliverable:{d['status']}"}
            if int(d["sends_count"]) >= LIFETIME_MAX_SENDS:
                return {"status": "rejected", "reason": "lifetime_send_limit_reached"}
            try:
                _ac = json.loads(d.get("condition_json") or "{}")
                _ac_ok = isinstance(_ac, dict)
                _apred = str(_ac.get("predecessor_followup_id") or "").strip() or None if _ac_ok else None
            except (ValueError, TypeError):
                _ac_ok = False
                _apred = None
            if (
                not _ac_ok
                or self._lifetime_delivery_account_tx(
                    conn,
                    profile_id=str(d["profile_id"]),
                    owner_user_id=str(d["owner_user_id"]),
                    delivery_channel=str(d["delivery_channel"]),
                    dedup_key=str(d["dedup_key"]),
                    predecessor_followup_id=_apred,
                    followup_id=followup_id,
                ).exhausted
            ):
                return {"status": "rejected", "reason": "lifetime_send_limit_reached"}
            if int(d["sends_count"]) >= int(d["max_sends"]):
                return {"status": "rejected", "reason": "max_sends_reached"}
            if clean_ch != d["delivery_channel"]:
                return {"status": "rejected", "reason": "target_channel_mismatch"}
            if clean_fact_id != d["bound_fact_id"]:
                return {"status": "rejected", "reason": "bound_fact_id_mismatch"}
            if bound_revision != int(d["bound_revision"]):
                return {"status": "rejected", "reason": "bound_revision_mismatch"}
            if d["lease_owner"] != clean_worker:
                return {"status": "rejected", "reason": "lease_not_held"}
            if not d["lease_until_utc"] or d["lease_until_utc"] <= now_iso:
                return {"status": "rejected", "reason": "lease_expired"}
            cur_gen = int(d.get("lease_generation") or 0)
            if lease_generation is not None and cur_gen != lease_generation:
                return {"status": "rejected", "reason": "stale_lease_generation"}

            in_flight = conn.execute(
                "SELECT attempt_id FROM delivery_attempts WHERE followup_id = ? AND status = 'claimed' LIMIT 1",
                (followup_id,),
            ).fetchone()
            if in_flight is not None:
                return {
                    "status": "rejected",
                    "reason": "delivery_attempt_in_flight",
                    "existing_attempt_id": in_flight["attempt_id"],
                }

            uncertain_att = conn.execute(
                "SELECT attempt_id FROM delivery_attempts WHERE followup_id = ? AND status = 'uncertain' LIMIT 1",
                (followup_id,),
            ).fetchone()
            if uncertain_att is not None:
                return {
                    "status": "rejected",
                    "reason": "uncertain_delivery_exists",
                    "existing_attempt_id": uncertain_att["attempt_id"],
                }

            try:
                conn.execute(
                    """
                    INSERT INTO delivery_attempts (
                        attempt_id, followup_id, idempotency_key, bound_fact_id,
                        bound_revision, target_channel, target_recipient, worker_id, lease_generation,
                        status, created_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'claimed', ?)
                    """,
                    (
                        attempt_id,
                        followup_id,
                        clean_key,
                        clean_fact_id,
                        bound_revision,
                        clean_ch,
                        clean_recip,
                        clean_worker,
                        cur_gen,
                        now_iso,
                    ),
                )
            except sqlite3.IntegrityError:
                dup = conn.execute(
                    "SELECT attempt_id, followup_id, status, message_id FROM delivery_attempts WHERE idempotency_key = ?",
                    (clean_key,),
                ).fetchone()
                if dup is not None and dup["followup_id"] != followup_id:
                    return {"status": "rejected", "reason": "idempotency_key_conflict"}
                return {
                    "status": "duplicate_attempt",
                    "existing_attempt_id": dup["attempt_id"] if dup else None,
                    "existing_status": dup["status"] if dup else None,
                    "message_id": dup["message_id"] if dup else None,
                }
            return {
                "status": "claimed",
                "attempt_id": attempt_id,
                "followup_id": followup_id,
                "worker_id": clean_worker,
                "lease_generation": cur_gen,
            }

        return self._write_tx("claim_delivery_attempt", _tx)

    def finalize_delivery_attempt(
        self,
        attempt_id: str,
        *,
        status: str,
        ctx: BridgeAccessContext,
        worker_id: str,
        lease_generation: Optional[int] = None,
        message_id: Optional[str] = None,
        error_code: Optional[str] = None,
        summary: str = "",
        actor: str = "delivery",
        record_cooldown: bool = True,
        now: Optional[datetime] = None,
        batch_position: Optional[Tuple[int, int]] = None,
        message_sha256: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Atomically record delivery receipt/outcome with mandatory worker ownership and lease fencing."""
        if batch_position is not None and (
            not isinstance(batch_position, tuple) or len(batch_position) != 2
            or any(type(v) is not int for v in batch_position)
            or not 1 <= batch_position[0] <= batch_position[1] <= 20
        ):
            return {"status": "rejected", "reason": "invalid_batch_position"}
        if message_sha256 is not None and (
            not isinstance(message_sha256, str) or re.fullmatch(r"[0-9a-f]{64}", message_sha256) is None
        ):
            return {"status": "rejected", "reason": "invalid_message_sha256"}
        if status not in {"sent", "refused", "failed", "uncertain"}:
            return {"status": "rejected", "reason": "invalid_delivery_status"}
        if worker_id is None:
            return {"status": "rejected", "reason": "missing_worker_id"}
        if not isinstance(worker_id, str):
            return {"status": "rejected", "reason": "invalid_worker_id"}
        clean_worker = worker_id.strip()
        if not clean_worker or contains_secret(clean_worker):
            return {"status": "rejected", "reason": "invalid_worker_id"}
        if lease_generation is not None and (type(lease_generation) is not int or lease_generation < 1):
            return {"status": "rejected", "reason": "invalid_lease_generation"}
        if status == "sent":
            clean_msg_id, msg_err = validate_transport_message_id(message_id)
            if clean_msg_id is None:
                err_out = "secret_detected" if msg_err == "secret_in_message_id" else (msg_err or "sent_requires_message_id")
                return {"status": "rejected", "reason": err_out}
        else:
            clean_msg_id = str(message_id or "").strip() or None
        clean_err = redact_secrets(str(error_code or "").strip())[:120] or None
        clean_sum = redact_secrets(" ".join(str(summary or "").split()))[:240]
        if contains_secret(clean_msg_id or "") or contains_secret(clean_err or "") or contains_secret(clean_sum):
            return {"status": "rejected", "reason": "secret_detected"}
        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_dt = now_dt.astimezone(timezone.utc)
        now_iso = now_dt.isoformat()

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            att = conn.execute(
                "SELECT * FROM delivery_attempts WHERE attempt_id = ?",
                (attempt_id,),
            ).fetchone()
            if att is None:
                return {"status": "rejected", "reason": "attempt_not_found"}
            fu_row = conn.execute(
                "SELECT * FROM followups WHERE id = ?",
                (att["followup_id"],),
            ).fetchone()
            if fu_row is None:
                return {"status": "rejected", "reason": "followup_not_found"}
            fu = dict(fu_row)
            ok, auth_err = can_access_followup(ctx, fu, channel=att["target_channel"])
            if not ok:
                return {"status": "rejected", "reason": auth_err}
            att_worker = str(att["worker_id"] or "").strip()
            if not att_worker or att_worker != clean_worker:
                return {"status": "rejected", "reason": "attempt_worker_mismatch"}

            if att["status"] != "claimed":
                return {
                    "status": "already_finalized",
                    "attempt_id": attempt_id,
                    "attempt_status": att["status"],
                }

            att_gen = int(att["lease_generation"] or 0)
            fu_gen = int(fu.get("lease_generation") or 0)
            if lease_generation is not None and lease_generation != att_gen:
                return {
                    "status": "rejected",
                    "reason": "stale_lease_generation",
                    "attempt_id": attempt_id,
                    "attempt_lease_generation": att_gen,
                    "current_lease_generation": fu_gen,
                }

            if fu["status"] in TERMINAL_STATUSES:
                return {"status": "rejected", "reason": f"followup_terminal_immutable:{fu['status']}"}
            if fu["status"] == "uncertain_sent":
                return {"status": "rejected", "reason": "followup_uncertain_immutable"}

            if att_gen < 1 or fu_gen != att_gen or fu["lease_owner"] != clean_worker:
                return {
                    "status": "rejected",
                    "reason": "stale_lease_generation",
                    "attempt_id": attempt_id,
                    "attempt_lease_generation": att_gen,
                    "current_lease_generation": fu_gen,
                }

            if not fu["lease_until_utc"] or fu["lease_until_utc"] <= now_iso:
                return {
                    "status": "rejected",
                    "reason": "lease_expired",
                    "attempt_id": attempt_id,
                    "lease_until_utc": fu["lease_until_utc"],
                }

            conn.execute(
                """
                UPDATE delivery_attempts
                SET status = ?, message_id = ?, error_code = ?, finished_at_utc = ?
                WHERE attempt_id = ?
                """,
                (status, clean_msg_id, clean_err, now_iso, attempt_id),
            )
            old_fu_status = fu["status"]
            new_fu_status = "uncertain_sent" if status == "uncertain" else old_fu_status

            if status == "sent":
                conn.execute(
                    """
                    UPDATE followups
                    SET sends_count = sends_count + 1,
                        last_sent_at_utc = ?,
                        last_sent_msg_id = ?,
                        last_sent_fact_id = ?,
                        last_sent_revision = ?,
                        last_sent_summary = ?,
                        lease_owner = NULL,
                        lease_until_utc = NULL,
                        lease_generation = lease_generation + 1,
                        state_version = state_version + 1,
                        updated_at_utc = ?
                    WHERE id = ?
                    """,
                    (
                        now_iso,
                        clean_msg_id,
                        att["bound_fact_id"],
                        att["bound_revision"],
                        clean_sum,
                        now_iso,
                        fu["id"],
                    ),
                )
            else:
                conn.execute(
                    """
                    UPDATE followups
                    SET status = ?, lease_owner = NULL, lease_until_utc = NULL,
                        lease_generation = lease_generation + 1,
                        state_version = state_version + 1,
                        updated_at_utc = ?
                    WHERE id = ?
                    """,
                    (new_fu_status, now_iso, fu["id"]),
                )

            ev_map = {
                "sent": "SENT",
                "refused": "SEND_REFUSED",
                "failed": "SEND_FAILED",
                "uncertain": "SEND_UNCERTAIN",
            }
            self._append_event(
                conn,
                followup_id=fu["id"],
                event_type=ev_map[status],
                actor=actor,
                source_channel=att["target_channel"],
                old_status=old_fu_status,
                new_status=new_fu_status,
                detail={
                    "attempt_id": attempt_id,
                    "worker_id": clean_worker,
                    "lease_generation": att_gen,
                    "message_id": clean_msg_id,
                    "error_code": clean_err,
                    "bound_fact_id": att["bound_fact_id"],
                    "bound_revision": att["bound_revision"],
                    **({"batch_index": batch_position[0], "batch_size": batch_position[1]}
                       if status == "sent" and batch_position is not None else {}),
                    **({"message_sha256": message_sha256}
                       if status == "sent" and message_sha256 is not None else {}),
                },
                ts_utc=now_iso,
            )
            if record_cooldown and status in {"sent", "uncertain"}:
                self._set_last_send_ts_tx(
                    conn,
                    str(fu["profile_id"]),
                    str(fu["owner_user_id"]),
                    now_dt.timestamp(),
                )
            return {
                "status": "finalized",
                "attempt_id": attempt_id,
                "attempt_status": status,
                "worker_id": clean_worker,
                "lease_generation": att_gen,
                "followup_id": fu["id"],
                "followup_status": new_fu_status,
            }

        return self._write_tx("finalize_delivery_attempt", _tx)

    def abort_pre_dispatch_attempt(
        self,
        attempt_id: str,
        *,
        ctx: BridgeAccessContext,
        worker_id: str,
        lease_generation: int,
        error_code: str = "pre_dispatch_aborted",
        actor: str = "delivery",
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Atomically close an un-dispatched claimed attempt as proven failed without touching sends_count or cooldown."""
        if not isinstance(worker_id, str) or not worker_id.strip() or contains_secret(worker_id):
            return {"status": "rejected", "reason": "invalid_worker_id"}
        clean_worker = worker_id.strip()
        if type(lease_generation) is not int or lease_generation < 1:
            return {"status": "rejected", "reason": "invalid_lease_generation"}
        clean_err = redact_secrets(str(error_code or "pre_dispatch_aborted").strip())[:120] or "pre_dispatch_aborted"
        if contains_secret(clean_err):
            return {"status": "rejected", "reason": "secret_detected"}
        now_iso = utc_now(now)

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            att = conn.execute(
                "SELECT * FROM delivery_attempts WHERE attempt_id = ?",
                (attempt_id,),
            ).fetchone()
            if att is None:
                return {"status": "rejected", "reason": "attempt_not_found"}
            fu_row = conn.execute(
                "SELECT * FROM followups WHERE id = ?",
                (att["followup_id"],),
            ).fetchone()
            if fu_row is None:
                return {"status": "rejected", "reason": "followup_not_found"}
            fu = dict(fu_row)
            ok, auth_err = can_access_followup(ctx, fu, channel=att["target_channel"])
            if not ok:
                return {"status": "rejected", "reason": auth_err}
            att_worker = str(att["worker_id"] or "").strip()
            if not att_worker or att_worker != clean_worker:
                return {"status": "rejected", "reason": "attempt_worker_mismatch"}

            if att["status"] != "claimed":
                return {
                    "status": "already_finalized",
                    "attempt_id": attempt_id,
                    "attempt_status": att["status"],
                }

            att_gen = int(att["lease_generation"] or 0)
            if att_gen < 1 or lease_generation != att_gen:
                return {"status": "rejected", "reason": "stale_lease_generation"}

            if fu["status"] == "uncertain_sent":
                return {"status": "rejected", "reason": "followup_uncertain_immutable"}

            fu_gen = int(fu.get("lease_generation") or 0)
            owns_lease = fu.get("lease_owner") == clean_worker and fu_gen == att_gen
            is_terminal = str(fu["status"]) in TERMINAL_STATUSES
            if not owns_lease and not is_terminal:
                return {"status": "rejected", "reason": "stale_lease_generation"}

            cur = conn.execute(
                """
                UPDATE delivery_attempts
                SET status = 'failed', message_id = NULL, error_code = ?, finished_at_utc = ?
                WHERE attempt_id = ? AND status = 'claimed'
                """,
                (clean_err, now_iso, attempt_id),
            )
            if cur.rowcount != 1:
                return {"status": "rejected", "reason": "attempt_state_changed"}

            if owns_lease:
                conn.execute(
                    """
                    UPDATE followups
                    SET lease_owner = NULL,
                        lease_until_utc = NULL,
                        lease_generation = lease_generation + 1,
                        state_version = state_version + 1,
                        updated_at_utc = ?
                    WHERE id = ? AND lease_owner = ? AND lease_generation = ?
                    """,
                    (now_iso, fu["id"], clean_worker, att_gen),
                )

            self._append_event(
                conn,
                followup_id=fu["id"],
                event_type="SEND_ABORTED_PRE_DISPATCH",
                actor=actor,
                source_channel=att["target_channel"],
                old_status=fu["status"],
                new_status=fu["status"],
                detail={
                    "attempt_id": attempt_id,
                    "worker_id": clean_worker,
                    "lease_generation": att_gen,
                    "error_code": clean_err,
                    "bound_fact_id": att["bound_fact_id"],
                    "bound_revision": att["bound_revision"],
                    "lease_released": owns_lease,
                },
                ts_utc=now_iso,
            )
            return {
                "status": "aborted",
                "attempt_id": attempt_id,
                "attempt_status": "failed",
                "worker_id": clean_worker,
                "lease_generation": att_gen,
                "followup_id": fu["id"],
                "followup_status": fu["status"],
                "lease_released": owns_lease,
            }

        return self._write_tx("abort_pre_dispatch_attempt", _tx)

    def get_delivery_attempts(
        self,
        followup_id: str,
        *,
        ctx: BridgeAccessContext,
        channel: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Return authorized delivery_attempts ordered chronologically for a follow-up."""
        if self.get_followup(followup_id, ctx=ctx, channel=channel) is None:
            return []
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM delivery_attempts
                WHERE followup_id = ?
                ORDER BY created_at_utc ASC, attempt_id ASC
                """,
                (followup_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_claimed_delivery_attempts(
        self,
        followup_id: str,
        *,
        ctx: BridgeAccessContext,
        channel: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Return active status='claimed' delivery_attempts for an authorized follow-up."""
        if self.get_followup(followup_id, ctx=ctx, channel=channel) is None:
            return []
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM delivery_attempts
                WHERE followup_id = ? AND status = 'claimed'
                ORDER BY created_at_utc ASC, attempt_id ASC
                """,
                (followup_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_cursor(self, key: str) -> Optional[str]:
        self._ensure_open()
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM cursor_meta WHERE key = ?",
                (key,),
            ).fetchone()
            return str(row["value"]) if row is not None else None

    def set_cursor(self, key: str, value: str, *, now: Optional[datetime] = None) -> None:
        clean_k = str(key or "").strip()
        clean_v = str(value or "")
        if not clean_k or contains_secret(clean_k) or contains_secret(clean_v):
            raise ValueError("secret_or_invalid_cursor")
        now_iso = utc_now(now)
        self._write_tx(
            "set_cursor",
            lambda conn: conn.execute(
                """
                INSERT INTO cursor_meta(key, value, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (clean_k, clean_v, now_iso),
            ),
        )

    def advance_cursor_monotonic(
        self,
        key: str,
        new_value: int,
        *,
        allow_reset: bool = False,
        now: Optional[datetime] = None,
    ) -> int:
        """Atomically advance an integer cursor monotonically unless reset is authorized."""
        clean_k = str(key or "").strip()
        if not clean_k or contains_secret(clean_k):
            raise ValueError("secret_or_invalid_cursor")
        target_val = max(0, int(new_value))
        now_iso = utc_now(now)

        def _tx(conn: sqlite3.Connection) -> int:
            row = conn.execute("SELECT value FROM cursor_meta WHERE key = ?", (clean_k,)).fetchone()
            cur_val = 0
            if row is not None:
                try:
                    cur_val = int(row["value"])
                except (TypeError, ValueError):
                    cur_val = 0
            eff_val = target_val if allow_reset else max(cur_val, target_val)
            if row is None or eff_val != cur_val:
                conn.execute(
                    """
                    INSERT INTO cursor_meta(key, value, updated_at) VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                    """,
                    (clean_k, str(eff_val), now_iso),
                )
            return eff_val

        return int(self._write_tx("advance_cursor_monotonic", _tx))

    def checkpoint_reconcile_cursors(
        self,
        *,
        cursor_key: str,
        cursor_value: int,
        seq_key: str,
        seq_value: int,
        allow_reset: bool = False,
        expected_cursor: Optional[int] = None,
        expected_seq: Optional[int] = None,
        now: Optional[datetime] = None,
    ) -> Tuple[int, int]:
        """Atomically checkpoint curator_log cursor and mutation_seq together in one tx with optional CAS."""
        clean_ck = str(cursor_key or "").strip()
        clean_sk = str(seq_key or "").strip()
        if not clean_ck or not clean_sk or contains_secret(clean_ck) or contains_secret(clean_sk):
            raise ValueError("secret_or_invalid_cursor")
        c_target = max(0, int(cursor_value))
        s_target = max(0, int(seq_value))
        now_iso = utc_now(now)

        def _tx(conn: sqlite3.Connection) -> Tuple[int, int]:
            c_row = conn.execute("SELECT value FROM cursor_meta WHERE key = ?", (clean_ck,)).fetchone()
            s_row = conn.execute("SELECT value FROM cursor_meta WHERE key = ?", (clean_sk,)).fetchone()
            cur_c = int(c_row["value"]) if c_row is not None else 0
            cur_s = int(s_row["value"]) if s_row is not None else None
            if allow_reset:
                if (expected_cursor is not None and cur_c != int(expected_cursor)) or (
                    expected_seq is not None and cur_s != int(expected_seq)
                ):
                    return cur_c, (cur_s if cur_s is not None else 0)
                eff_c = c_target
                eff_s = s_target
            else:
                eff_c = max(cur_c, c_target)
                eff_s = max(cur_s, s_target) if cur_s is not None else s_target
            conn.execute(
                """
                INSERT INTO cursor_meta(key, value, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (clean_ck, str(eff_c), now_iso),
            )
            conn.execute(
                """
                INSERT INTO cursor_meta(key, value, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (clean_sk, str(eff_s), now_iso),
            )
            return eff_c, eff_s

        return tuple(self._write_tx("checkpoint_reconcile_cursors", _tx))  # type: ignore[return-value]

    def get_kv(self, k: str, default: Optional[str] = None) -> Optional[str]:
        self._ensure_open()
        with self._lock:
            row = self._conn.execute("SELECT v FROM kv WHERE k = ?", (k,)).fetchone()
            return str(row["v"]) if row is not None else default

    def set_kv(self, k: str, v: str) -> None:
        clean_k = str(k or "").strip()
        clean_v = str(v or "")
        if not clean_k or contains_secret(clean_k) or contains_secret(clean_v):
            raise ValueError("secret_or_invalid_kv")
        self._write_tx(
            "set_kv",
            lambda conn: conn.execute(
                "INSERT INTO kv(k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                (clean_k, clean_v),
            ),
        )

    def compare_and_set_kv(
        self, key: str, expected: Optional[str], value: str, *,
        expected_followup_versions: Optional[Mapping[str, int]] = None,
        expected_checkpoint: Optional[Tuple[str, str]] = None,
    ) -> bool:
        """Atomically publish a Bridge state checkpoint if its stored value still matches."""
        if not key or contains_secret(key) or contains_secret(value):
            raise ValueError("secret_or_invalid_kv")

        def write(conn: sqlite3.Connection) -> bool:
            row = conn.execute("SELECT v FROM kv WHERE k = ?", (key,)).fetchone()
            if (row["v"] if row is not None else None) != expected:
                return False
            if expected_checkpoint is not None:
                checkpoint = conn.execute("SELECT v FROM kv WHERE k = ?", (expected_checkpoint[0],)).fetchone()
                if checkpoint is None or checkpoint["v"] != expected_checkpoint[1]:
                    return False
            for fid, version in (expected_followup_versions or {}).items():
                fu = conn.execute("SELECT state_version FROM followups WHERE id = ?", (fid,)).fetchone()
                if fu is None or fu["state_version"] != version:
                    return False
            conn.execute(
                "INSERT INTO kv(k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                (key, value),
            )
            return True

        return self._write_tx("compare_and_set_kv", write)

    @staticmethod
    def _last_send_key(profile_id: str, owner_user_id: str) -> str:
        return f"last_send:{str(profile_id or '').strip()}:{str(owner_user_id or '').strip()}"

    def _set_last_send_ts_tx(
        self,
        conn: sqlite3.Connection,
        profile_id: str,
        owner_user_id: str,
        ts_epoch: float,
    ) -> float:
        key = self._last_send_key(profile_id, owner_user_id)
        if not profile_id or not owner_user_id or contains_secret(key):
            raise ValueError("secret_or_invalid_last_send_key")
        row = conn.execute("SELECT v FROM kv WHERE k = ?", (key,)).fetchone()
        cur_ts = 0.0
        if row is not None:
            try:
                cur_ts = float(row["v"])
            except (TypeError, ValueError):
                cur_ts = 0.0
        eff = max(cur_ts, float(ts_epoch))
        if row is None or eff > cur_ts:
            conn.execute(
                "INSERT INTO kv(k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                (key, repr(eff)),
            )
        return eff

    def get_last_send_ts(self, profile_id: str, owner_user_id: str) -> Optional[float]:
        """Return Bridge's latest recorded send/uncertain timestamp (epoch seconds) for cooldown checks."""
        self._ensure_open()
        if not profile_id or not owner_user_id:
            return None
        raw = self.get_kv(self._last_send_key(profile_id, owner_user_id))
        if raw is None:
            return None
        try:
            val = float(raw)
            return val if val >= 0 else None
        except (TypeError, ValueError):
            return None

    def set_last_send_ts(self, profile_id: str, owner_user_id: str, ts_epoch: float) -> float:
        """Monotonically advance Bridge's last_send timestamp (epoch seconds)."""
        return float(
            self._write_tx(
                "set_last_send_ts",
                lambda conn: self._set_last_send_ts_tx(conn, profile_id, owner_user_id, float(ts_epoch)),
            )
        )

    @staticmethod
    def _muted_categories_key(profile_id: str, owner_user_id: str) -> str:
        return f"muted_categories:{str(profile_id or '').strip()}:{str(owner_user_id or '').strip()}"

    def get_muted_categories(self, profile_id: str, owner_user_id: str) -> Dict[str, str]:
        """Return {category_lower: reason} of muted follow-up categories for this profile/owner."""
        self._ensure_open()
        if not profile_id or not owner_user_id:
            return {}
        raw = self.get_kv(self._muted_categories_key(profile_id, owner_user_id))
        if not raw:
            return {}
        try:
            data = json.loads(raw)
        except ValueError:
            return {}
        if not isinstance(data, dict):
            return {}
        return {
            str(k).strip().lower(): str(v)
            for k, v in data.items()
            if isinstance(k, str) and k.strip()
        }

    def set_category_mute(
        self,
        profile_id: str,
        owner_user_id: str,
        category: str,
        *,
        reason: str = "user_muted",
        muted: bool = True,
    ) -> Dict[str, str]:
        """Mute or unmute a follow-up category durably in Bridge kv."""
        clean_cat = str(category or "").strip().lower()
        clean_reason = " ".join(str(reason or "user_muted").split())[:120] or "user_muted"
        if not clean_cat or contains_secret(clean_cat) or contains_secret(clean_reason):
            raise ValueError("secret_or_invalid_category")
        if not profile_id or not owner_user_id:
            raise ValueError("profile_and_owner_required")
        key = self._muted_categories_key(profile_id, owner_user_id)
        if contains_secret(key):
            raise ValueError("secret_detected")

        def _tx(conn: sqlite3.Connection) -> Dict[str, str]:
            row = conn.execute("SELECT v FROM kv WHERE k = ?", (key,)).fetchone()
            cur_map: Dict[str, str] = {}
            if row is not None and row["v"]:
                try:
                    parsed = json.loads(row["v"])
                    if isinstance(parsed, dict):
                        cur_map = {str(k).strip().lower(): str(v) for k, v in parsed.items() if str(k).strip()}
                except ValueError:
                    cur_map = {}
            if muted:
                cur_map[clean_cat] = clean_reason
            else:
                cur_map.pop(clean_cat, None)
            conn.execute(
                "INSERT INTO kv(k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                (key, json.dumps(cur_map, ensure_ascii=False, sort_keys=True)),
            )
            return cur_map

        return dict(self._write_tx("set_category_mute", _tx))

    def has_uncertain_delivery_attempt(
        self,
        followup_id: str,
        *,
        ctx: BridgeAccessContext,
        channel: Optional[str] = None,
    ) -> bool:
        """Return True if an authorized follow-up has any delivery_attempt in status 'uncertain'."""
        if self.get_followup(followup_id, ctx=ctx, channel=channel) is None:
            return False
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM delivery_attempts WHERE followup_id = ? AND status = 'uncertain' LIMIT 1",
                (followup_id,),
            ).fetchone()
        return row is not None

    def get_delivery_receipt_evidence(
        self,
        followup_id: str,
        *,
        ctx: BridgeAccessContext,
        attempt_id: Optional[str] = None,
        channel: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Return append-only late delivery evidence rows for an authorized follow-up."""
        if self.get_followup(followup_id, ctx=ctx, channel=channel) is None:
            return []
        with self._lock:
            if attempt_id:
                rows = self._conn.execute(
                    """
                    SELECT * FROM delivery_receipt_evidence
                    WHERE followup_id = ? AND attempt_id = ?
                    ORDER BY id ASC
                    """,
                    (followup_id, attempt_id),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT * FROM delivery_receipt_evidence
                    WHERE followup_id = ?
                    ORDER BY id ASC
                    """,
                    (followup_id,),
                ).fetchall()
        return [dict(r) for r in rows]

    def record_late_delivery_evidence(
        self,
        attempt_id: str,
        *,
        ctx: BridgeAccessContext,
        worker_id: str,
        lease_generation: int,
        evidence_kind: str = "late_confirmed_receipt",
        message_id: Optional[str] = None,
        error_code: Optional[str] = None,
        target_recipient: str = "",
        raw_outcome: str = "",
        observed_at: Optional[datetime] = None,
        actor: str = "delivery",
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Record an append-only late delivery evidence entry without mutating leases or follow-up lifecycle.

        Preserves worker/generation fencing, terminal states, uncertain_sent, and active leases.
        """
        if evidence_kind not in EVIDENCE_KINDS:
            return {"status": "rejected", "reason": "invalid_evidence_kind"}
        if not isinstance(worker_id, str) or not worker_id.strip() or contains_secret(worker_id):
            return {"status": "rejected", "reason": "invalid_worker_id"}
        clean_worker = worker_id.strip()
        if type(lease_generation) is not int or lease_generation < 1:
            return {"status": "rejected", "reason": "invalid_lease_generation"}
        if evidence_kind == "late_confirmed_receipt":
            clean_msg_id, msg_err = validate_transport_message_id(message_id)
            if clean_msg_id is None:
                err_out = "secret_detected" if msg_err == "secret_in_message_id" else (msg_err or "late_receipt_requires_message_id")
                return {"status": "rejected", "reason": err_out}
        else:
            clean_msg_id = None if message_id is None else (str(message_id).strip() or None)
        clean_err = redact_secrets(str(error_code or "").strip())[:120] or None
        clean_recipient = str(target_recipient or "").strip()[:160]
        clean_raw = redact_secrets(" ".join(str(raw_outcome or "").split()))[:240]
        clean_actor = str(actor or "delivery").strip()[:80] or "delivery"
        if any(
            contains_secret(v)
            for v in (clean_msg_id or "", clean_err or "", clean_recipient, clean_raw, clean_actor)
        ):
            return {"status": "rejected", "reason": "secret_detected"}

        now_iso = utc_now(now)
        obs_iso = utc_now(observed_at or now)

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            att = conn.execute(
                "SELECT * FROM delivery_attempts WHERE attempt_id = ?",
                (attempt_id,),
            ).fetchone()
            if att is None:
                return {"status": "rejected", "reason": "attempt_not_found"}
            fu_row = conn.execute(
                "SELECT * FROM followups WHERE id = ?",
                (att["followup_id"],),
            ).fetchone()
            if fu_row is None:
                return {"status": "rejected", "reason": "followup_not_found"}
            fu = dict(fu_row)
            ok, auth_err = can_access_followup(ctx, fu, channel=att["target_channel"])
            if not ok:
                return {"status": "rejected", "reason": auth_err}

            att_worker = str(att["worker_id"] or "").strip()
            if not att_worker or att_worker != clean_worker:
                return {"status": "rejected", "reason": "attempt_worker_mismatch"}
            att_gen = int(att["lease_generation"] or 0)
            if att_gen != lease_generation:
                return {"status": "rejected", "reason": "attempt_generation_mismatch"}
            att_recip = str(att["target_recipient"] or "").strip()
            if att_recip and clean_recipient != att_recip:
                return {"status": "rejected", "reason": "attempt_recipient_mismatch"}
            if (
                att["status"] == "sent"
                and evidence_kind == "late_confirmed_receipt"
                and str(att["message_id"] or "").strip() not in {"", clean_msg_id}
            ):
                return {"status": "rejected", "reason": "receipt_conflict"}
            if evidence_kind == "late_confirmed_receipt":
                conflict = conn.execute(
                    """
                    SELECT message_id FROM delivery_receipt_evidence
                    WHERE attempt_id = ? AND evidence_kind = 'late_confirmed_receipt'
                      AND COALESCE(message_id, '') != ?
                    LIMIT 1
                    """,
                    (attempt_id, clean_msg_id or ""),
                ).fetchone()
                if conflict is not None:
                    return {"status": "rejected", "reason": "conflicting_late_receipt"}

            dup = conn.execute(
                """
                SELECT id FROM delivery_receipt_evidence
                WHERE attempt_id = ? AND worker_id = ? AND lease_generation = ?
                  AND evidence_kind = ? AND COALESCE(message_id, '') = COALESCE(?, '')
                LIMIT 1
                """,
                (attempt_id, clean_worker, lease_generation, evidence_kind, clean_msg_id or ""),
            ).fetchone()
            if dup is not None:
                return {
                    "status": "already_recorded",
                    "evidence_id": int(dup["id"]),
                    "attempt_id": attempt_id,
                    "followup_id": fu["id"],
                    "followup_status": fu["status"],
                }

            cur = conn.execute(
                """
                INSERT INTO delivery_receipt_evidence (
                    attempt_id, followup_id, worker_id, lease_generation,
                    target_channel, target_recipient, evidence_kind,
                    message_id, error_code, raw_outcome, observed_at_utc, recorded_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    attempt_id,
                    fu["id"],
                    clean_worker,
                    lease_generation,
                    str(att["target_channel"]),
                    clean_recipient,
                    evidence_kind,
                    clean_msg_id,
                    clean_err,
                    clean_raw,
                    obs_iso,
                    now_iso,
                ),
            )
            ev_id = int(cur.lastrowid)
            cur_status = str(fu["status"])
            self._append_event(
                conn,
                followup_id=fu["id"],
                event_type="LATE_DELIVERY_EVIDENCE_RECORDED",
                actor=clean_actor,
                source_channel=str(att["target_channel"]),
                old_status=cur_status,
                new_status=cur_status,
                detail={
                    "evidence_id": ev_id,
                    "attempt_id": attempt_id,
                    "attempt_status": str(att["status"]),
                    "worker_id": clean_worker,
                    "attempt_lease_generation": lease_generation,
                    "current_lease_generation": int(fu.get("lease_generation") or 0),
                    "evidence_kind": evidence_kind,
                    "message_id": clean_msg_id,
                    "error_code": clean_err,
                    "observed_at_utc": obs_iso,
                },
                ts_utc=now_iso,
            )
            return {
                "status": "recorded",
                "evidence_id": ev_id,
                "attempt_id": attempt_id,
                "followup_id": fu["id"],
                "followup_status": cur_status,
                "evidence_kind": evidence_kind,
                "message_id": clean_msg_id,
            }

        return self._write_tx("record_late_delivery_evidence", _tx)

    def resolve_uncertain_delivery(
        self,
        followup_id: str,
        *,
        ctx: BridgeAccessContext,
        resolution: str = "confirm_sent",
        actor: str = "user_tool",
        evidence_id: Optional[int] = None,
        message_id: Optional[str] = None,
        reason: str = "",
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Explicitly settle an uncertain_sent follow-up without ever triggering an automatic resend."""
        clean_res = str(resolution or "").strip().lower()
        if clean_res not in {"confirm_sent", "cancel"}:
            return {"status": "rejected", "reason": "invalid_resolution"}
        clean_actor = str(actor or "user_tool").strip()[:80] or "user_tool"
        clean_reason = " ".join(str(reason or "").split())[:240]
        clean_msg = str(message_id or "").strip() or None
        if contains_secret(clean_actor) or contains_secret(clean_reason) or contains_secret(clean_msg or ""):
            return {"status": "rejected", "reason": "secret_detected"}

        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_dt = now_dt.astimezone(timezone.utc)
        now_iso = now_dt.isoformat()

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            row = conn.execute("SELECT * FROM followups WHERE id = ?", (followup_id,)).fetchone()
            if row is None:
                return {"status": "rejected", "reason": "not_found"}
            fu = dict(row)
            ok, auth_err = can_access_followup(ctx, fu, channel=fu["delivery_channel"])
            if not ok:
                return {"status": "rejected", "reason": auth_err}
            cur_status = str(fu["status"])
            if cur_status != "uncertain_sent":
                # Idempotent replay handling for already-settled uncertain receipts/cancellations.
                if clean_res == "confirm_sent" and cur_status == "completed":
                    ev_prev = conn.execute(
                        """SELECT ts_utc, detail_json FROM followup_events
                           WHERE followup_id = ? AND event_type = 'UNCERTAIN_RESOLVED_SENT'
                             AND old_status = 'uncertain_sent' AND new_status = 'completed'
                           ORDER BY id DESC LIMIT 1""",
                        (followup_id,),
                    ).fetchone()
                    if ev_prev is not None:
                        eff_msg_dup = clean_msg
                        ev_ref_dup: Optional[int] = None
                        if evidence_id is not None:
                            ev_row_dup = conn.execute(
                                """SELECT id, message_id FROM delivery_receipt_evidence
                                   WHERE id = ? AND followup_id = ? AND evidence_kind = 'late_confirmed_receipt'""",
                                (int(evidence_id), followup_id),
                            ).fetchone()
                            if ev_row_dup is None or not str(ev_row_dup["message_id"] or "").strip():
                                return {"status": "rejected", "reason": "invalid_or_missing_evidence"}
                            eff_msg_dup = str(ev_row_dup["message_id"]).strip()
                            ev_ref_dup = int(ev_row_dup["id"])
                        recorded_msg = str(fu.get("last_sent_msg_id") or "").strip()
                        if eff_msg_dup and recorded_msg and eff_msg_dup != recorded_msg:
                            return {"status": "rejected", "reason": "receipt_conflict"}
                        # Settle any verified legacy origin/main 'uncertain' attempt row on replay
                        # without incrementing sends_count or triggering any duplicate send.
                        legacy_settled = self._verified_legacy_settled_uncertain_attempts_tx(conn, [followup_id])
                        settled_legacy_id: Optional[str] = None
                        for att_id, (fid_s, rec_msg_s, eff_ts_s) in legacy_settled.items():
                            upd = conn.execute(
                                """UPDATE delivery_attempts
                                   SET status = 'sent',
                                       message_id = ?,
                                       finished_at_utc = COALESCE(finished_at_utc, ?)
                                   WHERE attempt_id = ? AND followup_id = ? AND status = 'uncertain'""",
                                (rec_msg_s, eff_ts_s, att_id, fid_s),
                            )
                            if upd.rowcount == 1:
                                settled_legacy_id = att_id
                        return {
                            "status": "already_resolved",
                            "id": followup_id,
                            "old_status": "completed",
                            "new_status": "completed",
                            "message_id": recorded_msg or eff_msg_dup,
                            "evidence_id": ev_ref_dup,
                            "sends_count": int(fu.get("sends_count") or 0),
                            **({"settled_attempt_id": settled_legacy_id} if settled_legacy_id else {}),
                        }
                elif clean_res == "cancel" and cur_status == "cancelled":
                    ev_prev_c = conn.execute(
                        """SELECT 1 FROM followup_events
                           WHERE followup_id = ? AND event_type = 'UNCERTAIN_RESOLVED_CANCELLED'
                           LIMIT 1""",
                        (followup_id,),
                    ).fetchone()
                    if ev_prev_c is not None:
                        return {
                            "status": "already_resolved",
                            "id": followup_id,
                            "old_status": "cancelled",
                            "new_status": "cancelled",
                        }
                return {"status": "rejected", "reason": "followup_not_uncertain"}

            closed_ch = (ctx.verified_channel or ctx.origin_channel or str(fu["delivery_channel"])).strip().lower()
            if clean_res == "cancel":
                conn.execute(
                    """
                    UPDATE followups
                    SET status = 'cancelled',
                        close_reason = ?,
                        closed_from_channel = ?,
                        lease_owner = NULL,
                        lease_until_utc = NULL,
                        lease_generation = lease_generation + 1,
                        state_version = state_version + 1,
                        updated_at_utc = ?
                    WHERE id = ?
                    """,
                    (clean_reason or "uncertain_cancelled_by_user", closed_ch, now_iso, followup_id),
                )
                self._append_event(
                    conn,
                    followup_id=followup_id,
                    event_type="UNCERTAIN_RESOLVED_CANCELLED",
                    actor=clean_actor,
                    source_channel=closed_ch,
                    old_status="uncertain_sent",
                    new_status="cancelled",
                    detail={"reason": clean_reason or "uncertain_cancelled_by_user"},
                    ts_utc=now_iso,
                )
                return {
                    "status": "resolved",
                    "id": followup_id,
                    "old_status": "uncertain_sent",
                    "new_status": "cancelled",
                }

            eff_msg = clean_msg
            eff_sent_iso = now_iso
            eff_sent_epoch = now_dt.timestamp()
            ev_ref_id: Optional[int] = None
            target_attempt_id: Optional[str] = None
            if evidence_id is not None:
                ev_row = conn.execute(
                    """
                    SELECT * FROM delivery_receipt_evidence
                    WHERE id = ? AND followup_id = ? AND evidence_kind = 'late_confirmed_receipt'
                    """,
                    (int(evidence_id), followup_id),
                ).fetchone()
                if ev_row is None or not str(ev_row["message_id"] or "").strip():
                    return {"status": "rejected", "reason": "invalid_or_missing_evidence"}
                eff_msg = str(ev_row["message_id"]).strip()
                ev_ref_id = int(ev_row["id"])
                if str(ev_row["attempt_id"] or "").strip():
                    att_ev = conn.execute(
                        "SELECT attempt_id, status FROM delivery_attempts WHERE attempt_id = ? AND followup_id = ?",
                        (str(ev_row["attempt_id"]).strip(), followup_id),
                    ).fetchone()
                    if att_ev is None or str(att_ev["status"]) not in {"uncertain", "sent"}:
                        return {"status": "rejected", "reason": "invalid_or_missing_evidence"}
                    if str(att_ev["status"]) == "uncertain":
                        target_attempt_id = str(att_ev["attempt_id"])
                if str(ev_row["observed_at_utc"] or "").strip():
                    eff_sent_iso = str(ev_row["observed_at_utc"])
                    try:
                        eff_sent_epoch = datetime.fromisoformat(eff_sent_iso).timestamp()
                    except ValueError:
                        eff_sent_epoch = now_dt.timestamp()
            else:
                unc_rows = conn.execute(
                    "SELECT attempt_id FROM delivery_attempts WHERE followup_id = ? AND status = 'uncertain'",
                    (followup_id,),
                ).fetchall()
                if len(unc_rows) > 1:
                    return {"status": "rejected", "reason": "multiple_uncertain_attempts_require_evidence"}
                if len(unc_rows) == 1:
                    target_attempt_id = str(unc_rows[0]["attempt_id"])

            if not eff_msg:
                return {"status": "rejected", "reason": "message_id_or_evidence_required"}
            if str(fu.get("last_sent_msg_id") or "").strip() == eff_msg:
                return {"status": "rejected", "reason": "message_already_accounted"}

            if target_attempt_id is not None:
                att_upd = conn.execute(
                    """
                    UPDATE delivery_attempts
                    SET status = 'sent',
                        message_id = ?,
                        finished_at_utc = COALESCE(finished_at_utc, ?)
                    WHERE attempt_id = ? AND followup_id = ? AND status = 'uncertain'
                    """,
                    (eff_msg, eff_sent_iso, target_attempt_id, followup_id),
                )
                if att_upd.rowcount != 1:
                    return {"status": "rejected", "reason": "uncertain_attempt_settlement_conflict"}

            conn.execute(
                """
                UPDATE followups
                SET status = 'completed',
                    close_reason = ?,
                    closed_from_channel = ?,
                    sends_count = sends_count + 1,
                    last_sent_at_utc = ?,
                    last_sent_msg_id = ?,
                    last_sent_fact_id = bound_fact_id,
                    last_sent_revision = bound_revision,
                    lease_owner = NULL,
                    lease_until_utc = NULL,
                    lease_generation = lease_generation + 1,
                    state_version = state_version + 1,
                    updated_at_utc = ?
                WHERE id = ?
                """,
                (
                    clean_reason or "uncertain_confirmed_sent",
                    closed_ch,
                    eff_sent_iso,
                    eff_msg,
                    now_iso,
                    followup_id,
                ),
            )
            self._set_last_send_ts_tx(conn, str(fu["profile_id"]), str(fu["owner_user_id"]), eff_sent_epoch)
            self._append_event(
                conn,
                followup_id=followup_id,
                event_type="UNCERTAIN_RESOLVED_SENT",
                actor=clean_actor,
                source_channel=closed_ch,
                old_status="uncertain_sent",
                new_status="completed",
                detail={
                    "message_id": eff_msg,
                    "evidence_id": ev_ref_id,
                    "settled_attempt_id": target_attempt_id,
                    "reason": clean_reason or "uncertain_confirmed_sent",
                },
                ts_utc=now_iso,
            )
            return {
                "status": "resolved",
                "id": followup_id,
                "old_status": "uncertain_sent",
                "new_status": "completed",
                "message_id": eff_msg,
                "evidence_id": ev_ref_id,
                "settled_attempt_id": target_attempt_id,
            }

        return self._write_tx("resolve_uncertain_delivery", _tx)

    def get_owner_delivery_reservation(
        self,
        *,
        profile_id: str,
        owner_user_id: str,
    ) -> Optional[Dict[str, Any]]:
        """Read current owner-level delivery reservation row, if any."""
        self._ensure_open()
        if not profile_id or not owner_user_id:
            return None
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM owner_delivery_reservations
                WHERE profile_id = ? AND owner_user_id = ?
                """,
                (profile_id, owner_user_id),
            ).fetchone()
        return dict(row) if row is not None else None

    def acquire_owner_delivery_reservation(
        self,
        *,
        ctx: BridgeAccessContext,
        worker_id: str,
        delivery_channel: str = "",
        followup_ids: Sequence[str] = (),
        lease_seconds: int = 120,
        cooldown_seconds: int = 0,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Atomically acquire owner-level delivery reservation enforcing cross-channel cooldown & mutex."""
        if not ctx.profile_id or not ctx.owner_user_id:
            return {"status": "rejected", "reason": "missing_owner_identity"}
        if _norm_channel(ctx.verified_channel) is None:
            return {"status": "rejected", "reason": "missing_or_invalid_verified_channel"}
        clean_worker = str(worker_id or "").strip() if isinstance(worker_id, str) else ""
        if not clean_worker or contains_secret(clean_worker):
            return {"status": "rejected", "reason": "invalid_worker_id"}
        if type(lease_seconds) is not int or lease_seconds < 1 or lease_seconds > 3600:
            return {"status": "rejected", "reason": "invalid_lease_seconds"}
        if type(cooldown_seconds) is not int or cooldown_seconds < 0:
            return {"status": "rejected", "reason": "invalid_cooldown_seconds"}
        clean_ch = str(delivery_channel or "").strip().lower()
        fids_list = [str(f).strip() for f in followup_ids if str(f).strip()]

        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_dt = now_dt.astimezone(timezone.utc)
        now_iso = now_dt.isoformat()
        now_epoch = now_dt.timestamp()
        lease_until_iso = (now_dt + timedelta(seconds=lease_seconds)).isoformat()
        token = uuid4().hex

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            row = conn.execute(
                """
                SELECT * FROM owner_delivery_reservations
                WHERE profile_id = ? AND owner_user_id = ?
                """,
                (ctx.profile_id, ctx.owner_user_id),
            ).fetchone()

            if row is not None:
                cur_status = str(row["status"])
                cur_gen = int(row["reservation_gen"] or 0)
                cur_until = str(row["lease_until_utc"] or "")
                if cur_status in {"reserved", "dispatched"}:
                    if cur_until > now_iso:
                        return {
                            "status": "rejected",
                            "reason": "owner_delivery_busy",
                            "holder_worker_id": str(row["worker_id"]),
                            "reservation_gen": cur_gen,
                        }
                    if cur_status == "dispatched":
                        conn.execute(
                            """
                            UPDATE owner_delivery_reservations
                            SET status = 'quarantined',
                                reservation_gen = reservation_gen + 1,
                                updated_at_utc = ?
                            WHERE profile_id = ? AND owner_user_id = ? AND reservation_gen = ?
                            """,
                            (now_iso, ctx.profile_id, ctx.owner_user_id, cur_gen),
                        )
                        self._set_last_send_ts_tx(conn, ctx.profile_id, ctx.owner_user_id, now_epoch)
                        return {
                            "status": "rejected",
                            "reason": "owner_reservation_quarantined_after_crash",
                            "reservation_gen": cur_gen + 1,
                        }

            if cooldown_seconds > 0:
                kv_row = conn.execute(
                    "SELECT v FROM kv WHERE k = ?",
                    (self._last_send_key(ctx.profile_id, ctx.owner_user_id),),
                ).fetchone()
                if kv_row is not None and kv_row["v"]:
                    try:
                        last_ts = float(kv_row["v"])
                        if (now_epoch - last_ts) < cooldown_seconds:
                            return {
                                "status": "rejected",
                                "reason": "owner_cooldown_active",
                                "cooldown_remaining_seconds": max(1, int(cooldown_seconds - (now_epoch - last_ts))),
                            }
                    except (TypeError, ValueError):
                        pass

            next_gen = (int(row["reservation_gen"] or 0) + 1) if row is not None else 1
            fids_json = json.dumps(fids_list, ensure_ascii=False)
            conn.execute(
                """
                INSERT INTO owner_delivery_reservations (
                    profile_id, owner_user_id, worker_id, reservation_token,
                    reservation_gen, delivery_channel, followup_ids_json,
                    status, reserved_at_utc, lease_until_utc, updated_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'reserved', ?, ?, ?)
                ON CONFLICT(profile_id, owner_user_id) DO UPDATE SET
                    worker_id = excluded.worker_id,
                    reservation_token = excluded.reservation_token,
                    reservation_gen = excluded.reservation_gen,
                    delivery_channel = excluded.delivery_channel,
                    followup_ids_json = excluded.followup_ids_json,
                    status = 'reserved',
                    reserved_at_utc = excluded.reserved_at_utc,
                    lease_until_utc = excluded.lease_until_utc,
                    updated_at_utc = excluded.updated_at_utc
                """,
                (
                    ctx.profile_id,
                    ctx.owner_user_id,
                    clean_worker,
                    token,
                    next_gen,
                    clean_ch,
                    fids_json,
                    now_iso,
                    lease_until_iso,
                    now_iso,
                ),
            )
            return {
                "status": "reserved",
                "profile_id": ctx.profile_id,
                "owner_user_id": ctx.owner_user_id,
                "worker_id": clean_worker,
                "reservation_token": token,
                "reservation_gen": next_gen,
                "lease_until_utc": lease_until_iso,
            }

        return self._write_tx("acquire_owner_delivery_reservation", _tx)

    def mark_owner_reservation_dispatched(
        self,
        *,
        ctx: BridgeAccessContext,
        worker_id: str,
        reservation_token: str,
        reservation_gen: int,
        followup_ids: Optional[Sequence[str]] = None,
        delivery_channel: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Atomically transition an active owner reservation from reserved -> dispatched right before send."""
        clean_worker = str(worker_id or "").strip()
        clean_tok = str(reservation_token or "").strip()
        if not clean_worker or not clean_tok or type(reservation_gen) is not int or reservation_gen < 1:
            return {"status": "rejected", "reason": "invalid_reservation_args"}

        now_iso = utc_now(now)

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            row = conn.execute(
                """
                SELECT * FROM owner_delivery_reservations
                WHERE profile_id = ? AND owner_user_id = ?
                """,
                (ctx.profile_id, ctx.owner_user_id),
            ).fetchone()
            if row is None:
                return {"status": "rejected", "reason": "reservation_not_found"}
            if (
                str(row["worker_id"]) != clean_worker
                or str(row["reservation_token"]) != clean_tok
                or int(row["reservation_gen"]) != reservation_gen
            ):
                return {"status": "rejected", "reason": "stale_owner_reservation"}
            if str(row["status"]) != "reserved":
                return {"status": "rejected", "reason": f"invalid_reservation_status:{row['status']}"}
            if str(row["lease_until_utc"]) <= now_iso:
                return {"status": "rejected", "reason": "owner_reservation_expired"}

            fids_json = (
                json.dumps([str(f).strip() for f in followup_ids if str(f).strip()], ensure_ascii=False)
                if followup_ids is not None
                else str(row["followup_ids_json"])
            )
            eff_ch = str(delivery_channel or row["delivery_channel"] or "").strip().lower()
            cur = conn.execute(
                """
                UPDATE owner_delivery_reservations
                SET status = 'dispatched',
                    followup_ids_json = ?,
                    delivery_channel = ?,
                    updated_at_utc = ?
                WHERE profile_id = ? AND owner_user_id = ?
                  AND worker_id = ? AND reservation_token = ? AND reservation_gen = ?
                  AND status = 'reserved'
                """,
                (
                    fids_json,
                    eff_ch,
                    now_iso,
                    ctx.profile_id,
                    ctx.owner_user_id,
                    clean_worker,
                    clean_tok,
                    reservation_gen,
                ),
            )
            if cur.rowcount != 1:
                return {"status": "rejected", "reason": "stale_owner_reservation"}
            return {"status": "dispatched", "reservation_gen": reservation_gen}

        return self._write_tx("mark_owner_reservation_dispatched", _tx)

    def finish_owner_delivery_reservation(
        self,
        *,
        ctx: BridgeAccessContext,
        worker_id: str,
        reservation_token: str,
        reservation_gen: int,
        outcome: str = "released",
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Finish a fenced owner reservation (released/failed without cooldown, sent/uncertain with cooldown)."""
        clean_res = str(outcome or "").strip().lower()
        if clean_res not in {"released", "failed", "sent", "uncertain"}:
            return {"status": "rejected", "reason": "invalid_reservation_outcome"}
        clean_worker = str(worker_id or "").strip()
        clean_tok = str(reservation_token or "").strip()
        if not clean_worker or not clean_tok or type(reservation_gen) is not int or reservation_gen < 1:
            return {"status": "rejected", "reason": "invalid_reservation_args"}

        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_dt = now_dt.astimezone(timezone.utc)
        now_iso = now_dt.isoformat()

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            row = conn.execute(
                """
                SELECT * FROM owner_delivery_reservations
                WHERE profile_id = ? AND owner_user_id = ?
                """,
                (ctx.profile_id, ctx.owner_user_id),
            ).fetchone()
            if row is None:
                return {"status": "rejected", "reason": "reservation_not_found"}
            if (
                str(row["worker_id"]) != clean_worker
                or str(row["reservation_token"]) != clean_tok
                or int(row["reservation_gen"]) != reservation_gen
            ):
                return {"status": "rejected", "reason": "stale_owner_reservation"}
            if str(row["status"]) not in {"reserved", "dispatched"}:
                return {"status": "rejected", "reason": f"already_finished:{row['status']}"}

            new_st = "quarantined" if clean_res == "uncertain" else "released"
            new_gen = int(row["reservation_gen"]) + 1
            cur = conn.execute(
                """
                UPDATE owner_delivery_reservations
                SET status = ?,
                    reservation_gen = ?,
                    updated_at_utc = ?
                WHERE profile_id = ? AND owner_user_id = ?
                  AND worker_id = ? AND reservation_token = ? AND reservation_gen = ?
                """,
                (
                    new_st,
                    new_gen,
                    now_iso,
                    ctx.profile_id,
                    ctx.owner_user_id,
                    clean_worker,
                    clean_tok,
                    reservation_gen,
                ),
            )
            if cur.rowcount != 1:
                return {"status": "rejected", "reason": "stale_owner_reservation"}
            if clean_res in {"sent", "uncertain"}:
                self._set_last_send_ts_tx(conn, ctx.profile_id, ctx.owner_user_id, now_dt.timestamp())
            return {
                "status": "finished",
                "reservation_status": new_st,
                "reservation_gen": new_gen,
            }

        return self._write_tx("finish_owner_delivery_reservation", _tx)
