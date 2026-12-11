"""SQLite WAL durable store for Astakos Follow-up Bridge (Milestone M1)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import random
import re
import sqlite3
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple
from uuid import uuid4
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .authz_bridge import (
    APPLICABLE_CHANNELS,
    BridgeAccessContext,
    can_access_followup,
    can_bind_fact,
    normalize_visibility,
)
from .secrets import contains_secret, payload_contains_secret

SCHEMA_VERSION = 1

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

_IANA_FALLBACK_RE = re.compile(r"^(?:UTC|[A-Za-z_]+(?:/[A-Za-z0-9_+.-]+){1,2})$")


def _tzdb_available() -> bool:
    try:
        ZoneInfo("UTC")
        ZoneInfo("Europe/Athens")
        return True
    except ZoneInfoNotFoundError:
        return False


def validate_timezone(tz_name: str) -> str:
    """Validate an IANA timezone name (or 'UTC'), returning its canonical name."""
    clean = str(tz_name or "").strip()
    if not clean:
        raise ValueError("timezone must be non-empty")
    if _tzdb_available():
        try:
            return ZoneInfo(clean).key
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError(f"Unknown IANA timezone: {clean!r}") from exc
    if not _IANA_FALLBACK_RE.fullmatch(clean):
        raise ValueError(f"Invalid IANA timezone: {clean!r}")
    return clean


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
    if dt.tzinfo is None:
        tz = validate_timezone(tz_name)
        if _tzdb_available():
            dt = dt.replace(tzinfo=ZoneInfo(tz))
        elif tz == "UTC":
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            raise ValueError("Naive timestamp requires tzdata or explicit UTC offset")
    return dt.astimezone(timezone.utc).isoformat()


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
        INSERT INTO cursor_meta(key, value, updated_at) VALUES ('schema_version', ?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
        """,
        (str(SCHEMA_VERSION), now_iso),
    )


class BridgeStore:
    """Single-file SQLite WAL store for Astakos Follow-up Bridge."""

    def __init__(
        self,
        db_path: Path,
        *,
        busy_timeout_ms: int = 15000,
        fault_hook: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.busy_timeout_ms = max(500, int(busy_timeout_ms))
        self._lock = threading.RLock()
        self._closed = False
        self._fault_hook: Optional[Callable[[str], None]] = fault_hook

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

        self._write_tx("migrate_v1", _migrate)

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

    def create_followup(
        self,
        *,
        ctx: BridgeAccessContext,
        fact: Dict[str, Any],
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
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Create a fact-bound follow-up with strict authz, secret scrubbing, and open deduplication."""
        ok, reason = can_bind_fact(ctx, fact, delivery_channel=delivery_channel)
        if not ok:
            return {"status": "rejected", "reason": reason}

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
        except (ValueError, TypeError):
            return {"status": "rejected", "reason": "invalid_schedule_or_condition"}

        root_fact_id = str(fact.get("id") or "").strip()
        if not root_fact_id:
            return {"status": "rejected", "reason": "missing_fact_id"}
        fact_content = str(fact.get("content") or "")
        slot_key = str(fact.get("slot_key") or "").strip()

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
        if (
            contains_secret(clean_title)
            or contains_secret(fact_content)
            or contains_secret(eff_dedup)
            or contains_secret(slot_key)
            or payload_contains_secret(cond_obj)
        ):
            return {"status": "rejected", "reason": "secret_detected"}

        vis = normalize_visibility(fact.get("visibility"), fact.get("scope"))
        raw_app_ch = fact.get("applicable_channel")
        app_ch = str(raw_app_ch).strip().lower() if raw_app_ch is not None and str(raw_app_ch).strip() else None
        deliv_ch = delivery_channel.strip().lower()
        origin_ch = (source_channel or fact.get("origin_channel") or ctx.origin_channel or "").strip().lower()
        fact_rev = int(fact.get("revision") or 1)
        fact_sha = str(fact.get("content_sha256") or content_sha256(fact_content))
        raw_valid_until = fact.get("valid_until")
        valid_until_utc = normalize_utc_iso(str(raw_valid_until), tz_name="UTC") if raw_valid_until else None

        if initial_status is not None and initial_status not in {"proposed", "active", "blocked"}:
            return {"status": "rejected", "reason": "invalid_initial_status"}

        now_iso = utc_now(now)
        fid = uuid4().hex

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            eff_status = initial_status or "active"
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
            elif dependency_fact_id and initial_status is None:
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
                        bound_content_sha256, bound_valid_until_utc,
                        title, trigger_kind, condition_json,
                        dependency_followup_id, dependency_fact_id,
                        timezone, next_eval_at_utc, deadline_utc,
                        status, close_reason, closed_from_channel,
                        sends_count, max_sends, created_at_utc, updated_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', 0, ?, ?, ?)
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
                        valid_until_utc,
                        clean_title,
                        trigger_kind,
                        json.dumps(cond_obj, ensure_ascii=False),
                        dependency_followup_id,
                        dependency_fact_id,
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
            if dependency_fact_id:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO followup_fact_links (followup_id, fact_id, role, fact_revision, linked_at_utc)
                    VALUES (?, ?, 'dependency', 1, ?)
                    """,
                    (fid, dependency_fact_id, now_iso),
                )
            self._append_event(
                conn,
                followup_id=fid,
                event_type="CREATED",
                actor=actor,
                source_channel=origin_ch,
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
        if not ctx.profile_id or not ctx.owner_user_id:
            return []
        where = ["profile_id = ?", "owner_user_id = ?"]
        params: List[Any] = [ctx.profile_id, ctx.owner_user_id]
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

        eff_ch = (channel or ctx.verified_channel or "").strip().lower()
        if eff_ch in APPLICABLE_CHANNELS:
            where.append("(applicable_channel IS NULL OR applicable_channel = ?)")
            params.append(eff_ch)
        else:
            where.append("applicable_channel IS NULL")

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

    def add_fact_link(
        self,
        followup_id: str,
        fact_id: str,
        *,
        role: str,
        fact_revision: int = 1,
        ctx: BridgeAccessContext,
        channel: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        if role not in LINK_ROLES:
            return {"status": "rejected", "reason": "invalid_link_role"}
        if not fact_id or contains_secret(fact_id):
            return {"status": "rejected", "reason": "invalid_fact_id"}
        now_iso = utc_now(now)

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            row = conn.execute("SELECT * FROM followups WHERE id = ?", (followup_id,)).fetchone()
            if row is None:
                return {"status": "rejected", "reason": "not_found"}
            ok, reason = can_access_followup(ctx, dict(row), channel=channel)
            if not ok:
                return {"status": "rejected", "reason": reason}
            conn.execute(
                """
                INSERT OR IGNORE INTO followup_fact_links (followup_id, fact_id, role, fact_revision, linked_at_utc)
                VALUES (?, ?, ?, ?, ?)
                """,
                (followup_id, fact_id, role, int(fact_revision), now_iso),
            )
            return {"status": "linked", "followup_id": followup_id, "fact_id": fact_id, "role": role}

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
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        if new_status not in ALL_STATUSES:
            return {"status": "rejected", "reason": "invalid_status"}
        clean_reason = " ".join(str(reason or "").split())
        try:
            detail_obj = _validated_json_obj(detail)
        except ValueError:
            return {"status": "rejected", "reason": "invalid_detail"}
        if contains_secret(clean_reason) or payload_contains_secret(detail_obj):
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
            old_status = cur["status"]
            if old_status == new_status:
                return {"status": "unchanged", "id": followup_id, "followup_status": old_status}

            clear_lease = new_status in TERMINAL_STATUSES
            lease_owner = None if clear_lease else cur["lease_owner"]
            lease_until = None if clear_lease else cur["lease_until_utc"]
            eff_close_reason = clean_reason if new_status in TERMINAL_STATUSES else cur["close_reason"]
            eff_closed_ch = closed_ch if new_status in TERMINAL_STATUSES else cur["closed_from_channel"]

            conn.execute(
                """
                UPDATE followups
                SET status = ?, close_reason = ?, closed_from_channel = ?,
                    lease_owner = ?, lease_until_utc = ?, updated_at_utc = ?
                WHERE id = ?
                """,
                (
                    new_status,
                    eff_close_reason,
                    eff_closed_ch,
                    lease_owner,
                    lease_until,
                    now_iso,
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

        return self._write_tx("transition_status", _tx)

    def claim_due_followup(
        self,
        followup_id: str,
        *,
        ctx: BridgeAccessContext,
        worker_id: str,
        lease_seconds: int = 120,
        channel: Optional[str] = None,
        now: Optional[datetime] = None,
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
            if d["status"] != "active":
                return {"status": "not_claimed", "reason": f"not_active:{d['status']}"}
            if d["next_eval_at_utc"] > now_iso:
                return {"status": "not_claimed", "reason": "not_due"}

            cur = conn.execute(
                """
                UPDATE followups
                SET lease_owner = ?, lease_until_utc = ?, updated_at_utc = ?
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
                detail={"worker_id": clean_worker, "lease_until_utc": lease_until_iso},
                ts_utc=now_iso,
            )
            return {
                "status": "claimed",
                "id": followup_id,
                "worker_id": clean_worker,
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
        if type(lease_seconds) is not int or lease_seconds < 1 or lease_seconds > 3600:
            return {"status": "not_claimed", "reason": "invalid_lease_seconds"}

        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_iso = now_dt.astimezone(timezone.utc).isoformat()
        lease_until_iso = (now_dt.astimezone(timezone.utc) + timedelta(seconds=lease_seconds)).isoformat()
        eff_ch = (delivery_channel or ctx.verified_channel or "").strip().lower()

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            if eff_ch in APPLICABLE_CHANNELS:
                ch_sql = "(applicable_channel IS NULL OR applicable_channel = ?)"
                ch_args: Tuple[Any, ...] = (eff_ch,)
            else:
                ch_sql = "applicable_channel IS NULL"
                ch_args = ()
            rows = conn.execute(
                f"""
                SELECT * FROM followups
                WHERE profile_id = ?
                  AND owner_user_id = ?
                  AND status = 'active'
                  AND next_eval_at_utc <= ?
                  AND (lease_until_utc IS NULL OR lease_until_utc <= ?)
                  AND {ch_sql}
                ORDER BY next_eval_at_utc ASC, created_at_utc ASC, id ASC
                LIMIT 10
                """,
                (ctx.profile_id, ctx.owner_user_id, now_iso, now_iso, *ch_args),
            ).fetchall()
            for r in rows:
                d = dict(r)
                if not can_access_followup(ctx, d, channel=delivery_channel)[0]:
                    continue
                cur = conn.execute(
                    """
                    UPDATE followups
                    SET lease_owner = ?, lease_until_utc = ?, updated_at_utc = ?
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
                        source_channel=eff_ch,
                        old_status="active",
                        new_status="active",
                        detail={"worker_id": clean_worker, "lease_until_utc": lease_until_iso},
                        ts_utc=now_iso,
                    )
                    return {
                        "status": "claimed",
                        "id": d["id"],
                        "worker_id": clean_worker,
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
        channel: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        clean_worker = str(worker_id or "").strip()
        if not clean_worker:
            return {"status": "rejected", "reason": "invalid_worker_id"}
        now_iso = utc_now(now)

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            row = conn.execute("SELECT * FROM followups WHERE id = ?", (followup_id,)).fetchone()
            if row is None:
                return {"status": "rejected", "reason": "not_found"}
            d = dict(row)
            ok, auth_err = can_access_followup(ctx, d, channel=channel)
            if not ok:
                return {"status": "rejected", "reason": auth_err}
            cur = conn.execute(
                """
                UPDATE followups
                SET lease_owner = NULL, lease_until_utc = NULL, updated_at_utc = ?
                WHERE id = ? AND lease_owner = ?
                """,
                (now_iso, followup_id, clean_worker),
            )
            if cur.rowcount != 1:
                return {"status": "rejected", "reason": "not_lease_owner"}
            return {"status": "released", "id": followup_id}

        return self._write_tx("release_lease", _tx)

    def reclaim_expired_leases(self, *, now: Optional[datetime] = None) -> int:
        now_iso = utc_now(now)

        def _tx(conn: sqlite3.Connection) -> int:
            cur = conn.execute(
                """
                UPDATE followups
                SET lease_owner = NULL, lease_until_utc = NULL, updated_at_utc = ?
                WHERE lease_until_utc IS NOT NULL AND lease_until_utc <= ?
                """,
                (now_iso, now_iso),
            )
            return int(cur.rowcount or 0)

        return int(self._write_tx("reclaim_expired_leases", _tx))

    def claim_delivery_attempt(
        self,
        followup_id: str,
        *,
        ctx: BridgeAccessContext,
        idempotency_key: str,
        bound_fact_id: str,
        bound_revision: int,
        target_channel: str,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Claim a unique delivery attempt BEFORE any external transport call."""
        clean_key = str(idempotency_key or "").strip()
        clean_ch = str(target_channel or "").strip().lower()
        if not clean_key or contains_secret(clean_key) or clean_ch not in APPLICABLE_CHANNELS:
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
                "SELECT attempt_id, status, message_id FROM delivery_attempts WHERE idempotency_key = ?",
                (clean_key,),
            ).fetchone()
            if existing is not None:
                return {
                    "status": "duplicate_attempt",
                    "existing_attempt_id": existing["attempt_id"],
                    "existing_status": existing["status"],
                    "message_id": existing["message_id"],
                }
            try:
                conn.execute(
                    """
                    INSERT INTO delivery_attempts (
                        attempt_id, followup_id, idempotency_key, bound_fact_id,
                        bound_revision, target_channel, status, created_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, 'claimed', ?)
                    """,
                    (attempt_id, followup_id, clean_key, bound_fact_id, int(bound_revision), clean_ch, now_iso),
                )
            except sqlite3.IntegrityError:
                dup = conn.execute(
                    "SELECT attempt_id, status, message_id FROM delivery_attempts WHERE idempotency_key = ?",
                    (clean_key,),
                ).fetchone()
                return {
                    "status": "duplicate_attempt",
                    "existing_attempt_id": dup["attempt_id"] if dup else None,
                    "existing_status": dup["status"] if dup else None,
                    "message_id": dup["message_id"] if dup else None,
                }
            return {"status": "claimed", "attempt_id": attempt_id, "followup_id": followup_id}

        return self._write_tx("claim_delivery_attempt", _tx)

    def finalize_delivery_attempt(
        self,
        attempt_id: str,
        *,
        status: str,
        ctx: BridgeAccessContext,
        message_id: Optional[str] = None,
        error_code: Optional[str] = None,
        summary: str = "",
        actor: str = "delivery",
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Atomically record delivery receipt/outcome and update follow-up state."""
        if status not in {"sent", "refused", "failed", "uncertain"}:
            return {"status": "rejected", "reason": "invalid_delivery_status"}
        clean_msg_id = str(message_id or "").strip() or None
        if status == "sent" and not clean_msg_id:
            return {"status": "rejected", "reason": "sent_requires_message_id"}
        clean_err = str(error_code or "").strip()[:120] or None
        clean_sum = " ".join(str(summary or "").split())[:240]
        if contains_secret(clean_msg_id or "") or contains_secret(clean_err or "") or contains_secret(clean_sum):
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
            if att["status"] != "claimed":
                return {
                    "status": "already_finalized",
                    "attempt_id": attempt_id,
                    "attempt_status": att["status"],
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
                    SET status = ?, lease_owner = NULL, lease_until_utc = NULL, updated_at_utc = ?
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
                    "message_id": clean_msg_id,
                    "error_code": clean_err,
                    "bound_fact_id": att["bound_fact_id"],
                    "bound_revision": att["bound_revision"],
                },
                ts_utc=now_iso,
            )
            return {
                "status": "finalized",
                "attempt_id": attempt_id,
                "attempt_status": status,
                "followup_id": fu["id"],
                "followup_status": new_fu_status,
            }

        return self._write_tx("finalize_delivery_attempt", _tx)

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
