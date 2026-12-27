"""Fail-closed authorization policy and read-only Astakos Memory access contract."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import threading
from typing import Any, Dict, List, Mapping, Optional, Tuple

from .structured_rules import canonical_structured_sha256
from .candidate_rules import project_structure, source_veto

APPLICABLE_CHANNELS = frozenset({"telegram", "whatsapp", "desktop", "discord", "slack", "signal"})
OWNER_LINK_TRANSPORTS = frozenset({"local", "desktop", "telegram", "whatsapp"})
BRIDGE_VISIBILITIES = frozenset({"global", "user_private"})
ALL_KNOWN_VISIBILITIES = frozenset({"global", "session", "user_private"})
ASTAKOS_SUPPORTED_SCHEMA_VERSION = 3


class AstakosSchemaVersionError(RuntimeError):
    """Raised when the Astakos Memory database schema is missing or unsupported."""


class AstakosReadOnlyError(RuntimeError):
    """Raised when reading the Astakos Memory database fails or violates read-only contract."""


def canonical_profile_id(hermes_home: Any) -> str:
    """Resolve normalized canonical profile ID from hermes_home (empty string if invalid)."""
    raw = str(hermes_home or "").strip()
    if not raw:
        return ""
    try:
        resolved = Path(raw).resolve()
    except OSError:
        resolved = Path(raw)
    return os.path.normcase(str(resolved))


def normalize_visibility(raw_visibility: Optional[str], legacy_scope: Optional[str] = None) -> str:
    """Normalize visibility across v2/v3 visibility and legacy scope, failing closed on unknown values."""
    if raw_visibility is not None:
        if not isinstance(raw_visibility, str):
            return ""
        val = raw_visibility.strip().lower()
        if val != "":
            return val if val in ALL_KNOWN_VISIBILITIES else ""

    if legacy_scope is None:
        return "global"
    if not isinstance(legacy_scope, str):
        return ""
    sc = legacy_scope.strip().lower()
    if sc == "":
        return "global"
    return sc if sc in ALL_KNOWN_VISIBILITIES else ""


def resolve_verified_channel(
    platform: str,
    gateway_session_key: str = "",
    caller_gsk: str = "",
) -> Optional[str]:
    """Bind current channel ONLY when trusted runtime platform & DM gateway key agree."""
    plat = (platform or "").strip().lower()
    if plat not in APPLICABLE_CHANNELS:
        return None
    gsk = (caller_gsk or gateway_session_key or "").strip().lower()
    if gsk:
        parts = gsk.split(":", 4)
        is_dm = (
            len(parts) == 5
            and parts[0] == "agent"
            and bool(parts[1])
            and parts[3] == "dm"
            and bool(parts[4])
        )
        if is_dm and (parts[2] == plat or (plat == "desktop" and parts[2] == "local")):
            return plat
        return None
    if plat == "desktop":
        return "desktop"
    return None


@dataclass(frozen=True)
class OwnerLinkPolicy:
    """Validated read-only owner-links mapping across Desktop/local and messaging transports."""

    links: Dict[str, Dict[str, str]]
    linked_owners: frozenset[str]

    @classmethod
    def empty(cls) -> "OwnerLinkPolicy":
        return cls(links={}, linked_owners=frozenset())

    def resolve_owner(
        self,
        channel: str,
        actor_id: str,
        *,
        gateway_session_key: str = "",
        is_bot: bool = False,
        trusted_desktop_owner: str = "",
    ) -> str:
        """Resolve canonical owner ID strictly fail-closed; returns '' when unverified."""
        uid = str(actor_id or "").strip()
        plat = str(channel or "").strip().lower()
        if not uid or is_bot or uid.startswith("bot:") or plat not in OWNER_LINK_TRANSPORTS:
            return ""

        gsk = str(gateway_session_key or "").strip().lower()
        parts = gsk.split(":", 4) if gsk else []
        desktop_over_local = plat == "desktop" and len(parts) == 5 and parts[2] == "local"
        is_trusted_dm = (
            len(parts) == 5
            and parts[0] == "agent"
            and bool(parts[1])
            and (parts[2] == plat or desktop_over_local)
            and parts[3] == "dm"
            and bool(parts[4])
        )
        if gsk and not is_trusted_dm:
            return ""

        clean_trusted_desk = str(trusted_desktop_owner or "").strip()
        if self.linked_owners:
            if not gsk and not (plat == "desktop" and clean_trusted_desk and clean_trusted_desk == uid):
                return ""
            mapped = self.links.get(plat, {}).get(uid)
            if mapped is None and plat == "desktop" and (desktop_over_local or not gsk):
                mapped = self.links.get("local", {}).get(uid)
            return mapped or ""

        if (
            plat in {"desktop", "local"}
            and clean_trusted_desk
            and clean_trusted_desk == uid
            and (not gsk or is_trusted_dm)
        ):
            return clean_trusted_desk
        return ""


def load_owner_links(path: Path) -> OwnerLinkPolicy:
    """Load and validate Astakos owner-links.json strictly read-only."""
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return OwnerLinkPolicy.empty()
    if not raw.strip():
        raise ValueError("owner_links file is empty")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("owner_links must be a mapping")
    cleaned: Dict[str, Dict[str, str]] = {}
    owners: set[str] = set()
    for channel, mapping in data.items():
        if channel not in OWNER_LINK_TRANSPORTS or not isinstance(mapping, dict):
            raise ValueError("Invalid owner_links transport")
        cleaned_ch: Dict[str, str] = {}
        for actor, owner in mapping.items():
            if (
                not isinstance(actor, str)
                or not actor
                or actor != actor.strip()
                or actor.startswith("bot:")
                or not isinstance(owner, str)
                or not owner
                or owner != owner.strip()
            ):
                raise ValueError("Invalid owner_links identity")
            cleaned_ch[actor] = owner
            owners.add(owner)
        cleaned[channel] = cleaned_ch
    return OwnerLinkPolicy(links=cleaned, linked_owners=frozenset(owners))


@dataclass(frozen=True)
class BridgeAccessContext:
    """Immutable per-operation security & channel context for the Follow-up Bridge."""

    profile_id: str
    owner_user_id: str = ""
    verified_channel: Optional[str] = None
    origin_channel: str = ""
    gateway_session_key: str = ""
    is_multiplexed: bool = False
    scheduled_review_only: bool = False
    scheduled_fact_ids: frozenset[str] = frozenset()
    candidate_grant: str = ""
    review_dependency_ids: frozenset[str] = frozenset()


@dataclass(frozen=True)
class CuratorLogPage:
    """Authorized incremental page from Astakos curator_log."""

    entries: List[Dict[str, Any]]
    next_cursor_id: int
    has_more: bool


def _norm_channel(value: Optional[str]) -> Optional[str]:
    clean = str(value or "").strip().lower()
    return clean if clean in APPLICABLE_CHANNELS else None


def _norm_fact_channel(value: Any) -> Tuple[Optional[str], bool]:
    """Return (normalized_channel_or_None, is_valid)."""
    if value is None:
        return None, True
    if not isinstance(value, str):
        return None, False
    clean = value.strip().lower()
    if not clean:
        return None, True
    if clean not in APPLICABLE_CHANNELS:
        return None, False
    return clean, True


def sql_astakos_retrieval_filter(
    ctx: BridgeAccessContext,
    *,
    delivery_channel: Optional[str] = None,
    alias: str = "f",
) -> Tuple[str, Tuple[Any, ...]]:
    """Fail-closed SQL WHERE clause for reading Astakos facts from the Bridge.

    Enforces:
    - verified caller channel present (NEVER substituted by delivery_channel)
    - exact profile_id match
    - visibility IN ('global', 'user_private') — NEVER 'session'
    - non-empty owner_user_id match for owner-restricted & user_private facts
    - channel boundary matching BOTH caller verified_channel and delivery_channel
    """
    caller_ch = _norm_channel(ctx.verified_channel)
    if caller_ch is None:
        return "0 = 1", ()

    if delivery_channel is not None:
        deliv = _norm_channel(delivery_channel)
        if deliv is None:
            return "0 = 1", ()
    else:
        deliv = None

    p = f"{alias}." if alias else ""
    if deliv is not None and deliv != caller_ch:
        ch_clause = f"COALESCE({p}applicable_channel, '') = ''"
        ch_params: Tuple[Any, ...] = ()
    else:
        ch_clause = f"(COALESCE({p}applicable_channel, '') = '' OR {p}applicable_channel = ?)"
        ch_params = (caller_ch,)

    clause = (
        f"{p}profile_id = ? AND ? != '' AND ("
        f"({p}visibility = 'global' AND ({p}owner_user_id = '' OR {p}owner_user_id = ?))"
        f" OR ({p}visibility = 'user_private' AND {p}owner_user_id != '' AND {p}owner_user_id = ?)"
        f") AND {ch_clause}"
    )
    params = (
        ctx.profile_id,
        ctx.owner_user_id,
        ctx.owner_user_id,
        ctx.owner_user_id,
        *ch_params,
    )
    return clause, params


def can_bind_fact(
    ctx: BridgeAccessContext,
    fact: Mapping[str, Any],
    *,
    delivery_channel: str,
) -> Tuple[bool, str]:
    """Deterministic fail-closed check before binding a follow-up to an Astakos fact."""
    if not ctx.profile_id:
        return False, "missing_profile_context"
    if str(fact.get("profile_id") or "") != ctx.profile_id:
        return False, "cross_profile_denied"
    if not ctx.owner_user_id:
        return False, "missing_owner_identity"

    caller_ch = _norm_channel(ctx.verified_channel)
    if caller_ch is None:
        return False, "missing_or_invalid_verified_channel"

    deliv = _norm_channel(delivery_channel)
    if not deliv:
        return False, "invalid_delivery_channel"

    if str(fact.get("status") or "") != "active":
        return False, "fact_not_active"

    vis = normalize_visibility(fact.get("visibility"), fact.get("scope"))
    if vis == "session":
        return False, "session_visibility_forbidden"
    if vis not in BRIDGE_VISIBILITIES:
        return False, "unknown_visibility"

    f_owner = str(fact.get("owner_user_id") or "")
    if f_owner and f_owner != ctx.owner_user_id:
        return False, "foreign_owner_denied"
    if vis == "user_private" and not f_owner:
        return False, "user_private_missing_owner"

    f_app_ch, ch_valid = _norm_fact_channel(fact.get("applicable_channel"))
    if not ch_valid:
        return False, "invalid_fact_applicable_channel"
    if f_app_ch is not None:
        if f_app_ch != deliv:
            return False, "channel_mismatch_denied"
        if f_app_ch != caller_ch:
            return False, "caller_channel_mismatch_denied"

    return True, ""


def can_access_followup(
    ctx: BridgeAccessContext,
    followup: Mapping[str, Any],
    *,
    channel: Optional[str] = None,
) -> Tuple[bool, str]:
    """Authorize reading or mutating an existing Bridge follow-up record."""
    if not ctx.profile_id:
        return False, "missing_profile_context"
    if not ctx.owner_user_id:
        return False, "missing_owner_identity"

    caller_ch = _norm_channel(ctx.verified_channel)
    if caller_ch is None:
        return False, "missing_or_invalid_verified_channel"

    req_ch: Optional[str] = None
    if channel is not None:
        req_ch = _norm_channel(channel)
        if req_ch is None:
            return False, "invalid_channel"

    if str(followup.get("profile_id") or "") != ctx.profile_id:
        return False, "cross_profile_denied"
    if str(followup.get("owner_user_id") or "") != ctx.owner_user_id:
        return False, "foreign_owner_denied"

    if ctx.scheduled_review_only:
        condition = followup.get("condition")
        if not isinstance(condition, Mapping):
            condition = _parse_json_dict(followup.get("condition_json"))
        grant = condition.get("bridge_m5_grant")
        if grant is not None and (not ctx.candidate_grant or grant != ctx.candidate_grant):
            return False, "candidate_grant_revoked"
        if (
            (condition.get("bridge_m4_review") is not True
             and followup.get("id") not in ctx.review_dependency_ids)
            or followup.get("delivery_channel") != caller_ch
        ):
            return False, "review_binding_required"

    vis = str(followup.get("visibility") or "")
    if vis not in BRIDGE_VISIBILITIES:
        return False, "forbidden_visibility"

    f_app_ch, ch_valid = _norm_fact_channel(followup.get("applicable_channel"))
    if not ch_valid:
        return False, "invalid_followup_applicable_channel"
    if f_app_ch is not None:
        if caller_ch != f_app_ch:
            return False, "channel_mismatch_denied"
        if req_ch is not None and req_ch != f_app_ch:
            return False, "channel_mismatch_denied"
    return True, ""


def can_link_fact(
    ctx: BridgeAccessContext,
    fact: Mapping[str, Any],
    *,
    followup: Mapping[str, Any],
    role: str,
) -> Tuple[bool, str]:
    """Authorize linking an Astakos fact snapshot to an authorized follow-up."""
    if not ctx.profile_id:
        return False, "missing_profile_context"
    if not ctx.owner_user_id:
        return False, "missing_owner_identity"
    caller_ch = _norm_channel(ctx.verified_channel)
    if caller_ch is None:
        return False, "missing_or_invalid_verified_channel"

    if str(fact.get("profile_id") or "") != ctx.profile_id:
        return False, "cross_profile_denied"

    vis = normalize_visibility(fact.get("visibility"), fact.get("scope"))
    if vis == "session":
        return False, "session_visibility_forbidden"
    if vis not in BRIDGE_VISIBILITIES:
        return False, "unknown_visibility"

    f_owner = str(fact.get("owner_user_id") or "")
    if f_owner and f_owner != ctx.owner_user_id:
        return False, "foreign_owner_denied"
    if vis == "user_private" and not f_owner:
        return False, "user_private_missing_owner"

    rev = fact.get("revision")
    if type(rev) is not int or rev < 1:
        return False, "invalid_fact_revision"

    f_status = str(fact.get("status") or "")
    if role in {"primary", "dependency", "split_candidate"}:
        if f_status != "active":
            return False, "fact_not_active"
    elif role in {"previous_version", "merged_source"}:
        if f_status not in {"active", "superseded", "archived"}:
            return False, "fact_status_not_linkable"
    else:
        return False, "invalid_link_role"

    f_app_ch, ch_valid = _norm_fact_channel(fact.get("applicable_channel"))
    if not ch_valid:
        return False, "invalid_fact_applicable_channel"
    if f_app_ch is not None:
        if f_app_ch != caller_ch:
            return False, "caller_channel_mismatch_denied"
        deliv_ch = _norm_channel(followup.get("delivery_channel"))
        if deliv_ch is None or f_app_ch != deliv_ch:
            return False, "channel_mismatch_denied"
        fu_app_ch, fu_ch_valid = _norm_fact_channel(followup.get("applicable_channel"))
        if not fu_ch_valid or (fu_app_ch is not None and f_app_ch != fu_app_ch):
            return False, "followup_channel_mismatch_denied"

    return True, ""


def _expiry_instant(value: str) -> datetime:
    instant = datetime.fromisoformat(value)
    return instant if instant.tzinfo is not None else instant.replace(tzinfo=timezone.utc)


def _expiry_is_current(expiry: Optional[str], now_iso: str) -> bool:
    try:
        return expiry is None or _expiry_instant(expiry) > _expiry_instant(now_iso)
    except (ValueError, TypeError, OverflowError):
        return False


def _interval_is_current(start: str, end: Optional[str], now_iso: str) -> bool:
    try:
        now = _expiry_instant(now_iso)
        return _expiry_instant(start) <= now and (end is None or now < _expiry_instant(end))
    except (ValueError, TypeError, OverflowError):
        return False


def is_interval_current(
    valid_from: str,
    valid_until: Optional[str],
    now: Optional[datetime] = None,
) -> bool:
    """Public temporal validity check matching AstakosReadOnlyClient SQLite interval semantics."""
    now_dt = now or datetime.now(timezone.utc)
    if now_dt.tzinfo is None:
        now_dt = now_dt.replace(tzinfo=timezone.utc)
    return _interval_is_current(str(valid_from or ""), valid_until, now_dt.astimezone(timezone.utc).isoformat())


def _fact_sha256(content: str) -> str:
    return hashlib.sha256((content or "").encode("utf-8")).hexdigest()


def _parse_json_list(raw: Any) -> List[Any]:
    if not raw:
        return []
    try:
        val = json.loads(raw)
        return val if isinstance(val, list) else []
    except Exception:
        return []


def _parse_json_dict(raw: Any) -> Dict[str, Any]:
    if not raw:
        return {}
    try:
        val = json.loads(raw)
        return val if isinstance(val, dict) else {}
    except Exception:
        return {}


class AstakosReadOnlyClient:
    """Strictly read-only SQLite WAL client enforcing Astakos schema v3 & authz parity."""

    def __init__(self, db_path: Path, *, busy_timeout_ms: int = 15000) -> None:
        self.db_path = Path(db_path)
        if not self.db_path.exists():
            raise FileNotFoundError(f"Astakos DB not found: {self.db_path}")
        resolved = self.db_path.resolve()
        self.busy_timeout_ms = max(500, int(busy_timeout_ms))
        self._lock = threading.RLock()
        self._closed = False
        self._conn = sqlite3.connect(
            f"{resolved.as_uri()}?mode=ro",
            uri=True,
            timeout=max(5.0, self.busy_timeout_ms / 1000.0),
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA query_only=ON")
            self._conn.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms}")
            self._conn.create_function("expiry_is_current", 2, _expiry_is_current, deterministic=True)
            self._conn.create_function("interval_is_current", 3, _interval_is_current, deterministic=True)
            self._conn.create_function("candidate_source_veto", 1, source_veto, deterministic=True)
        try:
            self.verify_schema_version()
        except Exception:
            self.close()
            raise

    def __enter__(self) -> "AstakosReadOnlyClient":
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
            raise RuntimeError("AstakosReadOnlyClient is closed")

    def verify_schema_version(self) -> int:
        with self._lock:
            self._ensure_open()
            try:
                row = self._conn.execute(
                    "SELECT value FROM schema_meta WHERE key = 'schema_version'"
                ).fetchone()
            except sqlite3.Error as exc:
                raise AstakosSchemaVersionError(f"Missing schema_meta in Astakos DB: {exc}") from exc
            if row is None:
                raise AstakosSchemaVersionError("Missing schema_version in Astakos DB")
            try:
                version = int(row["value"])
            except (TypeError, ValueError) as exc:
                raise AstakosSchemaVersionError(f"Invalid Astakos schema_version: {row['value']!r}") from exc
            if version != ASTAKOS_SUPPORTED_SCHEMA_VERSION:
                raise AstakosSchemaVersionError(
                    f"Unsupported Astakos schema_version={version}; expected {ASTAKOS_SUPPORTED_SCHEMA_VERSION}"
                )
            return version

    def get_mutation_seq(self) -> int:
        with self._lock:
            self._ensure_open()
            try:
                row = self._conn.execute(
                    "SELECT value FROM schema_meta WHERE key = 'mutation_seq'"
                ).fetchone()
            except sqlite3.Error as exc:
                raise AstakosReadOnlyError(f"Failed reading Astakos mutation_seq: {exc}") from exc
            if row is None:
                return 0
            try:
                return int(row["value"])
            except (TypeError, ValueError):
                return 0

    def get_max_curator_log_id(self, profile_id: str) -> int:
        """Read-only max curator_log ID for restore/regression detection without exposing content."""
        with self._lock:
            self._ensure_open()
            if not profile_id:
                return 0
            try:
                row = self._conn.execute(
                    "SELECT COALESCE(MAX(id), 0) AS max_id FROM curator_log WHERE profile_id = ?",
                    (profile_id,),
                ).fetchone()
            except sqlite3.Error as exc:
                raise AstakosReadOnlyError(f"Failed reading Astakos curator_log ceiling: {exc}") from exc
            return int(row["max_id"]) if row is not None else 0

    def get_authorized_fact(
        self,
        fact_id: str,
        ctx: BridgeAccessContext,
        *,
        delivery_channel: str,
        now: Optional[datetime] = None,
    ) -> Optional[Dict[str, Any]]:
        """Fetch an active, unexpired, authorized Astakos fact suitable for binding."""
        with self._lock:
            self._ensure_open()
            if not fact_id or not ctx.profile_id or not ctx.owner_user_id or _norm_channel(ctx.verified_channel) is None:
                return None
            if ctx.scheduled_review_only and fact_id not in ctx.scheduled_fact_ids:
                return None
            now_dt = now or datetime.now(timezone.utc)
            if now_dt.tzinfo is None:
                now_dt = now_dt.replace(tzinfo=timezone.utc)
            now_iso = now_dt.astimezone(timezone.utc).isoformat()

            clause, params = sql_astakos_retrieval_filter(ctx, delivery_channel=delivery_channel, alias="")
            try:
                row = self._conn.execute(
                    f"""
                    SELECT id, profile_id, owner_user_id, visibility, scope, session_id,
                           applicable_channel, origin_channel, memory_type, slot_key, entity, entity_id,
                           attribute, domain, structured_value_json, content, verification_state,
                           confidence, importance, status, superseded_by, superseded_by_ids_json,
                           merged_from_json, revision, observed_at, valid_from, valid_until,
                           relation_type, state_markers_json, created_at, updated_at
                    FROM facts
                    WHERE id = ?
                      AND status = 'active'
                      AND interval_is_current(valid_from, valid_until, ?)
                      AND {clause}
                    """,
                    (fact_id, now_iso, *params),
                ).fetchone()
            except sqlite3.Error as exc:
                raise AstakosReadOnlyError(f"Failed reading Astakos fact: {exc}") from exc
        if row is None:
            return None
        fact = dict(row)
        ok, _ = can_bind_fact(ctx, fact, delivery_channel=delivery_channel)
        if not ok:
            return None
        fact["superseded_by_ids"] = _parse_json_list(fact.get("superseded_by_ids_json"))
        fact["merged_from"] = _parse_json_list(fact.get("merged_from_json"))
        fact["state_markers"] = _parse_json_list(fact.get("state_markers_json"))
        fact["structured_value"] = _parse_json_dict(fact.get("structured_value_json"))
        fact["structured_sha256"] = canonical_structured_sha256(fact["structured_value"])
        fact["content_sha256"] = _fact_sha256(str(fact.get("content") or ""))
        return fact

    def get_fact_lineage_snapshot(
        self,
        fact_id: str,
        ctx: BridgeAccessContext,
        *,
        delivery_channel: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Fetch authorized lifecycle/lineage metadata for any fact status (active/superseded/archived/forgotten)."""
        with self._lock:
            self._ensure_open()
            if not fact_id or not ctx.profile_id or not ctx.owner_user_id or _norm_channel(ctx.verified_channel) is None:
                return None
            if ctx.scheduled_review_only and fact_id not in ctx.scheduled_fact_ids:
                return None
            clause, params = sql_astakos_retrieval_filter(ctx, delivery_channel=delivery_channel, alias="")
            try:
                row = self._conn.execute(
                    f"""
                    SELECT id, profile_id, owner_user_id, visibility, scope, applicable_channel, origin_channel,
                           memory_type, slot_key, entity, attribute, structured_value_json, verification_state, status, superseded_by,
                           superseded_by_ids_json, merged_from_json, revision, valid_from, valid_until,
                           content, updated_at
                    FROM facts
                    WHERE id = ? AND {clause}
                    """,
                    (fact_id, *params),
                ).fetchone()
            except sqlite3.Error as exc:
                raise AstakosReadOnlyError(f"Failed reading Astakos lineage snapshot: {exc}") from exc
        if row is None:
            return None
        fact = dict(row)
        vis = normalize_visibility(fact.get("visibility"), fact.get("scope"))
        if vis not in BRIDGE_VISIBILITIES:
            return None
        fact["superseded_by_ids"] = _parse_json_list(fact.pop("superseded_by_ids_json", "[]"))
        fact["merged_from"] = _parse_json_list(fact.pop("merged_from_json", "[]"))
        fact["structured_value"] = _parse_json_dict(fact.pop("structured_value_json", "{}"))
        fact["structured_sha256"] = canonical_structured_sha256(fact["structured_value"])
        fact["content_sha256"] = _fact_sha256(str(fact.pop("content", "") or ""))
        return fact

    def candidate_changes(self, scope: "CandidateReadScope", after: int, *, limit: int = 50):
        """Read a head/anchor/page snapshot. Log text, slots and sessions never leave SQLite."""
        def stamp(row):
            return hashlib.sha256(json.dumps(list(row), separators=(",", ":")).encode()).hexdigest() if row else ""

        with self._lock:
            self._ensure_open()
            self._conn.execute("BEGIN")
            try:
                profile = scope.ctx.profile_id
                projection = "SELECT id, action, target_id, ts FROM curator_log WHERE profile_id = ?"
                head = self._conn.execute(projection + " ORDER BY id DESC LIMIT 1", (profile,)).fetchone()
                anchor = self._conn.execute(projection + " AND id = ?", (profile, after)).fetchone()
                sequence = self.get_mutation_seq()
                clause, params = sql_astakos_retrieval_filter(
                    scope.ctx, delivery_channel=scope.ctx.verified_channel,
                )
                extra = "" if scope.include_unscoped else " AND f.applicable_channel = ?"
                extra_params = () if scope.include_unscoped else (scope.ctx.verified_channel,)
                rows = self._conn.execute(
                    f"""SELECT l.id, l.action, l.target_id, l.ts, f.id AS allowed_target
                        FROM curator_log l LEFT JOIN facts f ON f.id = l.target_id
                            AND f.owner_user_id = ? AND {clause}{extra}
                        WHERE l.profile_id = ? AND l.id > ? ORDER BY l.id LIMIT ?""",
                    (scope.ctx.owner_user_id, *params, *extra_params, profile, after, min(50, max(1, limit))),
                ).fetchall()
                return (
                    (int(head["id"]) if head else 0, sequence, stamp(head)), stamp(anchor),
                    [(int(row["id"]), row["action"], row["allowed_target"], stamp(row[:4]), str(row["ts"] or "")) for row in rows],
                )
            finally:
                self._conn.execute("ROLLBACK")

    def get_candidate_fact(self, scope: "CandidateReadScope", fact_id: str, *, allow_unscoped_lineage: bool = False):
        """Read structured evidence only for an explicit event, tracked binding or lineage edge."""
        if fact_id not in scope.fact_ids:
            return None
        ctx = scope.ctx
        clause, args = sql_astakos_retrieval_filter(ctx, delivery_channel=ctx.verified_channel)
        channel_sql = "" if (scope.include_unscoped or allow_unscoped_lineage) else " AND f.applicable_channel = ?"
        channel_args = () if (scope.include_unscoped or allow_unscoped_lineage) else (ctx.verified_channel,)
        with self._lock:
            self._ensure_open()
            row = self._conn.execute(
                f"""
                SELECT f.id, f.revision, f.status, f.verification_state, f.visibility, f.applicable_channel,
                       f.observed_at, f.created_at, f.valid_from,
                       f.valid_until, f.superseded_by, f.superseded_by_ids_json, f.merged_from_json,
                       candidate_source_veto(substr(f.content,1,1201)) AS source_veto,
                       CASE WHEN length(f.structured_value_json) <= 8192 THEN f.structured_value_json END AS sv,
                       CASE WHEN length(f.state_markers_json) <= 1024 THEN f.state_markers_json END AS markers,
                       CASE WHEN f.state_markers_json IS NOT NULL AND length(f.state_markers_json) > 1024 THEN 1 ELSE 0 END AS markers_oversized
                FROM facts f WHERE f.id = ? AND f.owner_user_id = ? AND {clause}{channel_sql}
                """,
                (fact_id, ctx.owner_user_id, *args, *channel_args),
            ).fetchone()
        if row is None:
            return None
        fact = dict(row)
        markers_oversized = bool(fact.pop("markers_oversized", 0))
        if markers_oversized:
            fact["source_veto"] = True
        try:
            raw = _parse_json_dict(fact.pop("sv"))
            fact["structured_sha256"] = canonical_structured_sha256(raw)
            fact["structured"] = project_structure(raw)
            fact["markers"] = [] if markers_oversized else _parse_json_list(fact["markers"])
        except (ValueError, RecursionError):
            return None
        fact["children"] = _parse_json_list(fact.pop("superseded_by_ids_json")) or [fact["superseded_by"]]
        fact["parents"] = _parse_json_list(fact.pop("merged_from_json"))
        return fact

    def read_curator_log_since(
        self,
        last_id: int,
        *,
        ctx: BridgeAccessContext,
        delivery_channel: Optional[str] = None,
        limit: int = 200,
    ) -> CuratorLogPage:
        """Read-only incremental cursor scan returning ONLY authorized, sanitized curator_log entries."""
        cur_cursor = int(last_id)
        if not ctx.profile_id or not ctx.owner_user_id or _norm_channel(ctx.verified_channel) is None:
            with self._lock:
                self._ensure_open()
            return CuratorLogPage(entries=[], next_cursor_id=cur_cursor, has_more=False)
        if delivery_channel is not None and _norm_channel(delivery_channel) is None:
            with self._lock:
                self._ensure_open()
            return CuratorLogPage(entries=[], next_cursor_id=cur_cursor, has_more=False)

        safe_limit = max(1, min(1000, int(limit)))
        with self._lock:
            self._ensure_open()
            try:
                raw_rows = self._conn.execute(
                    """
                    SELECT id, ts, profile_id, action, target_id, source
                    FROM curator_log
                    WHERE profile_id = ? AND id > ?
                    ORDER BY id ASC
                    LIMIT ?
                    """,
                    (ctx.profile_id, cur_cursor, safe_limit + 1),
                ).fetchall()
            except sqlite3.Error as exc:
                raise AstakosReadOnlyError(f"Failed scanning Astakos curator_log: {exc}") from exc

            has_more = len(raw_rows) > safe_limit
            batch = raw_rows[:safe_limit]
            if not batch:
                return CuratorLogPage(entries=[], next_cursor_id=cur_cursor, has_more=False)

            max_seen_id = cur_cursor
            clause, params = sql_astakos_retrieval_filter(ctx, delivery_channel=delivery_channel, alias="")
            authorized: List[Dict[str, Any]] = []
            for r in batch:
                row_id = int(r["id"])
                if row_id > max_seen_id:
                    max_seen_id = row_id
                target_id = str(r["target_id"] or "").strip()
                if not target_id or (ctx.scheduled_review_only and target_id not in ctx.scheduled_fact_ids):
                    continue
                try:
                    fact_row = self._conn.execute(
                        f"""
                        SELECT id, visibility, scope, slot_key, status, revision, applicable_channel
                        FROM facts
                        WHERE id = ? AND {clause}
                        """,
                        (target_id, *params),
                    ).fetchone()
                except sqlite3.Error as exc:
                    raise AstakosReadOnlyError(f"Failed verifying curator_log target fact: {exc}") from exc
                if fact_row is None:
                    continue
                vis = normalize_visibility(fact_row["visibility"], fact_row["scope"])
                if vis not in BRIDGE_VISIBILITIES:
                    continue
                authorized.append(
                    {
                        "id": row_id,
                        "ts": str(r["ts"] or ""),
                        "profile_id": str(r["profile_id"] or ""),
                        "action": str(r["action"] or ""),
                        "target_id": target_id,
                        "slot_key": str(fact_row["slot_key"] or ""),
                        "source": str(r["source"] or ""),
                        "fact_status": str(fact_row["status"] or ""),
                        "fact_revision": int(fact_row["revision"] or 1),
                        "applicable_channel": fact_row["applicable_channel"],
                    }
                )
            return CuratorLogPage(entries=authorized, next_cursor_id=max_seen_id, has_more=has_more)


@dataclass(frozen=True)
class CandidateReadScope:
    """A bounded grant for an authenticated detection policy and specific fact IDs."""

    ctx: BridgeAccessContext
    grant: str
    include_unscoped: bool
    fact_ids: frozenset[str] = frozenset()
    verified_recipient: str = ""

    def __post_init__(self):
        if (not self.ctx.profile_id or not self.ctx.owner_user_id
                or self.ctx.verified_channel != "telegram" or not self.ctx.scheduled_review_only
                or self.ctx.candidate_grant != self.grant or not self.grant):
            raise PermissionError("invalid_candidate_scope")
        if self.verified_recipient:
            prefix = f"{self.ctx.verified_channel}:"
            if (not isinstance(self.verified_recipient, str)
                    or self.verified_recipient != self.verified_recipient.strip()
                    or not self.verified_recipient.startswith(prefix)
                    or len(self.verified_recipient) <= len(prefix)):
                raise PermissionError("invalid_candidate_scope")
