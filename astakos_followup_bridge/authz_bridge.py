"""Fail-closed authorization policy and read-only Astakos Memory access contract."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Mapping, Optional, Tuple

APPLICABLE_CHANNELS = frozenset({"telegram", "whatsapp", "desktop", "discord", "slack", "signal"})
OWNER_LINK_TRANSPORTS = frozenset({"local", "desktop", "telegram", "whatsapp"})
BRIDGE_VISIBILITIES = frozenset({"global", "user_private"})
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
    """Normalize visibility across v2/v3 visibility and v1 legacy scope values."""
    val = (raw_visibility or "").strip().lower()
    if val in {"global", "session", "user_private"}:
        return val
    sc = (legacy_scope or "").strip().lower()
    if sc == "session":
        return "session"
    if sc == "user_private":
        return "user_private"
    return "global"


def resolve_verified_channel(
    platform: str,
    gateway_session_key: str = "",
    caller_gsk: str = "",
) -> Optional[str]:
    """Bind current channel ONLY when trusted runtime platform & gateway key agree on an applicable channel."""
    plat = (platform or "").strip().lower()
    if plat not in APPLICABLE_CHANNELS:
        return None
    gsk = (caller_gsk or gateway_session_key or "").strip().lower()
    if gsk:
        if f":{plat}:" in gsk:
            return plat
        if plat == "desktop":
            parts = gsk.split(":", 4)
            if (
                len(parts) == 5
                and parts[0] == "agent"
                and parts[1]
                and parts[2] == "local"
                and parts[3] == "dm"
                and parts[4]
            ):
                return "desktop"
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
    ) -> str:
        """Resolve canonical owner ID fail-closed; returns '' when unverified or bot."""
        uid = str(actor_id or "").strip()
        plat = str(channel or "").strip().lower()
        if not uid or is_bot or uid.startswith("bot:"):
            return ""
        if not self.linked_owners:
            return uid
        gsk = str(gateway_session_key or "").strip()
        parts = gsk.split(":", 4)
        desktop_over_local = plat == "desktop" and len(parts) == 5 and parts[2] == "local"
        trusted_dm = (
            len(parts) == 5
            and parts[0] == "agent"
            and bool(parts[1])
            and (parts[2] == plat or desktop_over_local)
            and parts[3] == "dm"
            and bool(parts[4])
        )
        if not trusted_dm:
            return "" if uid in self.linked_owners else ""
        mapped = self.links.get(plat, {}).get(uid)
        if mapped is None and desktop_over_local:
            mapped = self.links.get("local", {}).get(uid)
        if mapped is not None:
            return mapped
        return "" if uid in self.linked_owners else uid


def load_owner_links(path: Path) -> OwnerLinkPolicy:
    """Load and validate Astakos owner-links.json strictly read-only."""
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return OwnerLinkPolicy.empty()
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


def _norm_channel(value: Optional[str]) -> Optional[str]:
    clean = str(value or "").strip().lower()
    return clean if clean in APPLICABLE_CHANNELS else None


def sql_astakos_retrieval_filter(
    ctx: BridgeAccessContext,
    *,
    delivery_channel: Optional[str] = None,
    alias: str = "f",
) -> Tuple[str, Tuple[Any, ...]]:
    """Fail-closed SQL WHERE clause for reading Astakos facts from the Bridge.

    Enforces:
    - exact profile_id match
    - visibility IN ('global', 'user_private') — NEVER 'session'
    - non-empty owner_user_id match for owner-restricted & user_private facts
    - channel boundary matching BOTH delivery_channel and ctx.verified_channel when present
    """
    p = f"{alias}." if alias else ""
    deliv = _norm_channel(delivery_channel) or ""
    caller_ch = _norm_channel(ctx.verified_channel) or ""

    if deliv and caller_ch and deliv != caller_ch:
        # Fact with applicable_channel cannot simultaneously match two distinct channels.
        ch_clause = f"COALESCE({p}applicable_channel, '') = ''"
        ch_params: Tuple[Any, ...] = ()
    else:
        eff_ch = deliv or caller_ch
        ch_clause = f"(COALESCE({p}applicable_channel, '') = '' OR (? != '' AND {p}applicable_channel = ?))"
        ch_params = (eff_ch, eff_ch)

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

    raw_app_ch = fact.get("applicable_channel")
    f_app_ch = str(raw_app_ch).strip().lower() if raw_app_ch is not None and str(raw_app_ch).strip() else None
    if f_app_ch is not None:
        if f_app_ch not in APPLICABLE_CHANNELS:
            return False, "invalid_fact_applicable_channel"
        if f_app_ch != deliv:
            return False, "channel_mismatch_denied"
        caller_ch = _norm_channel(ctx.verified_channel)
        if caller_ch is not None and f_app_ch != caller_ch:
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
    if str(followup.get("profile_id") or "") != ctx.profile_id:
        return False, "cross_profile_denied"
    if str(followup.get("owner_user_id") or "") != ctx.owner_user_id:
        return False, "foreign_owner_denied"

    vis = str(followup.get("visibility") or "")
    if vis not in BRIDGE_VISIBILITIES:
        return False, "forbidden_visibility"

    raw_app_ch = followup.get("applicable_channel")
    f_app_ch = str(raw_app_ch).strip().lower() if raw_app_ch is not None and str(raw_app_ch).strip() else None
    if f_app_ch is not None:
        eff_ch = _norm_channel(channel) or _norm_channel(ctx.verified_channel)
        if not eff_ch or eff_ch != f_app_ch:
            return False, "channel_mismatch_denied"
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


class AstakosReadOnlyClient:
    """Strictly read-only SQLite WAL client enforcing Astakos schema v3 & authz parity."""

    def __init__(self, db_path: Path, *, busy_timeout_ms: int = 15000) -> None:
        self.db_path = Path(db_path)
        if not self.db_path.exists():
            raise FileNotFoundError(f"Astakos DB not found: {self.db_path}")
        resolved = self.db_path.resolve()
        self.busy_timeout_ms = max(500, int(busy_timeout_ms))
        self._closed = False
        self._conn = sqlite3.connect(
            f"{resolved.as_uri()}?mode=ro",
            uri=True,
            timeout=max(5.0, self.busy_timeout_ms / 1000.0),
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA query_only=ON")
        self._conn.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms}")
        self._conn.create_function("expiry_is_current", 2, _expiry_is_current, deterministic=True)
        self._conn.create_function("interval_is_current", 3, _interval_is_current, deterministic=True)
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
        self._ensure_open()
        row = self._conn.execute(
            "SELECT value FROM schema_meta WHERE key = 'mutation_seq'"
        ).fetchone()
        if row is None:
            return 0
        try:
            return int(row["value"])
        except (TypeError, ValueError):
            return 0

    def get_authorized_fact(
        self,
        fact_id: str,
        ctx: BridgeAccessContext,
        *,
        delivery_channel: str,
        now: Optional[datetime] = None,
    ) -> Optional[Dict[str, Any]]:
        """Fetch an active, unexpired, authorized Astakos fact suitable for binding."""
        self._ensure_open()
        if not fact_id or not ctx.profile_id or not ctx.owner_user_id:
            return None
        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_iso = now_dt.astimezone(timezone.utc).isoformat()

        clause, params = sql_astakos_retrieval_filter(ctx, delivery_channel=delivery_channel, alias="")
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
        if row is None:
            return None
        fact = dict(row)
        ok, _ = can_bind_fact(ctx, fact, delivery_channel=delivery_channel)
        if not ok:
            return None
        fact["superseded_by_ids"] = _parse_json_list(fact.get("superseded_by_ids_json"))
        fact["merged_from"] = _parse_json_list(fact.get("merged_from_json"))
        fact["state_markers"] = _parse_json_list(fact.get("state_markers_json"))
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
        self._ensure_open()
        if not fact_id or not ctx.profile_id or not ctx.owner_user_id:
            return None
        clause, params = sql_astakos_retrieval_filter(ctx, delivery_channel=delivery_channel, alias="")
        row = self._conn.execute(
            f"""
            SELECT id, profile_id, owner_user_id, visibility, applicable_channel, memory_type,
                   slot_key, entity, attribute, status, superseded_by, superseded_by_ids_json,
                   merged_from_json, revision, valid_from, valid_until, content, updated_at
            FROM facts
            WHERE id = ? AND {clause}
            """,
            (fact_id, *params),
        ).fetchone()
        if row is None:
            return None
        fact = dict(row)
        fact["superseded_by_ids"] = _parse_json_list(fact.pop("superseded_by_ids_json", "[]"))
        fact["merged_from"] = _parse_json_list(fact.pop("merged_from_json", "[]"))
        fact["content_sha256"] = _fact_sha256(str(fact.pop("content", "") or ""))
        return fact

    def read_curator_log_since(
        self,
        last_id: int,
        *,
        profile_id: str,
        limit: int = 200,
    ) -> List[Dict[str, Any]]:
        """Read-only cursor scan over Astakos curator_log for a single profile."""
        self._ensure_open()
        if not profile_id:
            return []
        safe_limit = max(1, min(1000, int(limit)))
        rows = self._conn.execute(
            """
            SELECT id, ts, profile_id, session_id, action, target_id, slot_key, reason, source
            FROM curator_log
            WHERE profile_id = ? AND id > ?
            ORDER BY id ASC
            LIMIT ?
            """,
            (profile_id, int(last_id), safe_limit),
        ).fetchall()
        return [dict(r) for r in rows]
