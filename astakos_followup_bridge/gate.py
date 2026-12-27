"""Deterministic M3 Send Gate and read-only Autonomous coexistence reader (zero LLM calls)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone, tzinfo
import json
from pathlib import Path
import sqlite3
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from zoneinfo import ZoneInfo

from .authz_bridge import BridgeAccessContext, _norm_channel, can_access_followup
from .bridge_store import BridgeStore, LIFETIME_MAX_SENDS, TERMINAL_STATUSES, _tzdb_available, validate_timezone
from .candidate_rules import OUTCOME_CHECKIN
from .secrets import fold_greek


GATE_DECISIONS = frozenset(
    {
        "eligible",
        "held_night",
        "held_cooldown",
        "held_muted",
        "held_dependency",
        "held_recheck",
        "held_restore_divergence",
        "held_uncertain",
        "expired",
        "unauthorized",
        "not_due",
        "max_sends_reached",
        "terminal",
    }
)


def _last_sunday_0100_utc(year: int, month: int) -> datetime:
    if month == 12:
        next_month = datetime(year + 1, 1, 1, tzinfo=timezone.utc)
    else:
        next_month = datetime(year, month + 1, 1, tzinfo=timezone.utc)
    last_day = next_month - timedelta(days=1)
    # weekday(): Monday=0 .. Sunday=6
    offset_to_sunday = (last_day.weekday() - 6) % 7
    sunday = last_day - timedelta(days=offset_to_sunday)
    return sunday.replace(hour=1, minute=0, second=0, microsecond=0)


class _EuropeAthensFallbackTz(tzinfo):
    """Exact stdlib EU DST rule for Europe/Athens when Windows Python lacks tzdata."""

    def _is_dst(self, dt: datetime) -> bool:
        # Convert wall clock conservatively via standard EET (UTC+2) anchor first, matching ZoneInfo fold semantics.
        utc_guess = dt.replace(tzinfo=None) - timedelta(hours=2)
        utc_guess = utc_guess.replace(tzinfo=timezone.utc)
        start = _last_sunday_0100_utc(utc_guess.year, 3)
        end = _last_sunday_0100_utc(utc_guess.year, 10)
        return start <= utc_guess < end

    def fromutc(self, dt: datetime) -> datetime:
        if dt.tzinfo is not self:
            raise ValueError("dt.tzinfo must be this timezone")
        utc_dt = dt.replace(tzinfo=timezone.utc)
        start = _last_sunday_0100_utc(utc_dt.year, 3)
        end = _last_sunday_0100_utc(utc_dt.year, 10)
        offset = timedelta(hours=3) if (start <= utc_dt < end) else timedelta(hours=2)
        return (utc_dt + offset).replace(tzinfo=self)

    def utcoffset(self, dt: Optional[datetime]) -> timedelta:
        if dt is None:
            return timedelta(hours=2)
        # Disambiguate fold=1 in the autumn repeated hour (03:00-03:59 local EET vs 03:00-03:59 EEST)
        naive = dt.replace(tzinfo=None)
        if naive.month == 10:
            end_utc = _last_sunday_0100_utc(naive.year, 10).replace(tzinfo=None)
            eest_end = end_utc + timedelta(hours=3)  # 04:00 local
            eet_start = end_utc + timedelta(hours=2)  # 03:00 local
            if eet_start <= naive < eest_end and getattr(dt, "fold", 0) == 1:
                return timedelta(hours=2)
        return timedelta(hours=3) if self._is_dst(dt) else timedelta(hours=2)

    def dst(self, dt: Optional[datetime]) -> timedelta:
        return timedelta(hours=1) if self.utcoffset(dt) == timedelta(hours=3) else timedelta(hours=0)

    def tzname(self, dt: Optional[datetime]) -> str:
        return "EEST" if self.utcoffset(dt) == timedelta(hours=3) else "EET"


_ATHENS_FALLBACK_TZ = _EuropeAthensFallbackTz()


def resolve_gate_tzinfo(tz_name: str) -> tzinfo:
    """Resolve an IANA timezone for gate evaluation, supporting Europe/Athens even without tzdata."""
    clean = str(tz_name or "").strip()
    if not clean:
        raise ValueError("timezone must be non-empty")
    if clean == "UTC":
        return timezone.utc
    if _tzdb_available():
        return ZoneInfo(validate_timezone(clean))
    if clean == "Europe/Athens":
        return _ATHENS_FALLBACK_TZ
    # Other non-UTC zones remain strictly fail-closed via validate_timezone()
    validate_timezone(clean)
    return timezone.utc


@dataclass(frozen=True)
class SendGatePolicy:
    """Configurable deterministic anti-spam and delivery gate policy."""

    timezone: str = "Europe/Athens"
    quiet_start_hour: int = 23
    quiet_end_hour: int = 8
    cooldown_minutes: int = 90
    max_batch_size: int = 3
    max_message_lines: int = 6
    max_message_chars: int = 1200
    respect_autonomous_cooldown: bool = True
    autonomous_fail_mode: str = "degrade_local"  # "degrade_local" | "fail_closed"
    muted_categories: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        resolve_gate_tzinfo(self.timezone)
        if type(self.quiet_start_hour) is not int or not (0 <= self.quiet_start_hour <= 23):
            raise ValueError("quiet_start_hour must be an integer in 0..23")
        if type(self.quiet_end_hour) is not int or not (0 <= self.quiet_end_hour <= 23):
            raise ValueError("quiet_end_hour must be an integer in 0..23")
        if type(self.cooldown_minutes) is not int or self.cooldown_minutes < 0:
            raise ValueError("cooldown_minutes must be a non-negative integer")
        if type(self.max_batch_size) is not int or not (1 <= self.max_batch_size <= 20):
            raise ValueError("max_batch_size must be in 1..20")
        if type(self.max_message_lines) is not int or not (1 <= self.max_message_lines <= 30):
            raise ValueError("max_message_lines must be in 1..30")
        if type(self.max_message_chars) is not int or self.max_message_chars < 40:
            raise ValueError("max_message_chars must be >= 40")
        if self.autonomous_fail_mode not in {"degrade_local", "fail_closed"}:
            raise ValueError("autonomous_fail_mode must be 'degrade_local' or 'fail_closed'")

    def is_quiet_hour(self, now_dt: datetime) -> Tuple[bool, int]:
        tz_obj = resolve_gate_tzinfo(self.timezone)
        utc_dt = now_dt.replace(tzinfo=timezone.utc) if now_dt.tzinfo is None else now_dt.astimezone(timezone.utc)
        local_dt = utc_dt.astimezone(tz_obj)
        hr = int(local_dt.hour)
        start = self.quiet_start_hour
        end = self.quiet_end_hour
        if start == end:
            return False, hr
        if start > end:
            return (hr >= start or hr < end), hr
        return (start <= hr < end), hr


@dataclass(frozen=True)
class AutonomousSnapshot:
    """Read-only observation of Hermes Autonomous's last_send & active follow-up subjects."""

    status: str  # "ok" | "absent" | "disabled" | "read_error"
    last_send_ts: Optional[float] = None
    active_subjects: Tuple[str, ...] = ()
    error: str = ""


_AUTONOMOUS_PLUGIN_NAME = "hermes-autonomous"
_INACTIVE_CRON_STATES = frozenset({"paused", "disabled", "completed", "cancelled", "removed"})


def _safe_profile_file(home: Path, *parts: str) -> Tuple[str, Optional[Path]]:
    """Return ('ok', path), ('absent', None), or ('unreadable', None) without following symlinks."""
    try:
        root = Path(home).resolve()
    except OSError:
        return "unreadable", None
    cur = root
    for part in parts:
        cur = cur / part
        try:
            if cur.is_symlink():
                return "unreadable", None
            if not cur.exists():
                return "absent", None
            if cur.resolve() != cur:
                return "unreadable", None
        except OSError:
            return "unreadable", None
    try:
        if not cur.is_file():
            return "unreadable", None
    except OSError:
        return "unreadable", None
    return "ok", cur


def _is_autonomous_cron_job(job: Mapping[str, Any]) -> bool:
    script = str(job.get("script") or "").replace("\\", "/")
    if Path(script).name == "followup-digest.py":
        return True
    for key in ("monitor_script", "monitor", "monitorScript"):
        mon = str(job.get(key) or "").replace("\\", "/")
        if Path(mon).name == "followup-wake.py":
            return True
    prompt = str(job.get("prompt") or "").replace("\\", "/")
    if "hermes-autonomous" in prompt and "prompts/review.md" in prompt:
        return True
    name = str(job.get("name") or "").lower()
    return "proactive follow-ups" in name or "主动跟进" in name


def _autonomous_cron_state(home: Path) -> str:
    """Return 'absent' | 'none' | 'enabled' | 'disabled' | 'unreadable'."""
    state, path = _safe_profile_file(home, "cron", "jobs.json")
    if state != "ok" or path is None:
        return state
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        return "unreadable"
    if isinstance(data, list):
        jobs = data
    elif isinstance(data, Mapping) and isinstance(data.get("jobs"), list):
        jobs = data["jobs"]
    else:
        return "unreadable"
    if any(not isinstance(job, Mapping) for job in jobs):
        return "unreadable"
    matching = [job for job in jobs if _is_autonomous_cron_job(job)]
    if not matching:
        return "none"
    for job in matching:
        if (
            job.get("enabled") is not False
            and job.get("paused") is not True
            and str(job.get("state") or "").strip().lower() not in _INACTIVE_CRON_STATES
        ):
            return "enabled"
    return "disabled"


_YAML_NON_STRINGS = frozenset({"true", "false", "null", "yes", "no", "on", "off", "~"})


def _strip_yaml_comment(line: str) -> str:
    quote: Optional[str] = None
    for idx, ch in enumerate(line):
        if quote is not None:
            if ch == quote:
                quote = None
            continue
        if ch in {"'", '"'}:
            quote = ch
        elif ch == "#" and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx].rstrip()
    return line.rstrip()


def _parse_yaml_scalar_str(raw: str) -> Optional[str]:
    val = raw.strip()
    if not val:
        return None
    if val[0] in {"'", '"'}:
        q = val[0]
        if len(val) < 2 or val[-1] != q or q in val[1:-1]:
            return None
        if q == '"' and "\\" in val[1:-1]:
            return None
        inner = val[1:-1]
        return inner if inner else None
    if val[0] in "&*![{|?>:-@`" or any(ch in val for ch in ",[]{}"):
        return None
    if ": " in val or val.endswith(":"):
        return None
    low = val.lower()
    if low in _YAML_NON_STRINGS:
        return None
    try:
        float(val)
        return None
    except ValueError:
        pass
    return val


def _parse_yaml_flow_list(raw: str) -> Optional[List[str]]:
    val = raw.strip()
    if not (val.startswith("[") and val.endswith("]")):
        return None
    inner = val[1:-1].strip()
    if not inner:
        return []
    items: List[str] = []
    cur: List[str] = []
    quote: Optional[str] = None
    for ch in inner:
        if quote is not None:
            cur.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in {"'", '"'}:
            quote = ch
            cur.append(ch)
        elif ch in {"[", "]", "{", "}"}:
            return None
        elif ch == ",":
            parsed = _parse_yaml_scalar_str("".join(cur))
            if parsed is None:
                return None
            items.append(parsed)
            cur = []
        else:
            cur.append(ch)
    if quote is not None:
        return None
    last = "".join(cur)
    if last.strip() or not items:
        parsed = _parse_yaml_scalar_str(last)
        if parsed is None:
            return None
        items.append(parsed)
    return items


def _parse_plugins_yaml_subset(text: str) -> Optional[Mapping[str, Any]]:
    """Minimal fail-safe stdlib parser for top-level plugins.{enabled,disabled} lists.

    Used only when neither PyYAML nor a matching Hermes runtime config loader is available.
    Returns None on malformed, ambiguous, or unsupported YAML constructs.
    """
    lines = text.splitlines()
    idx = 0
    seen_doc = False
    plugins_cfg: Optional[Dict[str, Any]] = None
    saw_plugins = False
    while idx < len(lines):
        raw = _strip_yaml_comment(lines[idx])
        if not raw.strip():
            idx += 1
            continue
        if raw.strip() == "---":
            if seen_doc:
                return None
            seen_doc = True
            idx += 1
            continue
        if raw.strip() == "...":
            break
        if raw[0].isspace():
            idx += 1
            continue
        if ":" not in raw:
            return None
        key, _, rest = raw.partition(":")
        key = key.strip()
        if rest and not rest[0].isspace():
            return None
        if key != "plugins":
            idx += 1
            continue
        if saw_plugins:
            return None
        saw_plugins = True
        rest_s = rest.strip()
        if rest_s == "{}":
            plugins_cfg = {}
            idx += 1
            continue
        if rest_s.lower() in {"null", "~"}:
            plugins_cfg = None
            idx += 1
            continue
        if rest_s:
            return None
        plugins_cfg = {}
        idx += 1
        child_indent: Optional[int] = None
        while idx < len(lines):
            sub_raw = _strip_yaml_comment(lines[idx])
            if not sub_raw.strip():
                idx += 1
                continue
            prefix = sub_raw[: len(sub_raw) - len(sub_raw.lstrip(" \t"))]
            if "\t" in prefix:
                return None
            indent = len(prefix)
            if indent == 0:
                break
            if child_indent is None:
                child_indent = indent
            if indent < child_indent:
                return None
            if indent > child_indent:
                idx += 1
                continue
            sub_body = sub_raw[indent:]
            if ":" not in sub_body:
                return None
            sub_key, _, sub_rest = sub_body.partition(":")
            sub_key = sub_key.strip()
            if sub_rest and not sub_rest[0].isspace():
                return None
            if sub_key not in {"enabled", "disabled"}:
                idx += 1
                continue
            if sub_key in plugins_cfg:
                return None
            val_s = sub_rest.strip()
            if val_s.lower() in {"null", "~"}:
                plugins_cfg[sub_key] = None
                idx += 1
                continue
            if val_s.startswith("["):
                parsed_list = _parse_yaml_flow_list(val_s)
                if parsed_list is None:
                    return None
                plugins_cfg[sub_key] = parsed_list
                idx += 1
                continue
            if val_s:
                return None
            idx += 1
            items: List[str] = []
            saw_item = False
            while idx < len(lines):
                item_raw = _strip_yaml_comment(lines[idx])
                if not item_raw.strip():
                    idx += 1
                    continue
                item_prefix = item_raw[: len(item_raw) - len(item_raw.lstrip(" \t"))]
                if "\t" in item_prefix:
                    return None
                item_indent = len(item_prefix)
                item_body = item_raw[item_indent:]
                if item_indent < child_indent:
                    break
                if item_body.startswith("-") and (len(item_body) == 1 or item_body[1].isspace()):
                    saw_item = True
                    parsed_item = _parse_yaml_scalar_str(item_body[1:])
                    if parsed_item is None:
                        return None
                    items.append(parsed_item)
                    idx += 1
                    continue
                if item_indent == child_indent:
                    break
                return None
            plugins_cfg[sub_key] = items if saw_item else None
    return {"plugins": plugins_cfg} if saw_plugins else {}


def _autonomous_plugin_state(home: Path) -> str:
    """Return 'absent' | 'enabled' | 'disabled' | 'unreadable'."""
    state, path = _safe_profile_file(home, "config.yaml")
    if state != "ok" or path is None:
        return state
    try:
        import yaml
    except ImportError:
        cfg: Any = None
        loaded = False
        try:
            from hermes_cli.config import get_hermes_home, load_config_readonly
            if Path(get_hermes_home()).resolve() == Path(home).resolve():
                cfg = load_config_readonly()
                loaded = True
        except Exception:
            pass
        if not loaded:
            try:
                cfg = _parse_plugins_yaml_subset(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError):
                return "unreadable"
            if cfg is None:
                return "unreadable"
    else:
        try:
            cfg = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError):
            return "unreadable"
    if cfg is None:
        return "absent"
    if not isinstance(cfg, Mapping):
        return "unreadable"
    plugins = cfg.get("plugins")
    if plugins is None:
        return "absent"
    if not isinstance(plugins, Mapping):
        return "unreadable"
    disabled = plugins.get("disabled")
    enabled = plugins.get("enabled")
    if disabled is not None and (not isinstance(disabled, list) or any(not isinstance(x, str) for x in disabled)):
        return "unreadable"
    if enabled is not None and (not isinstance(enabled, list) or any(not isinstance(x, str) for x in enabled)):
        return "unreadable"
    if disabled is not None and _AUTONOMOUS_PLUGIN_NAME in {x.strip() for x in disabled}:
        return "disabled"
    if enabled is not None:
        return "enabled" if _AUTONOMOUS_PLUGIN_NAME in {x.strip() for x in enabled} else "disabled"
    return "absent"


def _is_autonomous_disabled(home: Path) -> bool:
    """Fail-safe check for whether Hermes Autonomous is explicitly disabled in this profile."""
    cron_state = _autonomous_cron_state(home)
    if cron_state in {"enabled", "unreadable"}:
        return False
    if cron_state == "disabled":
        return True
    return _autonomous_plugin_state(home) == "disabled"


class AutonomousCoexistenceReader:
    """Strictly read-only SQLite inspector for hermes-autonomous followups.db.

    NOTE: Reading kv.last_send without cross-DB locking cannot eliminate TOCTOU races if
    Autonomous sends in the same instant; it is strictly a best-effort cooldown signal.
    """

    def __init__(self, db_path: Path, *, busy_timeout_ms: int = 3000, home: Optional[Path] = None) -> None:
        self.db_path = Path(db_path)
        self.busy_timeout_ms = max(250, int(busy_timeout_ms))
        self.home = Path(home) if home is not None else None

    def read_snapshot(self) -> AutonomousSnapshot:
        if not self.db_path.exists():
            return AutonomousSnapshot(status="absent")
        if self.home is not None and _is_autonomous_disabled(self.home):
            return AutonomousSnapshot(status="disabled")
        uri = f"{self.db_path.resolve().as_uri()}?mode=ro"
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = sqlite3.connect(
                uri,
                uri=True,
                timeout=max(1.0, self.busy_timeout_ms / 1000.0),
            )
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only=ON")
            conn.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms}")

            tables = {
                str(r["name"])
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            last_send_ts: Optional[float] = None
            if "kv" in tables:
                row = conn.execute("SELECT v FROM kv WHERE k = 'last_send'").fetchone()
                if row is not None and row["v"] is not None:
                    try:
                        val = float(row["v"])
                        if val >= 0:
                            last_send_ts = val
                    except (TypeError, ValueError):
                        return AutonomousSnapshot(
                            status="read_error",
                            error="invalid_autonomous_last_send",
                        )

            subjects: List[str] = []
            if "followups" in tables:
                cols = {
                    str(r["name"])
                    for r in conn.execute("PRAGMA table_info(followups)").fetchall()
                }
                if "subject" in cols and "status" in cols:
                    rows = conn.execute(
                        "SELECT subject FROM followups WHERE status = 'active' LIMIT 200"
                    ).fetchall()
                    for r in rows:
                        sub = str(r["subject"] or "").strip()
                        if sub:
                            subjects.append(sub)
                elif "key" in cols and "status" in cols:
                    rows = conn.execute(
                        "SELECT key FROM followups WHERE status = 'active' LIMIT 200"
                    ).fetchall()
                    for r in rows:
                        k = str(r["key"] or "").strip()
                        if k:
                            subjects.append(k)

            return AutonomousSnapshot(
                status="ok",
                last_send_ts=last_send_ts,
                active_subjects=tuple(subjects),
            )
        except sqlite3.Error as exc:
            return AutonomousSnapshot(status="read_error", error=str(exc))
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass


@dataclass(frozen=True)
class GateDecision:
    """Single-followup deterministic Send Gate verdict."""

    followup_id: str
    decision: str
    reason: str
    delivery_channel: str
    applicable_channel: Optional[str]
    next_eval_at_utc: str
    created_at_utc: str
    cooldown_remaining_seconds: int = 0
    local_hour: Optional[int] = None
    autonomous_status: str = "absent"
    topic_overlap_hints: Tuple[str, ...] = ()

    @property
    def eligible(self) -> bool:
        return self.decision == "eligible"


@dataclass(frozen=True)
class BatchGateDecision:
    """Batch-level deterministic Send Gate plan grouped safely by channel/visibility."""

    eligible_ids: Tuple[str, ...]
    selected_group_key: Optional[Tuple[str, str, str, str]]
    decisions: Dict[str, GateDecision]
    held_by_reason: Dict[str, Tuple[str, ...]]
    deferred_batch_overflow: Tuple[str, ...]
    autonomous_snapshot: AutonomousSnapshot
    topic_overlaps: Dict[str, Tuple[str, ...]] = field(default_factory=dict)


def _norm_utc_dt(now: Optional[datetime]) -> datetime:
    dt = now or datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_aware_utc_dt(raw: Any) -> Optional[datetime]:
    if not isinstance(raw, str):
        return None
    val = raw.strip()
    if not val:
        return None
    try:
        dt = datetime.fromisoformat(val)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def event_policy_expired(condition: Mapping[str, Any], now: datetime) -> bool:
    raw = condition.get("event_policy_expiry")
    if raw is None:
        return False
    boundary = _parse_aware_utc_dt(raw)
    return boundary is None or boundary <= now


def event_delivery_expired(condition: Mapping[str, Any], now: datetime) -> bool:
    """True when a separate pre-event delivery cutoff has passed (does not expire lifecycle)."""
    raw = condition.get("event_delivery_expiry")
    if raw is None:
        return False
    boundary = _parse_aware_utc_dt(raw)
    return boundary is None or boundary <= now


def _extract_category(fu: Mapping[str, Any]) -> str:
    cond = fu.get("condition") if isinstance(fu.get("condition"), Mapping) else {}
    for raw in (
        cond.get("category"),
        cond.get("why"),
        fu.get("bound_attribute"),
    ):
        clean = str(raw or "").strip().lower()
        if clean:
            return clean
    return ""


def _detect_topic_overlaps(fu: Mapping[str, Any], subjects: Sequence[str]) -> Tuple[str, ...]:
    if not subjects:
        return ()
    title_tokens = {
        tok
        for tok in fold_greek(str(fu.get("title") or "")).split()
        if len(tok) >= 4
    }
    slot_tokens = {
        tok
        for tok in fold_greek(str(fu.get("bound_slot_key") or "").replace(".", " ")).split()
        if len(tok) >= 4
    }
    hay_tokens = title_tokens | slot_tokens
    if not hay_tokens:
        return ()
    matches: List[str] = []
    for subj in subjects:
        subj_tokens = {tok for tok in fold_greek(subj).split() if len(tok) >= 4}
        if hay_tokens & subj_tokens:
            matches.append(subj)
    return tuple(matches)


class SendGate:
    """Purely deterministic anti-spam and lifecycle Send Gate (zero LLM calls)."""

    def __init__(
        self,
        store: BridgeStore,
        *,
        policy: Optional[SendGatePolicy] = None,
        autonomous_reader: Optional[AutonomousCoexistenceReader] = None,
    ) -> None:
        self.store = store
        self.policy = policy or SendGatePolicy()
        self.autonomous_reader = autonomous_reader

    def _read_autonomous(self, override: Optional[AutonomousSnapshot], *, read_topics: bool = False) -> AutonomousSnapshot:
        if override is not None:
            return override
        if self.autonomous_reader is None or not (read_topics or self.policy.respect_autonomous_cooldown):
            return AutonomousSnapshot(status="absent")
        return self.autonomous_reader.read_snapshot()

    def evaluate_followup(
        self,
        fu: Mapping[str, Any],
        *,
        ctx: BridgeAccessContext,
        now: Optional[datetime] = None,
        autonomous_snap: Optional[AutonomousSnapshot] = None,
        authorized_attempt: Optional[Tuple[str, str, str, int]] = None,
    ) -> GateDecision:
        now_dt = _norm_utc_dt(now)
        now_iso = now_dt.isoformat()
        now_epoch = now_dt.timestamp()
        fid = str(fu.get("id") or "")
        deliv_ch = str(fu.get("delivery_channel") or "")
        app_ch = fu.get("applicable_channel")
        next_eval_utc = str(fu.get("next_eval_at_utc") or "")
        created_utc = str(fu.get("created_at_utc") or "")
        cond = fu.get("condition") if isinstance(fu.get("condition"), Mapping) else {}
        natural_checkin = cond.get("category") == OUTCOME_CHECKIN
        auto_snap = self._read_autonomous(autonomous_snap, read_topics=natural_checkin)

        def _dec(
            decision: str,
            reason: str,
            *,
            cooldown_rem: int = 0,
            local_hr: Optional[int] = None,
            overlaps: Tuple[str, ...] = (),
        ) -> GateDecision:
            return GateDecision(
                followup_id=fid,
                decision=decision,
                reason=reason,
                delivery_channel=deliv_ch,
                applicable_channel=str(app_ch) if app_ch is not None else None,
                next_eval_at_utc=next_eval_utc,
                created_at_utc=created_utc,
                cooldown_remaining_seconds=cooldown_rem,
                local_hour=local_hr,
                autonomous_status=auto_snap.status,
                topic_overlap_hints=overlaps,
            )

        ok, auth_err = can_access_followup(ctx, fu, channel=deliv_ch)
        if not ok:
            return _dec("unauthorized", auth_err)

        status = str(fu.get("status") or "")
        if status == "expired":
            return _dec("expired", "followup_expired")
        if status in TERMINAL_STATUSES:
            return _dec("terminal", f"followup_terminal:{status}")

        if self.store.has_pending_restore_divergence(fid, ctx=ctx):
            return _dec("held_restore_divergence", "pending_astakos_restore_divergence")

        if status == "uncertain_sent" or self.store.has_uncertain_delivery_attempt(fid, ctx=ctx):
            return _dec("held_uncertain", "uncertain_delivery_requires_manual_resolution")

        bound_vu = fu.get("bound_valid_until_utc")
        if bound_vu and str(bound_vu) <= now_iso:
            return _dec("expired", "bound_fact_valid_until_passed")

        deadline_utc = fu.get("deadline_utc")
        send_on_deadline = (
            str(fu.get("trigger_kind") or "") == "deadline_no_reply"
            and bool(cond.get("send_on_deadline_passed"))
        )
        if deadline_utc and str(deadline_utc) <= now_iso and not send_on_deadline:
            return _dec("expired", "followup_deadline_passed")

        if event_policy_expired(cond, now_dt):
            return _dec("expired", "event_policy_boundary_passed")

        if status in {"needs_recheck", "needs_rebind_review"}:
            return _dec("held_recheck", f"followup_status:{status}")
        if status == "blocked":
            return _dec("held_dependency", "followup_blocked_on_dependency_or_validity")
        if status == "proposed":
            return _dec("not_due", "proposed_requires_explicit_activation")
        if status != "active":
            return _dec("held_recheck", f"unexpected_status:{status}")

        bound_vf = fu.get("bound_valid_from_utc")
        if bound_vf and str(bound_vf) > now_iso:
            return _dec("held_dependency", "bound_fact_not_yet_valid")

        if int(fu.get("sends_count") or 0) >= LIFETIME_MAX_SENDS:
            return _dec("max_sends_reached", "lifetime_send_limit_reached")
        acct = self.store.get_lifetime_delivery_account(fu, ctx=ctx, authorized_attempt=authorized_attempt)
        if acct.exhausted:
            return _dec("max_sends_reached", "lifetime_send_limit_reached")
        if int(fu.get("sends_count") or 0) >= int(fu.get("max_sends") or 0):
            return _dec("max_sends_reached", "max_sends_reached")

        if event_delivery_expired(cond, now_dt):
            return _dec("expired", "event_delivery_boundary_passed")

        if next_eval_utc > now_iso:
            return _dec("not_due", "next_eval_in_future")

        last_sent_iso = fu.get("last_sent_at_utc")
        if last_sent_iso and str(last_sent_iso) >= next_eval_utc:
            return _dec("not_due", "already_sent_in_current_eval_window")

        # Category muting (static policy OR durable store mutes)
        cat = _extract_category(fu)
        if cat:
            policy_muted = {c.strip().lower() for c in self.policy.muted_categories if c.strip()}
            store_muted = self.store.get_muted_categories(ctx.profile_id, ctx.owner_user_id)
            if cat in policy_muted or cat in store_muted:
                mute_reason = store_muted.get(cat, "policy_muted")
                return _dec("held_muted", f"category_muted:{cat}:{mute_reason}")

        # Quiet hours check in configured policy timezone (DST-aware)
        is_night, local_hr = self.policy.is_quiet_hour(now_dt)
        if is_night:
            return _dec(
                "held_night",
                f"quiet_hours:{self.policy.quiet_start_hour:02d}-{self.policy.quiet_end_hour:02d}",
                local_hr=local_hr,
            )

        # Shared Bridge + read-only Autonomous cooldown
        if (self.policy.respect_autonomous_cooldown
                and self.policy.autonomous_fail_mode == "fail_closed" and auto_snap.status == "read_error"):
            return _dec(
                "held_cooldown",
                f"autonomous_read_error_fail_closed:{auto_snap.error}",
                local_hr=local_hr,
            )

        bridge_last = self.store.get_last_send_ts(ctx.profile_id, ctx.owner_user_id)
        auto_last = (
            auto_snap.last_send_ts
            if (self.policy.respect_autonomous_cooldown and auto_snap.status == "ok")
            else None
        )
        eff_last: Optional[float] = None
        for val in (bridge_last, auto_last):
            if val is not None:
                eff_last = val if eff_last is None else max(eff_last, val)

        cooldown_s = int(self.policy.cooldown_minutes) * 60
        if eff_last is not None and cooldown_s > 0:
            elapsed = now_epoch - eff_last
            if elapsed < cooldown_s:
                rem = max(1, int(cooldown_s - elapsed))
                src = "autonomous" if (auto_last is not None and auto_last == eff_last and auto_last != bridge_last) else "bridge"
                return _dec(
                    "held_cooldown",
                    f"cooldown_active:{src}",
                    cooldown_rem=rem,
                    local_hr=local_hr,
                )

        if natural_checkin and auto_snap.status == "read_error":
            return _dec("held_cooldown", "autonomous_unreadable", local_hr=local_hr)
        overlaps = _detect_topic_overlaps(fu, auto_snap.active_subjects)
        if natural_checkin and overlaps:
            return _dec("held_cooldown", "autonomous_topic_overlap", local_hr=local_hr)
        return _dec("eligible", "eligible", local_hr=local_hr, overlaps=overlaps)

    def evaluate_batch(
        self,
        followups: Iterable[Mapping[str, Any]],
        *,
        ctx: BridgeAccessContext,
        now: Optional[datetime] = None,
        autonomous_diagnostics: bool = False,
    ) -> BatchGateDecision:
        now_dt = _norm_utc_dt(now)
        sorted_rows = sorted(
            followups,
            key=lambda r: (
                str(r.get("next_eval_at_utc") or ""),
                str(r.get("created_at_utc") or ""),
                str(r.get("id") or ""),
            ),
        )
        read_topics = autonomous_diagnostics or any(_extract_category(row) == OUTCOME_CHECKIN for row in sorted_rows)
        auto_snap = self._read_autonomous(None, read_topics=read_topics)

        decisions: Dict[str, GateDecision] = {}
        held_map: Dict[str, List[str]] = {}
        eligible_rows: List[Mapping[str, Any]] = []
        topic_overlaps: Dict[str, Tuple[str, ...]] = {}

        for row in sorted_rows:
            dec = self.evaluate_followup(row, ctx=ctx, now=now_dt, autonomous_snap=auto_snap)
            decisions[dec.followup_id] = dec
            if dec.topic_overlap_hints:
                topic_overlaps[dec.followup_id] = dec.topic_overlap_hints
            if dec.eligible:
                eligible_rows.append(row)
            else:
                held_map.setdefault(dec.decision, []).append(dec.followup_id)

        if not eligible_rows:
            return BatchGateDecision(
                eligible_ids=(),
                selected_group_key=None,
                decisions=decisions,
                held_by_reason={k: tuple(v) for k, v in sorted(held_map.items())},
                deferred_batch_overflow=(),
                autonomous_snapshot=auto_snap,
                topic_overlaps=topic_overlaps,
            )

        # Pick earliest eligible item's isolated channel/owner group (never mix channels or restrictions!)
        first = eligible_rows[0]
        target_group = (
            str(first.get("profile_id") or ""),
            str(first.get("owner_user_id") or ""),
            str(first.get("delivery_channel") or ""),
            str(first.get("applicable_channel") or ""),
        )

        selected: List[str] = []
        deferred: List[str] = []
        for row in eligible_rows:
            fid = str(row.get("id") or "")
            gkey = (
                str(row.get("profile_id") or ""),
                str(row.get("owner_user_id") or ""),
                str(row.get("delivery_channel") or ""),
                str(row.get("applicable_channel") or ""),
            )
            if gkey == target_group and len(selected) < self.policy.max_batch_size:
                selected.append(fid)
            else:
                deferred.append(fid)

        return BatchGateDecision(
            eligible_ids=tuple(selected),
            selected_group_key=target_group,
            decisions=decisions,
            held_by_reason={k: tuple(v) for k, v in sorted(held_map.items())},
            deferred_batch_overflow=tuple(deferred),
            autonomous_snapshot=auto_snap,
            topic_overlaps=topic_overlaps,
        )
