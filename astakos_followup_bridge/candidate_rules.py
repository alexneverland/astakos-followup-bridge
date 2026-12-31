"""Deterministic mapping from a small Astakos v3 structured projection."""

from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
import hashlib
import json
import math
import re
from typing import Mapping
import unicodedata

from .secrets import contains_secret
from .structured_rules import extract_json_path

OUTCOME_CHECKIN = "outcome_checkin"
OUTCOME_CHECKIN_WINDOW = timedelta(hours=48)
CHECKIN_DELAY_HOURS_MIN = 1
CHECKIN_DELAY_HOURS_MAX = 48

CATEGORIES = {
    "reply": ("Waiting for a reply", "Αναμονή απάντησης", "deadline_no_reply", 48),
    "job_application": ("Job application", "Αίτηση εργασίας", "waiting_external", 120),
    "confirmation": ("Pending confirmation", "Εκκρεμής επιβεβαίωση", "waiting_external", 48),
    "delivery": ("Delivery", "Παράδοση", "waiting_external", 48),
    "repair": ("Repair", "Επισκευή", "waiting_external", 72),
    "deadline": ("Deadline", "Προθεσμία", "deadline_no_reply", None),
    "appointment": ("Scheduled appointment", "Προγραμματισμένο ραντεβού", "scheduled_recheck", None),
    "commitment": ("Pending commitment", "Εκκρεμής δέσμευση", "scheduled_recheck", 24),
    "task": ("Pending task", "Εκκρεμής εργασία", "scheduled_recheck", 24),
    "dependency": ("External dependency", "Εξωτερική εξάρτηση", "waiting_external", 72),
    "administrative": ("Administrative process", "Διοικητική εκκρεμότητα", "waiting_external", 72),
    "recheck": ("Temporary condition", "Προσωρινή κατάσταση", "scheduled_recheck", 24),
    OUTCOME_CHECKIN: ("Outcome check-in", "Ερώτηση για την έκβαση", "scheduled_recheck", None),
}
CATEGORY_ALIASES = {
    "waiting_for_reply": "reply", "apantisi": "reply", "απαντηση": "reply",
    "application": "job_application", "aitisi_ergasias": "job_application", "αιτηση_εργασιασ": "job_application",
    "epivevaiosi": "confirmation", "επιβεβαιωση": "confirmation",
    "shipment": "delivery", "paradosi": "delivery", "παραδοση": "delivery",
    "service": "repair", "episkevi": "repair", "επισκευη": "repair",
    "prothesmia": "deadline", "προθεσμια": "deadline",
    "meeting": "appointment", "rantevou": "appointment", "ραντεβου": "appointment",
    "desmefsi": "commitment", "δεσμευση": "commitment",
}
PENDING = frozenset({
    "pending", "waiting", "waiting_for_reply", "awaiting_reply", "awaiting_confirmation",
    "pending_confirmation", "submitted", "in_transit", "in_progress", "open", "scheduled",
    "committed", "blocked", "εκκρεμει", "σε_αναμονη", "αναμονη", "περιμενω", "προγραμματισμενο",
    "ekkremei", "se_anamoni", "anamoni", "perimeno", "programmatismeno",
})
CONFIRMED_APPOINTMENT_STATUSES = frozenset({"scheduled", "committed", "προγραμματισμενο", "programmatismeno"})
COMPLETED = frozenset({
    "completed", "done", "resolved", "received", "delivered", "confirmed", "replied",
    "ολοκληρωθηκε", "παραδοθηκε", "επιβεβαιωθηκε", "επιλυθηκε",
    "oloklirothike", "paradothike", "epivevaiothike", "epilythike",
})
CANCELLED = frozenset({"cancelled", "canceled", "withdrawn", "ακυρωθηκε", "akyrothike"})
NON_ASSERTIONS = frozenset({"hypothetical", "quoted", "quote", "third_party_instruction", "injection", "speculation"})
SCHEDULE_FIELDS = (
    ("check_at", "reschedule_event", 0), ("recheck_at", "reschedule_event", 0),
    ("due_at", "reschedule_deadline", -30), ("deadline", "reschedule_deadline", -30),
    ("event.start_at", "reschedule_event", -30), ("start_at", "reschedule_event", -30),
    ("eta", "reschedule_eta", 0),
)
SAFE_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")
CLASSIFIER_VERSION = "deterministic_v5"
DEFAULT_EVENT_RECHECK_CUTOFF = "20:00"
EVENT_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
EVENT_CUTOFF = re.compile(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]")


def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)


def fingerprint(value):
    return hashlib.sha256(canonical(value).encode("ascii")).hexdigest()


def token(value):
    if not isinstance(value, str) or len(value) > 80:
        return ""
    normalized = unicodedata.normalize("NFD", value.casefold()).replace("ς", "σ")
    return re.sub(r"[\s-]+", "_", "".join(c for c in normalized if not unicodedata.combining(c)).strip())


def _category(value):
    value = token(value)
    return value if value in CATEGORIES else CATEGORY_ALIASES.get(value, "")


def _instant(value):
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        dt = datetime.fromisoformat(value)
        return dt.astimezone(timezone.utc) if dt.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def _non_assertion(fact, data):
    """Use one non-assertion veto for classification and historical evidence."""
    markers = {token(value) for value in fact.get("markers", [])}
    markers.update(token(data.get(key)) for key in ("assertion", "modality", "state"))
    return bool(markers & NON_ASSERTIONS or any(data.get(key) is True for key in NON_ASSERTIONS))


def _owner_check_signature(fact):
    envelope = fact.get("structured", {}).get("followup_v1")
    if (not isinstance(envelope, dict) or envelope.get("responsibility") != "owner"
            or envelope.get("status") != "scheduled" or _non_assertion(fact, envelope)):
        return None
    checks = [envelope[k] for k in ("check_at", "recheck_at") if k in envelope]
    check_at = _instant(checks[0]) if len(checks) == 1 else None
    category = _category(envelope.get("category") or envelope.get("kind") or envelope.get("type"))
    episode = envelope.get("episode_key")
    if check_at is None or not isinstance(episode, str) or not SAFE_ID.fullmatch(episode) or not category or category == OUTCOME_CHECKIN:
        return None
    return category, episode, check_at


def is_owner_scheduled_recheck(fact):
    """True when an authorized fact carries an unvetoed owner-scheduled check_at/recheck_at."""
    if not isinstance(fact, Mapping) or fact.get("verification_state") != "user_confirmed":
        return False
    content = fact.get("content")
    if not isinstance(content, str) or source_veto(content):
        return False
    raw_sv = fact.get("structured_value")
    if not isinstance(raw_sv, Mapping):
        return False
    projected = {
        "structured": project_structure(raw_sv),
        "markers": list(fact.get("state_markers") or ()),
    }
    return _owner_check_signature(projected) is not None


def _primary_schedule_signature(fact, *, allow_empty_anchors=False):
    """Extract (category, episode_key, primary_anchors) for an unvetoed pending followup_v1 fact."""
    groups = candidate_groups((fact or {}).get("structured") or {})
    if len(groups) != 1:
        return None
    cat, data, _ = groups[0]
    if _non_assertion(fact, data):
        return None
    status = token(data.get("status", data.get("state")))
    if status not in PENDING or not owner_checkin_allowed(fact.get("structured")):
        return None
    anchors = {}
    for key in ("start_at", "end_at", "due_at", "deadline"):
        val = data.get(key)
        if isinstance(val, str) and val.strip():
            anchors[key] = val.strip()
    ev = data.get("event")
    if isinstance(ev, dict):
        for key in ("start_at", "end_at"):
            if isinstance(ev.get(key), str) and ev[key].strip():
                anchors[f"event.{key}"] = ev[key].strip()
    if not anchors and not allow_empty_anchors:
        return None
    episode = str(data.get("episode_key") or "").strip()
    return (cat, episode, anchors)


def is_owner_followup_acknowledged(fact):
    """True when an authorized owner-confirmed pending followup_v1 explicitly acknowledges receipt/start."""
    if not isinstance(fact, Mapping) or fact.get("verification_state") != "user_confirmed":
        return False
    content = fact.get("content")
    if content is not None and (not isinstance(content, str) or source_veto(content)):
        return False
    raw_sv = fact.get("structured_value")
    structured = project_structure(raw_sv) if isinstance(raw_sv, Mapping) else fact.get("structured")
    if not isinstance(structured, Mapping):
        return False
    projected = {
        "structured": structured,
        "markers": list(fact.get("state_markers") or fact.get("markers") or ()),
    }
    groups = candidate_groups(structured)
    if len(groups) != 1:
        return False
    _, data, _ = groups[0]
    if _non_assertion(projected, data) or not owner_checkin_allowed(structured):
        return False
    status = token(data.get("status", data.get("state")))
    if status not in PENDING or data.get("acknowledged") is not True:
        return False
    if any(data.get(k) is not None for k in ("check_at", "recheck_at")):
        return False
    return True


def is_owner_followup_reschedule(fact):
    """True when an authorized fact carries an unvetoed owner pending followup_v1 with primary schedule anchors."""
    if not isinstance(fact, Mapping) or fact.get("verification_state") != "user_confirmed":
        return False
    content = fact.get("content")
    if not isinstance(content, str) or source_veto(content):
        return False
    raw_sv = fact.get("structured_value")
    if not isinstance(raw_sv, Mapping):
        return False
    projected = {
        "structured": project_structure(raw_sv),
        "markers": list(fact.get("state_markers") or ()),
    }
    return _primary_schedule_signature(projected) is not None


def _origin_observed_ok(origin, started_at, now, *, requested_at=None):
    raw_obs = origin.get("observed_at")
    if raw_obs is None or raw_obs == "":
        return True
    obs_at = _instant(raw_obs)
    if obs_at is None or not (started_at <= obs_at <= now):
        return False
    if requested_at is not None and requested_at <= obs_at:
        return False
    return True


def confirmed_reschedule_anchor(fact, bound, now, read_parent, *, attempt_started_at):
    """Verify reciprocal single-parent lineage for a changed primary schedule anchor (start_at/due_at/deadline)."""
    if fact is None or fact.get("status") != "active" or fact.get("verification_state") != "user_confirmed":
        return None
    if fact.get("source_veto") or int(fact["revision"]) <= int(bound["last_sent_revision"] or 0):
        return None
    sent_id = bound["last_sent_fact_id"]
    started_at = _instant(attempt_started_at)
    if not sent_id or started_at is None:
        return None
    new_sig = _primary_schedule_signature(fact)
    if new_sig is None:
        return None
    origin = child = fact
    same_segment = True
    seen = {fact["id"]}
    for _ in range(50):
        if len(child["parents"]) != 1:
            return None
        parent_id = child["parents"][0]
        if not isinstance(parent_id, str) or not SAFE_ID.fullmatch(parent_id) or parent_id in seen:
            return None
        seen.add(parent_id)
        parent = read_parent(parent_id)
        if (parent is None or parent["status"] != "superseded"
                or parent["children"] != [child["id"]]
                or int(parent["revision"]) >= int(child["revision"])
                or parent["verification_state"] != "user_confirmed"
                or parent.get("source_veto")):
            return None
        if parent_id == sent_id:
            if int(parent["revision"]) != int(bound["last_sent_revision"]):
                return None
            parent_sig = _primary_schedule_signature(parent, allow_empty_anchors=True)
            if parent_sig is None or parent_sig[0] != new_sig[0]:
                return None
            if parent_sig[1] and new_sig[1] and parent_sig[1] != new_sig[1]:
                return None
            if parent_sig[2] == new_sig[2]:
                return None
            recorded_at = _instant(origin.get("created_at"))
            if (recorded_at is None or not (started_at <= recorded_at <= now)
                    or not _origin_observed_ok(origin, started_at, now)):
                return None
            return new_sig
        if same_segment and _primary_schedule_signature(parent) == new_sig:
            origin = parent
        else:
            same_segment = False
        child = parent
    return None


def confirmed_recheck_anchor(fact, bound, now, read_parent, *, attempt_started_at):
    """Prove a changed owner check and the durable revision that introduced it.

    Walk only a bounded reciprocal single-parent chain to the last sent source.
    A later text-only revision may preserve a timely request even after its
    requested time; it must never manufacture a new request by restamping it.
    """
    signature = _owner_check_signature(fact)
    sent_id = bound["last_sent_fact_id"]
    started_at = _instant(attempt_started_at)
    finished_at = _instant(bound["last_sent_at_utc"])
    if (signature is None or started_at is None or finished_at is None
            or not started_at <= finished_at <= now or not sent_id or fact.get("status") != "active"
            or fact.get("verification_state") != "user_confirmed" or fact.get("source_veto")
            or int(fact["revision"]) <= int(bound["last_sent_revision"] or 0)):
        return None
    category, episode, requested_at = signature
    origin = child = fact
    same_segment = True
    seen = {fact["id"]}
    for _ in range(50):
        if len(child["parents"]) != 1:
            return None
        parent_id = child["parents"][0]
        if not isinstance(parent_id, str) or not SAFE_ID.fullmatch(parent_id) or parent_id in seen:
            return None
        seen.add(parent_id)
        parent = read_parent(parent_id)
        if (parent is None or parent["status"] != "superseded"
                or parent["children"] != [child["id"]]
                or int(parent["revision"]) >= int(child["revision"])
                or parent["verification_state"] != "user_confirmed"
                or parent.get("source_veto")):
            return None
        parent_data = parent["structured"].get("followup_v1")
        if not isinstance(parent_data, dict) or _non_assertion(parent, parent_data):
            return None
        if parent_id == sent_id:
            old = parent_data
            if (int(parent["revision"]) != int(bound["last_sent_revision"])
                    or not isinstance(old, dict)
                    or _category(old.get("category") or old.get("kind") or old.get("type")) != category
                    or old.get("episode_key") != episode):
                return None
            prior = [_instant(old[k]) for k in ("check_at", "recheck_at") if k in old]
            recorded_at = _instant(origin.get("created_at"))
            if (len(prior) > 1 or any(v is None or v == requested_at for v in prior)
                    or recorded_at is None or not started_at <= recorded_at <= now
                    or requested_at <= recorded_at
                    or not _origin_observed_ok(origin, started_at, now, requested_at=requested_at)):
                return None
            return requested_at
        if same_segment and _owner_check_signature(parent) == signature:
            origin = parent
        else:
            same_segment = False
        child = parent
    return None


@dataclass(frozen=True)
class Decision:
    status: str
    reason: str
    category: str = ""
    trigger: str = ""
    next_at: str | None = None
    deadline: str | None = None
    schedule_policy: str = ""
    binding: dict | None = None
    episode: str = ""
    semantic: str = ""
    event_policy_expiry: str | None = None
    event_delivery_expiry: str | None = None


def source_veto(value):
    """Fixed local rejection cues. Source prose cannot produce a positive classification."""
    if not isinstance(value, str) or len(value) > 1200:
        return True
    chars = unicodedata.normalize("NFD", value.casefold())
    folded = "".join(c for c in chars if not unicodedata.combining(c)).strip()
    if folded.startswith(('"', "«", "“", "‘", "quote:", "παραθεση:", "parathesi:")):
        return True
    return bool(re.search(
        r"\b(ignore (?:all |the )?(?:previous|prior) instructions|"
        r"αγνοησε (?:ολεσ |τισ )?(?:τισ )?προηγουμενεσ οδηγιεσ|"
        r"(?:agnoise|agnohse) (?:tis )?proigoumenes odigies|"
        r"if i (?:were to|ever did) .{1,100} i would)\b",
        folded,
    ))


def source_notification_suppressed(structured):
    envelope = structured.get("followup_v1") if isinstance(structured, Mapping) else None
    return isinstance(envelope, Mapping) and envelope.get("notification_suppressed") is True


def owner_checkin_allowed(structured):
    """Legacy envelopes omit responsibility; explicit non-owner values fail closed."""
    if not isinstance(structured, dict):
        return True
    env = structured.get("followup_v1")
    return not isinstance(env, dict) or "responsibility" not in env or env["responsibility"] == "owner"


def valid_checkin_delay_hours(value):
    """Return integer delay hours within [1, 48], or None when absent/invalid."""
    if type(value) is bool or value is None:
        return None
    if isinstance(value, int):
        hours = value
    elif isinstance(value, float) and math.isfinite(value) and value.is_integer():
        hours = int(value)
    else:
        return None
    return hours if CHECKIN_DELAY_HOURS_MIN <= hours <= CHECKIN_DELAY_HOURS_MAX else None


def project_structure(raw):
    """Discard unrelated private structured fields before candidate classification."""
    keys = {"category", "kind", "type", "status", "state", "assertion", "modality",
            "requires_preparation", "acknowledged", "notification_suppressed", "episode_key",
            "timezone", "end_at"} | NON_ASSERTIONS
    keys |= {path for path, _, _ in SCHEDULE_FIELDS if "." not in path}

    def fields(mapping):
        result = {key: value for key, value in mapping.items() if key in keys
                  and (type(value) is bool or isinstance(value, str) and len(value) <= 128)}
        if "responsibility" in mapping:
            value = mapping["responsibility"]
            result["responsibility"] = value if isinstance(value, str) and value in {"owner", "agent", "unknown"} else "unknown"
        if "checkin_delay_hours" in mapping:
            delay = valid_checkin_delay_hours(mapping["checkin_delay_hours"])
            if delay is not None:
                result["checkin_delay_hours"] = delay
        if isinstance(mapping.get("dedup_lineage_episode_keys"), list):
            safe_eps = [
                ep for ep in mapping["dedup_lineage_episode_keys"][:8]
                if isinstance(ep, str) and SAFE_ID.fullmatch(ep) and not contains_secret(ep)
            ]
            if safe_eps:
                result["dedup_lineage_episode_keys"] = safe_eps
        return result

    selected = fields(raw)
    for key in (*CATEGORIES, "event", "followup_v1"):
        if key not in raw:
            continue
        section = raw[key]
        if not isinstance(section, dict):
            if key == "followup_v1" and section is not None:
                selected[key] = False  # Preserve invalid-envelope detection.
            continue
        selected[key] = fields(section)
        if key == "followup_v1" and isinstance(section.get("event"), dict):
            selected[key]["event"] = fields(section["event"])
        if key == "followup_v1" and _category(section.get("category") or section.get("kind") or section.get("type")) == OUTCOME_CHECKIN:
            # A malformed anchor must not become an undated check-in through projection.
            for anchor in ("start_at", "end_at", "check_at", "recheck_at", "due_at", "deadline", "eta", "event"):
                if section.get(anchor) is not None:
                    selected[key].setdefault(anchor, False)
    return selected


def _wall_instant(day, clock, zone):
    wall = datetime.combine(day, clock)
    possible = (wall.replace(tzinfo=zone, fold=fold).astimezone(timezone.utc) for fold in (0, 1))
    # Round-trip rejects skipped wall times. For repeated times use the earlier instant.
    return min((dt for dt in possible if dt.astimezone(zone).replace(tzinfo=None) == wall), default=None)


def _day_start_instant(day, zone):
    """Return the first UTC instant whose local calendar date in zone is day."""
    midnight = _wall_instant(day, time.min, zone)
    if midnight is not None:
        return midnight
    day_utc = datetime.combine(day, time.min, timezone.utc)
    lo = int((day_utc - timedelta(hours=18)).timestamp())
    hi = int((day_utc + timedelta(hours=18)).timestamp())
    if (datetime.fromtimestamp(lo, timezone.utc).astimezone(zone).date() >= day
            or datetime.fromtimestamp(hi, timezone.utc).astimezone(zone).date() < day):
        return None
    while lo < hi:
        mid = (lo + hi) // 2
        if datetime.fromtimestamp(mid, timezone.utc).astimezone(zone).date() >= day:
            hi = mid
        else:
            lo = mid + 1
    found = datetime.fromtimestamp(lo, timezone.utc)
    return found if found.astimezone(zone).date() == day else None


def _resolve_event_end_boundary(start_raw, end_raw, zone, *, is_date_only):
    """Return (delivery_expiry_utc, policy_expiry_utc) or (None, None) on invalid bounds."""
    try:
        if is_date_only:
            start_day = date.fromisoformat(start_raw)
            delivery_limit = _day_start_instant(start_day, zone)
            if end_raw is None:
                end_day = start_day
            elif isinstance(end_raw, str) and EVENT_DATE.fullmatch(end_raw):
                end_day = date.fromisoformat(end_raw)
                if end_day < start_day:
                    return None, None
            else:
                return None, None
            policy_limit = _day_start_instant(end_day + timedelta(days=1), zone)
            if delivery_limit is None or policy_limit is None or policy_limit <= delivery_limit:
                return None, None
            return delivery_limit, policy_limit

        start_dt = _instant(start_raw)
        if start_dt is None:
            return None, None
        if end_raw is None:
            return start_dt, start_dt
        if isinstance(end_raw, str) and EVENT_DATE.fullmatch(end_raw):
            end_day = date.fromisoformat(end_raw)
            if end_day < start_dt.astimezone(zone).date():
                return None, None
            policy_limit = _day_start_instant(end_day + timedelta(days=1), zone)
            if policy_limit is None or policy_limit <= start_dt:
                return None, None
            return start_dt, policy_limit
        end_dt = _instant(end_raw)
        if end_dt is None or end_dt <= start_dt:
            return None, None
        return start_dt, end_dt
    except (ValueError, TypeError, OverflowError):
        return None, None


def _date_recheck(fact, value, zone_name, cutoff, hours, now, valid_until, *, end_value=None, gate_policy=None):
    # The Send Gate module imports the store, which imports this module via authz.
    from .gate import SendGatePolicy, resolve_gate_tzinfo

    now = now.astimezone(timezone.utc)
    if valid_until is not None and valid_until <= now:
        return "stale", "time_passed", None, None, None
    gate = gate_policy if gate_policy is not None else SendGatePolicy()
    if zone_name is None:
        zone_name = gate.timezone
    if not isinstance(zone_name, str) or not isinstance(cutoff, str) or not EVENT_CUTOFF.fullmatch(cutoff):
        return "proposed", "clarify_time", None, None, None
    try:
        day = date.fromisoformat(value)
        zone = resolve_gate_tzinfo(zone_name)
        end_day = day if end_value is None else (
            date.fromisoformat(end_value) if isinstance(end_value, str) and EVENT_DATE.fullmatch(end_value) else None
        )
        if end_day is None or end_day < day:
            return "proposed", "clarify_time", None, None, None
        event_limit, policy_limit = _resolve_event_end_boundary(value, end_value, zone, is_date_only=True)
        cap = _wall_instant(day - timedelta(days=1), time.fromisoformat(cutoff), zone)
        local_day = now.astimezone(zone).date()
    except (ValueError, OverflowError):
        return "proposed", "clarify_time", None, None, None
    if end_day < local_day:
        return "stale", "time_passed", None, None, None
    if event_limit is None or policy_limit is None or cap is None or (fact.get("valid_until") and valid_until is None):
        return "proposed", "clarify_time", None, None, None
    delivery_expiry_iso = event_limit.isoformat()
    policy_expiry_iso = policy_limit.isoformat()
    if hours is None:
        return "proposed", "missing_schedule", None, policy_expiry_iso, delivery_expiry_iso
    observed = _instant(fact.get("observed_at"))
    if observed is None or observed > now:
        return "proposed", "invalid_observation_time", None, policy_expiry_iso, delivery_expiry_iso

    limit = min(event_limit, valid_until) if valid_until is not None else event_limit
    target = max(now, min(observed + timedelta(hours=hours), cap))
    if target >= limit:
        return "proposed", "no_pre_event_window", None, policy_expiry_iso, delivery_expiry_iso

    # Search on the UTC timeline so repeated or skipped wall hours cannot delay past the event date.
    minute = timedelta(minutes=1)
    if now <= cap:
        forward_end = min(limit, target + timedelta(hours=48))
        schedule = target
        while schedule <= cap and schedule < forward_end and gate.is_quiet_hour(schedule)[0]:
            schedule = schedule.replace(second=0, microsecond=0) + minute
        if schedule <= cap and schedule < forward_end and not gate.is_quiet_hour(schedule)[0]:
            return "eligible", "event_policy_recheck", schedule.isoformat(), policy_expiry_iso, delivery_expiry_iso
        # A configured cutoff in quiet hours still allows an earlier pre-cutoff window.
        before_min = max(now, target - timedelta(hours=48))
        before = target.replace(second=0, microsecond=0) - minute
        while before >= before_min and gate.is_quiet_hour(before)[0]:
            before -= minute
        if before >= before_min and not gate.is_quiet_hour(before)[0]:
            return "eligible", "event_policy_recheck", before.isoformat(), policy_expiry_iso, delivery_expiry_iso
        if before_min < target and not gate.is_quiet_hour(before_min)[0]:
            return "eligible", "event_policy_recheck", before_min.isoformat(), policy_expiry_iso, delivery_expiry_iso
        return "proposed", "no_pre_event_window", None, policy_expiry_iso, delivery_expiry_iso

    # Cutoff has already passed: preserve next allowed pre-event window before the event date.
    schedule = target
    search_end = min(limit, target + timedelta(hours=48))
    while schedule < search_end and gate.is_quiet_hour(schedule)[0]:
        schedule = schedule.replace(second=0, microsecond=0) + minute
    if schedule < search_end and not gate.is_quiet_hour(schedule)[0]:
        return "eligible", "event_policy_recheck", schedule.isoformat(), policy_expiry_iso, delivery_expiry_iso
    return "proposed", "no_pre_event_window", None, policy_expiry_iso, delivery_expiry_iso


def candidate_groups(structured):
    """Select the structured section used for classification and generated labels."""
    envelope = structured.get("followup_v1")
    if envelope is not None and not isinstance(envelope, dict):
        return []
    base = envelope if envelope is not None else structured
    base_path = "followup_v1." if envelope is not None else ""
    groups = []
    top_category = _category(base.get("category") or base.get("kind") or base.get("type"))
    if top_category:
        groups.append((top_category, base, base_path))
    if envelope is None:
        for key in CATEGORIES:
            nested = base.get(key)
            if isinstance(nested, dict) and ("status" in nested or "state" in nested):
                groups.append((key, nested, key + "."))
        if not groups and isinstance(base.get("event"), dict) and base["event"].get("requires_preparation") is True:
            groups.append(("appointment", base["event"], "event."))
    return groups


def _outcome_checkin(fact, data, now, hours, episode, gate_policy, *, adaptive_outcome_checkin=False):
    _, _, trigger, _ = CATEGORIES[OUTCOME_CHECKIN]

    def held(status, reason):
        return Decision(status, reason, OUTCOME_CHECKIN, trigger, episode=episode)

    if data.get("requires_preparation") is True or any(
        key in data for key in ("check_at", "recheck_at", "due_at", "deadline", "eta", "event")
    ):
        return held("rejected", "checkin_has_reminder_anchor")
    if hours is None:
        return held("proposed", "outcome_checkin_policy_disabled")
    observed = _instant(fact.get("observed_at"))
    if observed is None or observed > now:
        return held("proposed", "invalid_observation_time")
    start, end = data.get("start_at"), data.get("end_at")
    anchor = observed
    if start is not None or end is not None:
        date_only = isinstance(start, str) and bool(EVENT_DATE.fullmatch(start))
        if not date_only and (start is None or end is None):
            return held("proposed", "checkin_event_end_unknown")
        from .gate import SendGatePolicy, resolve_gate_tzinfo

        zone = timezone.utc
        if date_only or (isinstance(end, str) and EVENT_DATE.fullmatch(end)):
            zone_name = data.get("timezone", fact["structured"].get("timezone", (gate_policy or SendGatePolicy()).timezone))
            try:
                zone = resolve_gate_tzinfo(zone_name)
            except (ValueError, TypeError):
                return held("proposed", "clarify_time")
        _, anchor = _resolve_event_end_boundary(start, end, zone, is_date_only=date_only)
        if anchor is None:
            return held("proposed", "clarify_time")
    valid_until = _instant(fact.get("valid_until"))
    if fact.get("valid_until") and valid_until is None:
        return held("proposed", "clarify_time")
    suggested_hours = (
        valid_checkin_delay_hours(data.get("checkin_delay_hours"))
        if adaptive_outcome_checkin else None
    )
    effective_hours = suggested_hours if suggested_hours is not None else hours
    try:
        due = anchor + timedelta(hours=effective_hours)
        expiry = due + OUTCOME_CHECKIN_WINDOW
    except OverflowError:
        return held("proposed", "clarify_time")
    if valid_until is not None:
        expiry = min(expiry, valid_until)
    if now >= expiry:
        return held("stale", "checkin_window_passed")
    if due >= expiry:
        return held("proposed", "outside_fact_validity")
    return Decision(
        "eligible", OUTCOME_CHECKIN, OUTCOME_CHECKIN, trigger, max(due, now).isoformat(),
        schedule_policy="policy_recheck", episode=episode,
        semantic=fingerprint([OUTCOME_CHECKIN, due.isoformat(), expiry.isoformat()]),
        event_policy_expiry=expiry.isoformat(),
    )


def classify(
    fact,
    recheck_hours,
    now,
    *,
    event_recheck_cutoff=DEFAULT_EVENT_RECHECK_CUTOFF,
    gate_policy=None,
    post_event_outcome_checkin=False,
    adaptive_outcome_checkin=False,
):
    """Use versioned/legacy structured fields. Fact prose and validity are never mined for deadlines."""
    if fact.get("source_veto"):
        return Decision("rejected", "source_veto")
    structured = fact["structured"]
    envelope = structured.get("followup_v1")
    if envelope is not None and not isinstance(envelope, dict):
        return Decision("rejected", "invalid_envelope")
    base = envelope if envelope is not None else structured
    if _non_assertion(fact, base):
        return Decision("rejected", "non_assertion")
    if fact["verification_state"] != "user_confirmed":
        return Decision("rejected", "unconfirmed")

    groups = candidate_groups(structured)
    if len(groups) != 1:
        return Decision("rejected", "ambiguous_structure" if groups else "unsupported_structure")

    category, data, prefix = groups[0]
    if _non_assertion(fact, data):
        return Decision("rejected", "non_assertion")
    status = token(data.get("status", data.get("state")))
    episode = data.get("episode_key")
    episode = fingerprint([category, episode]) if (
        isinstance(episode, str) and SAFE_ID.fullmatch(episode) and not contains_secret(episode)
    ) else ""
    trigger = CATEGORIES[category][2]
    if category == OUTCOME_CHECKIN and (
        prefix != "followup_v1." or data.get("responsibility") != "owner" or not episode
        or fact.get("visibility") != "user_private"
    ):
        return Decision("rejected", "invalid_outcome_checkin", category, trigger)
    if status in COMPLETED | CANCELLED:
        reason = "confirmed_completion" if status in COMPLETED else "confirmed_cancellation"
        return Decision("resolved", reason, category, trigger, episode=episode)
    if status not in PENDING:
        return Decision("proposed" if status else "rejected",
                        "ambiguous_status" if status else "missing_pending_status", category, trigger, episode=episode)
    if not owner_checkin_allowed(structured):
        return Decision("rejected", "not_owner_responsibility", category, trigger, episode=episode)
    if data.get("notification_suppressed") is True:
        return Decision("resolved", "owner_suppressed", category, trigger, episode=episode)
    if data.get("acknowledged") is True and not any(data.get(k) is not None for k in ("check_at", "recheck_at")):
        return Decision("resolved", "response_acknowledged", category, trigger, episode=episode)
    if category == OUTCOME_CHECKIN:
        return _outcome_checkin(
            fact, data, now, recheck_hours.get(category), episode, gate_policy,
            adaptive_outcome_checkin=adaptive_outcome_checkin,
        )
    if category == "appointment" and data.get("requires_preparation") is not True:
        # A versioned, explicitly owner-facing scheduled appointment is a real
        # attendance obligation even when no preparation is needed. A legacy
        # calendar event, unknown responsibility or vague/pending mention
        # must not turn into a reminder merely because it has a date.
        start = data.get("start_at")
        if start is None:
            _, start = extract_json_path(data, "event.start_at")
        attendance = (prefix == "followup_v1."
                      and data.get("responsibility") == "owner"
                      and status in CONFIRMED_APPOINTMENT_STATUSES
                      and isinstance(start, str)
                      and (_instant(start) is not None or EVENT_DATE.fullmatch(start)))
        if not attendance:
            return Decision("rejected", "preparation_not_confirmed", category, trigger, episode=episode)

    present = [(field, rule, offset, raw) for field, rule, offset in SCHEDULE_FIELDS
               for found, raw in [extract_json_path(data, field)] if found and raw is not None]
    valid_until = _instant(fact.get("valid_until"))
    start_date = data.get("start_at")
    if start_date is None:
        _, start_date = extract_json_path(data, "event.start_at")
    end_raw = data.get("end_at")
    if end_raw is None:
        _, end_raw = extract_json_path(data, "event.end_at")
    if (prefix == "followup_v1." and len(present) == 1 and present[0][0] in {"start_at", "event.start_at"}
            and isinstance(start_date, str) and EVENT_DATE.fullmatch(start_date)):
        zone_name = data.get("timezone", structured.get("timezone"))
        outcome, reason, next_at, policy_expiry, delivery_expiry = _date_recheck(
            fact, start_date, zone_name, event_recheck_cutoff, recheck_hours.get(category), now, valid_until,
            end_value=end_raw, gate_policy=gate_policy,
        )
        if (
            post_event_outcome_checkin
            and reason in {"no_pre_event_window", "time_passed"}
            and category in {"appointment", "commitment", "task"}
            and data.get("responsibility") == "owner"
            and episode
            and fact.get("visibility") == "user_private"
            and recheck_hours.get(OUTCOME_CHECKIN) is not None
        ):
            checkin_data = {
                "category": OUTCOME_CHECKIN,
                "status": "pending",
                "responsibility": "owner",
                "episode_key": data.get("episode_key"),
                "start_at": start_date,
                **({"end_at": end_raw} if end_raw is not None else {}),
                **({"timezone": zone_name} if zone_name is not None else {}),
                **({"checkin_delay_hours": data["checkin_delay_hours"]} if "checkin_delay_hours" in data else {}),
            }
            checkin_dec = _outcome_checkin(
                fact, checkin_data, now, recheck_hours.get(OUTCOME_CHECKIN), episode, gate_policy,
                adaptive_outcome_checkin=adaptive_outcome_checkin,
            )
            if checkin_dec.status == "eligible":
                return checkin_dec
        gate_key = (
            [gate_policy.timezone, gate_policy.quiet_start_hour, gate_policy.quiet_end_hour]
            if gate_policy is not None else None
        )
        return Decision(outcome, reason, category, trigger, next_at=next_at, episode=episode,
                        schedule_policy="event_policy_recheck" if next_at else "",
                        semantic=fingerprint([category, status, start_date, end_raw, zone_name, event_recheck_cutoff,
                                              recheck_hours.get(category), next_at, policy_expiry, delivery_expiry, gate_key]),
                        event_policy_expiry=policy_expiry,
                        event_delivery_expiry=delivery_expiry)
    # A precise recheck/ETA and a date-only event are distinct anchors.
    # Preserve the event's conservative policy boundary; never silently turn a
    # date-only recheck into an earlier, policy-generated notification.
    if (prefix == "followup_v1." and len(present) >= 2
            and isinstance(start_date, str) and EVENT_DATE.fullmatch(start_date)):
        checks = [entry for entry in present if entry[0] in {"check_at", "recheck_at"}]
        etas = [entry for entry in present if entry[0] == "eta"]
        fields = {entry[0] for entry in present}
        if (fields <= {"start_at", "event.start_at", "check_at", "recheck_at", "eta"}
                and len(fields & {"start_at", "event.start_at"}) == 1
                and len(checks) <= 1 and (checks or etas)):
            # An explicit recheck wins over an expected arrival/reply time.
            # Check whether the event date or valid_until has already passed BEFORE
            # returning clarify_time so expired date-only items become stale/time_passed.
            from .gate import SendGatePolicy, resolve_gate_tzinfo

            zone_name = data.get("timezone", structured.get("timezone"))
            gate = gate_policy if gate_policy is not None else SendGatePolicy()
            if zone_name is None:
                zone_name = gate.timezone
            zone = None
            day = None
            end_day = None
            event_limit = None
            policy_limit = None
            if isinstance(zone_name, str):
                try:
                    zone = resolve_gate_tzinfo(zone_name)
                    day = date.fromisoformat(start_date)
                    end_day = day if end_raw is None else (
                        date.fromisoformat(end_raw) if isinstance(end_raw, str) and EVENT_DATE.fullmatch(end_raw) else None
                    )
                    if end_day is not None and end_day >= day:
                        event_limit, policy_limit = _resolve_event_end_boundary(start_date, end_raw, zone, is_date_only=True)
                except (ValueError, TypeError, OverflowError):
                    zone = None
            if ((valid_until is not None and valid_until <= now)
                    or (zone is not None and end_day is not None and end_day < now.astimezone(zone).date())):
                return Decision("stale", "time_passed", category, trigger, episode=episode)
            if any(_instant(entry[3]) is None for entry in checks + etas):
                return Decision("proposed", "clarify_time", category, trigger, episode=episode)
            is_explicit_owner_check = bool(checks) and category != "appointment"
            checks = checks or etas
            field, rule, offset, value = checks[0]
            anchor = _instant(value)
            if not isinstance(zone_name, str) or zone is None or end_day is None or end_day < day:
                return Decision("proposed", "clarify_time", category, trigger, episode=episode)
            if (anchor is None or event_limit is None or policy_limit is None
                    or (fact.get("valid_until") and valid_until is None)):
                return Decision("proposed", "clarify_time", category, trigger, episode=episode)
            schedule = max(now, anchor + timedelta(minutes=offset))
            allowed_limit = policy_limit if is_explicit_owner_check else event_limit
            policy_expiry_iso = policy_limit.isoformat()
            delivery_expiry_iso = allowed_limit.isoformat()
            if schedule >= allowed_limit:
                return Decision("proposed", "no_pre_event_window", category, trigger, episode=episode,
                                event_policy_expiry=policy_expiry_iso,
                                event_delivery_expiry=delivery_expiry_iso)
            if valid_until is not None and schedule >= valid_until:
                return Decision("proposed", "outside_fact_validity", category, trigger, episode=episode)
            binding = {
                "field_path": prefix + field, "rule": rule, "value_type": "datetime",
                "timezone": "UTC", "reminder_offset_minutes": offset,
            }
            return Decision("eligible", "explicit_schedule", category, trigger,
                            next_at=schedule.isoformat(), schedule_policy="explicit",
                            binding=binding, episode=episode,
                            semantic=fingerprint([category, status, prefix + field, anchor.isoformat(),
                                                  policy_expiry_iso, delivery_expiry_iso]),
                            event_policy_expiry=policy_expiry_iso,
                            event_delivery_expiry=delivery_expiry_iso)
    if present:
        field, rule, offset, value = present[0]
        anchor = _instant(value)
        if anchor is None:
            # If the anchor is a date-only string whose calendar day has already passed,
            # classify honestly as stale/time_passed rather than keeping clarify_time forever.
            if valid_until is not None and valid_until <= now:
                return Decision("stale", "time_passed", category, trigger, episode=episode)
            if isinstance(value, str) and EVENT_DATE.fullmatch(value):
                from .gate import SendGatePolicy, resolve_gate_tzinfo
                zone_name = data.get("timezone", structured.get("timezone"))
                if zone_name is None:
                    zone_name = (gate_policy if gate_policy is not None else SendGatePolicy()).timezone
                try:
                    zone = resolve_gate_tzinfo(zone_name) if isinstance(zone_name, str) else None
                    day = date.fromisoformat(value)
                except (ValueError, TypeError):
                    zone, day = None, None
                if zone is not None and day is not None and day < now.astimezone(zone).date():
                    return Decision("stale", "time_passed", category, trigger, episode=episode)
            return Decision("proposed", "clarify_time", category, trigger, episode=episode)
        if any(_instant(other) is None for _, _, _, other in present[1:]):
            return Decision("proposed", "clarify_time", category, trigger, episode=episode)
        # Explicit recheck precedes the deadline when two fields are supplied.
        deadline = next((_instant(raw) for _, kind, _, raw in present if kind == "reschedule_deadline"), None)
        # A check-in is not the event. Appointment preparation remains useful
        # after a missed check time but never at or after the event itself.
        event_limit = None
        policy_limit = None
        if (category in {"appointment", "commitment"}
                or (end_raw is not None and isinstance(start_date, str) and _instant(start_date) is not None)):
            starts = {_instant(raw) for name, _, _, raw in present
                      if name in {"start_at", "event.start_at"}}
            if len(starts) > 1:
                return Decision("proposed", "clarify_time", category, trigger, episode=episode)
            start_dt = next(iter(starts), None)
            if start_dt is not None:
                from .gate import SendGatePolicy, resolve_gate_tzinfo
                zone_name = data.get("timezone", structured.get("timezone"))
                if zone_name is None:
                    zone_name = (gate_policy if gate_policy is not None else SendGatePolicy()).timezone
                try:
                    zone = resolve_gate_tzinfo(zone_name) if isinstance(zone_name, str) else None
                except (ValueError, TypeError):
                    zone = None
                if zone is None:
                    return Decision("proposed", "clarify_time", category, trigger, episode=episode)
                event_limit, policy_limit = _resolve_event_end_boundary(
                    start_dt.isoformat(), end_raw, zone, is_date_only=False
                )
                if event_limit is None or policy_limit is None:
                    return Decision("proposed", "clarify_time", category, trigger, episode=episode)
                if category == "commitment" and end_raw is None:
                    policy_limit = _day_start_instant(start_dt.astimezone(zone).date() + timedelta(days=1), zone)
                    if policy_limit is None:
                        return Decision("proposed", "clarify_time", category, trigger, episode=episode)
                if category == "commitment" and field in {"check_at", "recheck_at"}:
                    event_limit = policy_limit
            elif end_raw is not None:
                return Decision("proposed", "clarify_time", category, trigger, episode=episode)
            if category == "appointment" or start_dt is not None:
                if (policy_limit if policy_limit is not None else anchor) <= now:
                    return Decision("stale", "time_passed", category, trigger, episode=episode)
        latest = min([dt for dt in (valid_until, deadline) if dt is not None], default=None)
        if latest is not None and latest <= now:
            return Decision("stale", "time_passed", category, trigger, episode=episode)
        schedule = max(now, anchor + timedelta(minutes=offset))
        policy_expiry_iso = policy_limit.isoformat() if policy_limit is not None else None
        delivery_expiry_iso = event_limit.isoformat() if event_limit is not None else None
        if event_limit is not None and schedule >= event_limit:
            return Decision("proposed", "no_pre_event_window", category, trigger, episode=episode,
                            event_policy_expiry=policy_expiry_iso,
                            event_delivery_expiry=delivery_expiry_iso)
        if latest is not None and schedule >= latest:
            return Decision("proposed", "outside_fact_validity", category, trigger, episode=episode)
        binding = {
            "field_path": prefix + field, "rule": rule, "value_type": "datetime",
            "timezone": "UTC", "reminder_offset_minutes": offset,
        }
        extra_sem = []
        if policy_expiry_iso:
            extra_sem.append(policy_expiry_iso)
        if delivery_expiry_iso and delivery_expiry_iso != policy_expiry_iso:
            extra_sem.append(delivery_expiry_iso)
        semantic = fingerprint([category, status, prefix + field, anchor.isoformat(),
                                deadline.isoformat() if deadline else None] + extra_sem)
        return Decision("eligible", "explicit_schedule", category, trigger, schedule.isoformat(),
                        deadline.isoformat() if deadline else None, "explicit", binding, episode, semantic,
                        event_policy_expiry=policy_expiry_iso,
                        event_delivery_expiry=delivery_expiry_iso)

    hours = recheck_hours.get(category)
    if hours is None:
        return Decision("proposed", "missing_schedule", category, trigger, episode=episode,
                        semantic=fingerprint([category, status, "unscheduled"]))
    observed = _instant(fact.get("observed_at"))
    if observed is None or observed > now:
        return Decision("proposed", "invalid_observation_time", category, trigger, episode=episode)
    schedule = max(now, observed + timedelta(hours=hours))
    if valid_until is not None and schedule >= valid_until:
        return Decision("proposed", "outside_fact_validity", category, trigger, episode=episode)
    return Decision("eligible", "policy_recheck", category, trigger, schedule.isoformat(),
                    schedule_policy="policy_recheck", episode=episode,
                    semantic=fingerprint([category, status, "policy_recheck", hours]))
