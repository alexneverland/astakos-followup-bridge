"""Deterministic mapping from a small Astakos v3 structured projection."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
import unicodedata

from .secrets import contains_secret
from .structured_rules import extract_json_path

CATEGORIES = {
    "reply": ("Waiting for a reply", "Αναμονή απάντησης", "deadline_no_reply", 48),
    "job_application": ("Job application", "Αίτηση εργασίας", "waiting_external", 120),
    "confirmation": ("Pending confirmation", "Εκκρεμής επιβεβαίωση", "waiting_external", 48),
    "delivery": ("Delivery", "Παράδοση", "waiting_external", 48),
    "repair": ("Repair", "Επισκευή", "waiting_external", 72),
    "deadline": ("Deadline", "Προθεσμία", "deadline_no_reply", None),
    "appointment": ("Appointment preparation", "Προετοιμασία ραντεβού", "scheduled_recheck", None),
    "commitment": ("Pending commitment", "Εκκρεμής δέσμευση", "scheduled_recheck", 24),
    "task": ("Pending task", "Εκκρεμής εργασία", "scheduled_recheck", 24),
    "dependency": ("External dependency", "Εξωτερική εξάρτηση", "waiting_external", 72),
    "administrative": ("Administrative process", "Διοικητική εκκρεμότητα", "waiting_external", 72),
    "recheck": ("Temporary condition", "Προσωρινή κατάσταση", "scheduled_recheck", 24),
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
CLASSIFIER_VERSION = "deterministic_v1"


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


def project_structure(raw):
    """Discard unrelated private structured fields before candidate classification."""
    keys = {"category", "kind", "type", "status", "state", "assertion", "modality",
            "requires_preparation", "episode_key"} | NON_ASSERTIONS
    keys |= {path for path, _, _ in SCHEDULE_FIELDS if "." not in path}

    def fields(mapping):
        return {key: value for key, value in mapping.items() if key in keys
                and (type(value) is bool or isinstance(value, str) and len(value) <= 128)}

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
    return selected


def classify(fact, recheck_hours, now):
    """Use versioned/legacy structured fields. Fact prose and validity are never mined for deadlines."""
    if fact.get("source_veto"):
        return Decision("rejected", "source_veto")
    structured = fact["structured"]
    envelope = structured.get("followup_v1")
    if envelope is not None and not isinstance(envelope, dict):
        return Decision("rejected", "invalid_envelope")
    base = envelope if envelope is not None else structured
    base_path = "followup_v1." if envelope is not None else ""
    markers = {token(value) for value in fact["markers"]}
    markers.update(token(base.get(key)) for key in ("assertion", "modality", "state"))
    if markers & NON_ASSERTIONS or any(base.get(key) is True for key in NON_ASSERTIONS):
        return Decision("rejected", "non_assertion")
    if fact["verification_state"] != "user_confirmed":
        return Decision("rejected", "unconfirmed")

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
    if len(groups) != 1:
        return Decision("rejected", "ambiguous_structure" if groups else "unsupported_structure")

    category, data, prefix = groups[0]
    if (token(data.get("assertion")) in NON_ASSERTIONS or token(data.get("modality")) in NON_ASSERTIONS
            or any(data.get(key) is True for key in NON_ASSERTIONS)):
        return Decision("rejected", "non_assertion")
    status = token(data.get("status", data.get("state")))
    episode = data.get("episode_key")
    episode = fingerprint([category, episode]) if (
        isinstance(episode, str) and SAFE_ID.fullmatch(episode) and not contains_secret(episode)
    ) else ""
    trigger = CATEGORIES[category][2]
    if status in COMPLETED | CANCELLED:
        reason = "confirmed_completion" if status in COMPLETED else "confirmed_cancellation"
        return Decision("resolved", reason, category, trigger, episode=episode)
    if status not in PENDING:
        return Decision("proposed" if status else "rejected",
                        "ambiguous_status" if status else "missing_pending_status", category, trigger, episode=episode)
    if category == "appointment" and data.get("requires_preparation") is not True:
        return Decision("rejected", "preparation_not_confirmed", category, trigger, episode=episode)

    present = [(field, rule, offset, raw) for field, rule, offset in SCHEDULE_FIELDS
               for found, raw in [extract_json_path(data, field)] if found and raw is not None]
    valid_until = _instant(fact.get("valid_until"))
    if present:
        field, rule, offset, value = present[0]
        anchor = _instant(value)
        if anchor is None:
            return Decision("proposed", "clarify_time", category, trigger, episode=episode)
        if any(_instant(other) is None for _, _, _, other in present[1:]):
            return Decision("proposed", "clarify_time", category, trigger, episode=episode)
        # Explicit recheck precedes the deadline when two fields are supplied.
        deadline = next((_instant(raw) for _, kind, _, raw in present if kind == "reschedule_deadline"), None)
        latest = min([dt for dt in (valid_until, deadline) if dt is not None], default=None)
        if (category == "appointment" and anchor <= now) or (latest is not None and latest <= now):
            return Decision("stale", "time_passed", category, trigger, episode=episode)
        schedule = max(now, anchor + timedelta(minutes=offset))
        if latest is not None and schedule >= latest:
            return Decision("proposed", "outside_fact_validity", category, trigger, episode=episode)
        binding = {
            "field_path": prefix + field, "rule": rule, "value_type": "datetime",
            "timezone": "UTC", "reminder_offset_minutes": offset,
        }
        semantic = fingerprint([category, status, prefix + field, anchor.isoformat(),
                                deadline.isoformat() if deadline else None])
        return Decision("eligible", "explicit_schedule", category, trigger, schedule.isoformat(),
                        deadline.isoformat() if deadline else None, "explicit", binding, episode, semantic)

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
