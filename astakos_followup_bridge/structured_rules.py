"""Deterministic, zero-LLM structured field binding & condition evaluation (Milestone M2.1)."""

from __future__ import annotations

from datetime import date, datetime, time as dt_time, timedelta, timezone
import hashlib
import json
import math
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

BINDING_VALUE_TYPES = frozenset({"datetime", "date", "number", "status"})
BINDING_RULE_KINDS = frozenset(
    {"reschedule_event", "reschedule_eta", "reschedule_deadline", "track_number", "track_status"}
)
DEPENDENCY_VALUE_TYPES = frozenset({"status", "number", "boolean", "string"})
DEPENDENCY_OPS = frozenset({"eq", "ne", "in", "lt", "lte", "gt", "gte"})
NUMBER_OPS = frozenset({"eq", "ne", "lt", "lte", "gt", "gte"})
_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)(?::([0-5]\d))?$")


def canonical_structured_sha256(obj: Optional[Mapping[str, Any]]) -> str:
    """Compute canonical SHA-256 fingerprint for a structured JSON object."""
    clean = dict(obj) if isinstance(obj, Mapping) else {}
    encoded = json.dumps(
        clean,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def extract_json_path(obj: Any, path: str) -> Tuple[bool, Any]:
    """Traverse a dotted JSON path strictly inside nested dicts."""
    if not isinstance(path, str):
        return False, None
    clean = path.strip()
    if not clean:
        return False, None
    segments = clean.split(".")
    if any(not seg for seg in segments):
        return False, None
    cur = obj
    for seg in segments:
        if not isinstance(cur, Mapping) or seg not in cur:
            return False, None
        cur = cur[seg]
    return True, cur


def _default_tz_validator(tz_name: str) -> str:
    if not isinstance(tz_name, str) or not tz_name.strip():
        raise ValueError("timezone must be non-empty string")
    clean = tz_name.strip()
    try:
        return ZoneInfo(clean).key
    except ZoneInfoNotFoundError as exc:
        if clean == "UTC":
            return "UTC"
        raise ValueError(f"Unknown or unavailable timezone: {clean!r}") from exc


def _resolve_tzinfo(tz_name: str, tz_validator: Callable[[str], str]) -> timezone | ZoneInfo:
    clean = tz_validator(tz_name)
    if clean == "UTC":
        return timezone.utc
    return ZoneInfo(clean)


def _is_finite_number(val: Any) -> bool:
    return type(val) in (int, float) and math.isfinite(float(val))


def _compare_values(op: str, actual: Any, target: Any) -> bool:
    if op == "eq":
        return actual == target
    if op == "ne":
        return actual != target
    if op == "in":
        return isinstance(target, (list, tuple, set, frozenset)) and actual in target
    if op in {"lt", "lte", "gt", "gte"}:
        if not (_is_finite_number(actual) and _is_finite_number(target)):
            return False
        a_num, t_num = float(actual), float(target)
        if op == "lt":
            return a_num < t_num
        if op == "lte":
            return a_num <= t_num
        if op == "gt":
            return a_num > t_num
        return a_num >= t_num
    return False


def _validate_binding_rule(
    raw: Any,
    *,
    default_timezone: str,
    tz_validator: Callable[[str], str],
) -> Dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ValueError("condition.binding must be a mapping")
    field_path = raw.get("field_path")
    if not isinstance(field_path, str) or not field_path.strip():
        raise ValueError("binding.field_path must be non-empty")
    segs = field_path.strip().split(".")
    if any(not s for s in segs):
        raise ValueError("binding.field_path has empty segment")

    value_type = str(raw.get("value_type") or "").strip().lower()
    if value_type not in BINDING_VALUE_TYPES:
        raise ValueError(f"Unsupported binding.value_type: {value_type!r}")

    rule = str(raw.get("rule") or "").strip().lower()
    if rule not in BINDING_RULE_KINDS:
        raise ValueError(f"Unsupported binding.rule: {rule!r}")

    tz_name = str(raw.get("timezone") or default_timezone or "UTC").strip()
    tz_validator(tz_name)

    rem_offset = raw.get("reminder_offset_minutes", 0)
    if type(rem_offset) is not int or abs(rem_offset) > 525600:
        raise ValueError("binding.reminder_offset_minutes must be a bounded int")

    out: Dict[str, Any] = {
        "field_path": field_path.strip(),
        "value_type": value_type,
        "rule": rule,
        "timezone": tz_name,
        "reminder_offset_minutes": rem_offset,
    }

    if "default_time" in raw and raw["default_time"] is not None:
        dt_str = str(raw["default_time"]).strip()
        if not _TIME_RE.match(dt_str):
            raise ValueError("binding.default_time must be HH:MM or HH:MM:SS")
        out["default_time"] = dt_str

    if "update_deadline" in raw:
        if type(raw["update_deadline"]) is not bool:
            raise ValueError("binding.update_deadline must be a bool")
        out["update_deadline"] = raw["update_deadline"]

    if "deadline_offset_minutes" in raw and raw["deadline_offset_minutes"] is not None:
        dl_off = raw["deadline_offset_minutes"]
        if type(dl_off) is not int or abs(dl_off) > 525600:
            raise ValueError("binding.deadline_offset_minutes must be a bounded int")
        out["deadline_offset_minutes"] = dl_off

    if rule in {"reschedule_event", "reschedule_eta", "reschedule_deadline"} and value_type not in {"datetime", "date"}:
        raise ValueError("Reschedule rule requires datetime or date value_type")
    if rule == "track_number" and value_type != "number":
        raise ValueError("track_number rule requires number value_type")
    if rule == "track_status" and value_type != "status":
        raise ValueError("track_status rule requires status value_type")

    for key in ("complete_on_values", "cancel_on_values"):
        if key in raw and raw[key] is not None:
            vals = raw[key]
            if not isinstance(vals, list) or not all(isinstance(v, str) and v.strip() for v in vals):
                raise ValueError(f"binding.{key} must be a list of non-empty strings")
            out[key] = [v.strip().lower() for v in vals]

    if "allowed_transitions" in raw and raw["allowed_transitions"] is not None:
        trans = raw["allowed_transitions"]
        if not isinstance(trans, Mapping):
            raise ValueError("binding.allowed_transitions must be a mapping")
        cleaned_trans: Dict[str, List[str]] = {}
        for k, v in trans.items():
            if not isinstance(k, str) or not k.strip() or not isinstance(v, list):
                raise ValueError("Invalid binding.allowed_transitions entry")
            if not all(isinstance(item, str) and item.strip() for item in v):
                raise ValueError("Invalid binding.allowed_transitions target")
            cleaned_trans[k.strip().lower()] = [item.strip().lower() for item in v]
        out["allowed_transitions"] = cleaned_trans

    if "number_condition" in raw and raw["number_condition"] is not None:
        nc = raw["number_condition"]
        if not isinstance(nc, Mapping):
            raise ValueError("binding.number_condition must be a mapping")
        op = str(nc.get("op") or "").strip().lower()
        if op not in NUMBER_OPS:
            raise ValueError("Invalid binding.number_condition.op")
        target = nc.get("target")
        if not _is_finite_number(target):
            raise ValueError("Invalid binding.number_condition.target")
        on_match = str(nc.get("on_match") or "active").strip().lower()
        if on_match not in {"complete", "active", "needs_recheck"}:
            raise ValueError("Invalid binding.number_condition.on_match")
        out["number_condition"] = {"op": op, "target": target, "on_match": on_match}

    return out


def _validate_dependency_rule(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ValueError("condition.dependency must be a mapping")
    field_path = raw.get("field_path")
    if not isinstance(field_path, str) or not field_path.strip():
        raise ValueError("dependency.field_path must be non-empty")
    if any(not s for s in field_path.strip().split(".")):
        raise ValueError("dependency.field_path has empty segment")

    value_type = str(raw.get("value_type") or "").strip().lower()
    if value_type not in DEPENDENCY_VALUE_TYPES:
        raise ValueError(f"Unsupported dependency.value_type: {value_type!r}")

    op = str(raw.get("op") or "").strip().lower()
    if op not in DEPENDENCY_OPS:
        raise ValueError(f"Unsupported dependency.op: {op!r}")

    if "target" not in raw:
        raise ValueError("dependency.target is required")
    target = raw["target"]
    if value_type == "number":
        if op == "in":
            if not isinstance(target, list) or not target or not all(_is_finite_number(x) for x in target):
                raise ValueError("dependency.target must be list of finite numbers")
        elif not _is_finite_number(target):
            raise ValueError("dependency.target must be a finite number")
    elif value_type == "boolean":
        if op in {"lt", "lte", "gt", "gte"} or type(target) is not bool:
            raise ValueError("Invalid boolean dependency rule")
    elif value_type in {"status", "string"}:
        if op in {"lt", "lte", "gt", "gte"}:
            raise ValueError("Ordering op unsupported for string/status dependency")
        if op == "in":
            if not isinstance(target, list) or not target or not all(isinstance(x, str) and x.strip() for x in target):
                raise ValueError("dependency.target must be list of non-empty strings")
        elif not isinstance(target, str) or not target.strip():
            raise ValueError("dependency.target must be non-empty string")

    return {
        "field_path": field_path.strip(),
        "value_type": value_type,
        "op": op,
        "target": target,
    }


def validate_condition_rules(
    condition: Optional[Dict[str, Any]],
    *,
    default_timezone: str = "UTC",
    tz_validator: Optional[Callable[[str], str]] = None,
) -> Dict[str, Any]:
    """Validate optional structured binding/dependency rules inside followups.condition_json."""
    if condition is None:
        return {}
    if type(condition) is not dict:
        raise ValueError("condition must be a dict")
    validator = tz_validator or _default_tz_validator
    out = dict(condition)
    if "binding" in condition and condition["binding"] is not None:
        out["binding"] = _validate_binding_rule(
            condition["binding"],
            default_timezone=default_timezone,
            tz_validator=validator,
        )
    if "dependency" in condition and condition["dependency"] is not None:
        out["dependency"] = _validate_dependency_rule(condition["dependency"])
    return out


def _parse_event_datetime(
    val: Any,
    *,
    value_type: str,
    tz_info: timezone | ZoneInfo,
    default_time_str: str,
) -> Optional[datetime]:
    if not isinstance(val, str):
        return None
    raw = val.strip()
    if not raw:
        return None
    if value_type == "date":
        if not _DATE_ONLY_RE.match(raw):
            return None
        try:
            d_obj = date.fromisoformat(raw)
        except ValueError:
            return None
        m = _TIME_RE.match(default_time_str)
        if not m:
            return None
        t_obj = dt_time(int(m.group(1)), int(m.group(2)), int(m.group(3) or "0"))
        dt = datetime.combine(d_obj, t_obj).replace(tzinfo=tz_info)
        return dt.astimezone(timezone.utc)

    # Strict datetime: disallow bare YYYY-MM-DD when datetime is explicitly declared
    if _DATE_ONLY_RE.match(raw):
        return None
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=tz_info)
    return dt.astimezone(timezone.utc)


def evaluate_binding_rule(
    rule: Mapping[str, Any],
    structured_value: Optional[Mapping[str, Any]],
    *,
    previous_structured_value: Optional[Mapping[str, Any]] = None,
    followup_timezone: str = "UTC",
    now_dt: Optional[datetime] = None,
    tz_validator: Optional[Callable[[str], str]] = None,
) -> Dict[str, Any]:
    """Deterministically evaluate a follow-up's structured binding against current structured_value."""
    ref_dt = now_dt or datetime.now(timezone.utc)
    if ref_dt.tzinfo is None:
        ref_dt = ref_dt.replace(tzinfo=timezone.utc)
    ref_dt = ref_dt.astimezone(timezone.utc)

    field_path = str(rule.get("field_path") or "").strip()
    value_type = str(rule.get("value_type") or "").strip().lower()
    rule_kind = str(rule.get("rule") or "").strip().lower()
    base_detail = {"field_path": field_path, "value_type": value_type, "rule": rule_kind}

    if not isinstance(structured_value, Mapping):
        return {
            "outcome": "needs_recheck",
            "reason": "missing_structured_value",
            "detail": base_detail,
        }

    found, raw_val = extract_json_path(structured_value, field_path)
    if not found or raw_val is None:
        return {
            "outcome": "needs_recheck",
            "reason": "bound_field_missing",
            "detail": base_detail,
        }

    if value_type in {"datetime", "date"}:
        validator = tz_validator or _default_tz_validator
        tz_name = str(rule.get("timezone") or followup_timezone or "UTC").strip()
        try:
            tz_info = _resolve_tzinfo(tz_name, validator)
        except ValueError:
            return {
                "outcome": "needs_recheck",
                "reason": "invalid_binding_timezone",
                "detail": base_detail,
            }
        default_time_str = str(rule.get("default_time") or "09:00:00").strip()
        event_utc = _parse_event_datetime(
            raw_val,
            value_type=value_type,
            tz_info=tz_info,
            default_time_str=default_time_str,
        )
        if event_utc is None:
            return {
                "outcome": "needs_recheck",
                "reason": f"malformed_{value_type}_field",
                "detail": base_detail,
            }
        rem_offset = int(rule.get("reminder_offset_minutes", 0))
        next_eval_utc = (event_utc + timedelta(minutes=rem_offset)).isoformat()
        deadline_utc: Optional[str] = None
        update_dl = rule_kind == "reschedule_deadline" or bool(rule.get("update_deadline"))
        if update_dl:
            dl_off = int(rule.get("deadline_offset_minutes", 0))
            dl_dt = event_utc + timedelta(minutes=dl_off)
            deadline_utc = dl_dt.isoformat()
            if dl_dt <= ref_dt:
                return {
                    "outcome": "expired",
                    "next_eval_at_utc": next_eval_utc,
                    "deadline_utc": deadline_utc,
                    "reason": "structured_deadline_passed",
                    "detail": {**base_detail, "deadline_utc": deadline_utc},
                }
        return {
            "outcome": "reschedule",
            "next_eval_at_utc": next_eval_utc,
            "deadline_utc": deadline_utc,
            "reason": f"structured_{rule_kind}",
            "detail": {
                **base_detail,
                "next_eval_at_utc": next_eval_utc,
                **({"deadline_utc": deadline_utc} if deadline_utc else {}),
            },
        }

    if value_type == "number":
        if not _is_finite_number(raw_val):
            return {
                "outcome": "needs_recheck",
                "reason": "malformed_number_field",
                "detail": base_detail,
            }
        nc = rule.get("number_condition")
        if isinstance(nc, Mapping):
            matched = _compare_values(str(nc["op"]), raw_val, nc["target"])
            if matched:
                on_match = str(nc.get("on_match") or "active")
                return {
                    "outcome": on_match,
                    "reason": "structured_number_condition_matched",
                    "detail": {**base_detail, "op": str(nc["op"]), "matched": True},
                }
        return {
            "outcome": "active",
            "reason": "structured_number_updated",
            "detail": base_detail,
        }

    if value_type == "status":
        if not isinstance(raw_val, str) or not raw_val.strip():
            return {
                "outcome": "needs_recheck",
                "reason": "malformed_status_field",
                "detail": base_detail,
            }
        status_norm = raw_val.strip().lower()
        allowed_map = rule.get("allowed_transitions")
        if isinstance(allowed_map, Mapping) and isinstance(previous_structured_value, Mapping):
            prev_ok, prev_raw = extract_json_path(previous_structured_value, field_path)
            if prev_ok and isinstance(prev_raw, str) and prev_raw.strip():
                prev_norm = prev_raw.strip().lower()
                if prev_norm != status_norm:
                    allowed = allowed_map.get(prev_norm)
                    if not isinstance(allowed, list) or status_norm not in allowed:
                        return {
                            "outcome": "needs_recheck",
                            "reason": "disallowed_status_transition",
                            "detail": {**base_detail, "from": prev_norm, "to": status_norm},
                        }

        complete_vals = set(rule.get("complete_on_values") or ())
        cancel_vals = set(rule.get("cancel_on_values") or ())
        if status_norm in complete_vals:
            return {
                "outcome": "complete",
                "reason": "structured_status_completed",
                "detail": {**base_detail, "status_value": status_norm},
            }
        if status_norm in cancel_vals:
            return {
                "outcome": "cancel",
                "reason": "structured_status_cancelled",
                "detail": {**base_detail, "status_value": status_norm},
            }
        return {
            "outcome": "active",
            "reason": "structured_status_updated",
            "detail": {**base_detail, "status_value": status_norm},
        }

    return {
        "outcome": "needs_recheck",
        "reason": "unsupported_binding_type",
        "detail": base_detail,
    }


def evaluate_dependency_rule(
    rule: Mapping[str, Any],
    structured_value: Optional[Mapping[str, Any]],
) -> Tuple[bool, str]:
    """Evaluate a dependency fact's explicit typed condition deterministically."""
    if not isinstance(structured_value, Mapping):
        return False, "dependency_missing_structured_value"
    field_path = str(rule.get("field_path") or "").strip()
    value_type = str(rule.get("value_type") or "").strip().lower()
    op = str(rule.get("op") or "").strip().lower()
    target = rule.get("target")

    found, raw_val = extract_json_path(structured_value, field_path)
    if not found or raw_val is None:
        return False, "dependency_field_missing"

    if value_type == "number":
        if not _is_finite_number(raw_val):
            return False, "dependency_field_type_mismatch"
        actual: Any = float(raw_val)
        cmp_target = [float(x) for x in target] if op == "in" else float(target)
    elif value_type == "boolean":
        if type(raw_val) is not bool:
            return False, "dependency_field_type_mismatch"
        actual = raw_val
        cmp_target = target
    elif value_type == "status":
        if not isinstance(raw_val, str) or not raw_val.strip():
            return False, "dependency_field_type_mismatch"
        actual = raw_val.strip().lower()
        cmp_target = [str(x).strip().lower() for x in target] if op == "in" else str(target).strip().lower()
    elif value_type == "string":
        if not isinstance(raw_val, str) or not raw_val.strip():
            return False, "dependency_field_type_mismatch"
        actual = raw_val.strip()
        cmp_target = [str(x).strip() for x in target] if op == "in" else str(target).strip()
    else:
        return False, "unsupported_dependency_value_type"

    if _compare_values(op, actual, cmp_target):
        return True, "dependency_condition_satisfied"
    return False, "dependency_condition_not_met"
