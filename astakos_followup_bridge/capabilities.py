"""Machine-readable, independently versioned Bridge capability contract."""

from __future__ import annotations

import json
from typing import Any, Mapping, Tuple

from .authz_bridge import ASTAKOS_SUPPORTED_SCHEMA_VERSION
from .bridge_store import SCHEMA_VERSION

CAPABILITY_CONTRACT_VERSION = 1
BRIDGE_PLUGIN_NAME = "astakos-followup-bridge"
VERIFIED_DEDUP_SAFETY_VERSION = 1
AUTHORITATIVE_POLICY_STATUS_VERSION = 1
COMPANION_ENTRY = "astakos_followup_bridge.companion:Companion"
LIVE_STATUS_METHOD = "live_status"
AUTO_SIGNATURE_ENTRY = "astakos_followup_bridge.candidates:_signature"
CAPABILITIES_FILENAME = "astakos_capabilities.json"
MAX_CAPABILITIES_BYTES = 65536


def build_bridge_capabilities() -> dict[str, Any]:
    """Return the verified Bridge capability contract derived from runtime constants."""
    return {
        "contract_version": CAPABILITY_CONTRACT_VERSION,
        "plugin": BRIDGE_PLUGIN_NAME,
        "schema": {
            "bridge_db": int(SCHEMA_VERSION),
            "memory_db": int(ASTAKOS_SUPPORTED_SCHEMA_VERSION),
        },
        "capabilities": {
            "verified_dedup_safety": {
                "version": VERIFIED_DEDUP_SAFETY_VERSION,
                "suppression_enforcement": True,
                "final_send_fencing": True,
                "lineage_budget_preservation": True,
            },
            "authoritative_policy_status": {
                "version": AUTHORITATIVE_POLICY_STATUS_VERSION,
                "companion_entry": COMPANION_ENTRY,
                "live_status_method": LIVE_STATUS_METHOD,
                "auto_signature_entry": AUTO_SIGNATURE_ENTRY,
                "readonly_safe": True,
            },
        },
    }


BRIDGE_CAPABILITIES: dict[str, Any] = build_bridge_capabilities()


def canonical_capabilities_json() -> str:
    """Serialize the Bridge capability contract as deterministic UTF-8 JSON (LF)."""
    return json.dumps(build_bridge_capabilities(), indent=2, ensure_ascii=False) + "\n"


def _no_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError("duplicate_json_key")
        obj[key] = val
    return obj


def parse_json_no_duplicates(raw: str) -> Any:
    """Parse JSON while rejecting duplicate object keys and non-finite numeric constants."""
    def _bad_const(_token: str) -> Any:
        raise ValueError("non_finite_json_constant")

    return json.loads(raw, object_pairs_hook=_no_duplicate_pairs, parse_constant=_bad_const)


def _is_exact_int(value: Any) -> bool:
    return type(value) is int


def validate_bridge_capabilities(payload: Any) -> Tuple[bool, str]:
    """Strictly validate a parsed Bridge capability contract payload."""
    if not isinstance(payload, Mapping):
        return False, "invalid_payload_type"
    if not _is_exact_int(payload.get("contract_version")) or payload["contract_version"] != CAPABILITY_CONTRACT_VERSION:
        return False, "unsupported_contract_version"
    if payload.get("plugin") != BRIDGE_PLUGIN_NAME:
        return False, "plugin_name_mismatch"

    schema = payload.get("schema")
    if not isinstance(schema, Mapping):
        return False, "missing_schema"
    if not _is_exact_int(schema.get("bridge_db")) or schema["bridge_db"] != int(SCHEMA_VERSION):
        return False, "unsupported_bridge_schema"
    if not _is_exact_int(schema.get("memory_db")) or schema["memory_db"] != int(ASTAKOS_SUPPORTED_SCHEMA_VERSION):
        return False, "unsupported_memory_schema"

    caps = payload.get("capabilities")
    if not isinstance(caps, Mapping):
        return False, "missing_capabilities"

    vd = caps.get("verified_dedup_safety")
    if not isinstance(vd, Mapping):
        return False, "missing_verified_dedup_safety"
    if not _is_exact_int(vd.get("version")) or vd["version"] != VERIFIED_DEDUP_SAFETY_VERSION:
        return False, "unsupported_verified_dedup_safety_version"
    for flag in ("suppression_enforcement", "final_send_fencing", "lineage_budget_preservation"):
        if vd.get(flag) is not True:
            return False, f"missing_or_disabled_{flag}"

    ap = caps.get("authoritative_policy_status")
    if not isinstance(ap, Mapping):
        return False, "missing_authoritative_policy_status"
    if not _is_exact_int(ap.get("version")) or ap["version"] != AUTHORITATIVE_POLICY_STATUS_VERSION:
        return False, "unsupported_authoritative_policy_status_version"
    if ap.get("companion_entry") != COMPANION_ENTRY:
        return False, "invalid_companion_entry"
    if ap.get("live_status_method") != LIVE_STATUS_METHOD:
        return False, "invalid_live_status_method"
    if ap.get("auto_signature_entry") != AUTO_SIGNATURE_ENTRY:
        return False, "invalid_auto_signature_entry"
    if ap.get("readonly_safe") is not True:
        return False, "readonly_safe_required"

    return True, "ok"


__all__ = [
    "AUTHORITATIVE_POLICY_STATUS_VERSION",
    "BRIDGE_CAPABILITIES",
    "BRIDGE_PLUGIN_NAME",
    "CAPABILITIES_FILENAME",
    "CAPABILITY_CONTRACT_VERSION",
    "COMPANION_ENTRY",
    "LIVE_STATUS_METHOD",
    "AUTO_SIGNATURE_ENTRY",
    "MAX_CAPABILITIES_BYTES",
    "VERIFIED_DEDUP_SAFETY_VERSION",
    "build_bridge_capabilities",
    "canonical_capabilities_json",
    "parse_json_no_duplicates",
    "validate_bridge_capabilities",
]
