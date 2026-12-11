"""Defense-in-depth secret detection and redaction (aligned with Astakos Memory)."""

from __future__ import annotations

import re
from typing import Any, List, Tuple
import unicodedata


def fold_greek(text: str) -> str:
    """Lowercase, strip combining accents, and fold final sigma (ς -> σ)."""
    decomposed = unicodedata.normalize("NFKD", (text or "").casefold())
    stripped = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return stripped.replace("ς", "σ")


_SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("api_key", re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{18,}\b")),
    ("telegram_bot_token", re.compile(r"\b(?:bot)?\d{6,12}:AA[A-Za-z0-9_-]{25,}\b")),
    ("google_key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{14,}\b")),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("bearer_auth", re.compile(r"\b(?:Authorization\s*:\s*)?Bearer\s+[A-Za-z0-9._~+/=-]{16,}\b", re.I)),
    ("basic_auth", re.compile(r"\bAuthorization\s*:\s*Basic\s+[A-Za-z0-9+/=]{12,}\b", re.I)),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b")),
    (
        "private_key_block",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"),
    ),
    ("ssh_private_marker", re.compile(r"\b(?:id_rsa|id_ed25519|openssh\s+private\s+key)\b.*?(?:AAAA|-----BEGIN)", re.I)),
    (
        "wireguard_private_key",
        re.compile(r"(?:\bPrivateKey\s*=\s*[A-Za-z0-9+/=_-]{16,}|\bwg-[a-z0-9_-]*-priv\b)", re.I),
    ),
    (
        "db_credential_url",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|https?)://[^/\s:@]{1,64}:[^/\s@]{2,128}@[^\s]+",
            re.I,
        ),
    ),
    (
        "env_secret_assign",
        re.compile(
            r"\b(?:[A-Z][A-Z0-9_]*_)?(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|REFRESH_TOKEN|CLIENT_SECRET|PRIVATE_KEY|PASSWORD|AUTH_TOKEN)\s*[:=]\s*[^\s,;'\"]{6,}"
        ),
    ),
    (
        "password_or_pin",
        re.compile(
            r"(?:\b(?:password|passwd|pwd|passphrase|pin|κωδικ[οό][ςσ]?)(?:\s+(?:προσβασης|πρόσβασης|μου|του|της|τησ|μας))?\s*(?:(?:ειναι|είναι|is)\s*[:=]?|[:=])\s*['\"]?[^\s,;'\"]{4,}['\"]?)",
            re.I,
        ),
    ),
    (
        "oauth_token_kv",
        re.compile(r"\b(?:oauth|access|refresh|session)_token\s*[:=]\s*['\"]?[A-Za-z0-9._~+/=-]{12,}", re.I),
    ),
)


def _normalize_secret_field_name(name: str) -> str:
    return re.sub(r"[\s_-]+", "", fold_greek(name))


_SECRET_FIELD_NAMES = frozenset(
    map(
        _normalize_secret_field_name,
        (
            "password",
            "passwd",
            "pwd",
            "passphrase",
            "pin",
            "pin code",
            "access PIN",
            "device PIN",
            "unlock PIN",
            "κωδικός",
            "κωδικός πρόσβασης",
            "API key",
            "secret key",
            "client secret",
            "private key",
            "auth token",
            "access token",
            "refresh token",
            "session token",
            "OAuth token",
        ),
    )
)


def detect_secret_kinds(text: str) -> List[str]:
    """Return matched secret pattern kinds across raw and Greek-folded forms."""
    raw = text or ""
    folded = fold_greek(raw)
    return [name for name, pat in _SECRET_PATTERNS if pat.search(raw) or pat.search(folded)]


def contains_secret(text: str) -> bool:
    """Return True if text appears to contain a credential, token, password, PIN, or private key."""
    return bool(detect_secret_kinds(text))


def payload_contains_secret(obj: Any) -> bool:
    """Recursively check nested structures and sensitive field names for secrets."""
    if isinstance(obj, str):
        return contains_secret(obj)
    if isinstance(obj, dict):
        for key, value in obj.items():
            if isinstance(key, str) and value is not None and not isinstance(value, bool) and value != "":
                if _normalize_secret_field_name(key) in _SECRET_FIELD_NAMES:
                    return True
            if payload_contains_secret(key) or payload_contains_secret(value):
                return True
        return False
    if isinstance(obj, (list, tuple, set)):
        return any(payload_contains_secret(item) for item in obj)
    return False


def redact_secrets(text: str) -> str:
    """Redact recognized secrets from text before logging or outbound payloads."""
    out = text or ""
    for _, pat in _SECRET_PATTERNS:
        out = pat.sub("[REDACTED_SECRET]", out)
    return out


_TRANSPORT_MSG_ID_RE = re.compile(r"^[A-Za-z0-9._:@/+=$#-]{1,128}$")
_MSG_ID_SENTINELS = frozenset({"none", "null", "true", "false", "undefined", "nan"})


def validate_transport_message_id(raw: Any) -> Tuple[Optional[str], str]:
    """Validate an external transport message_id strictly; rejects booleans, dicts, lists, and malformed IDs."""
    if raw is None:
        return None, "missing_message_id"
    if isinstance(raw, bool):
        return None, "invalid_message_id_type"
    if isinstance(raw, int):
        if raw <= 0:
            return None, "invalid_message_id_value"
        candidate = str(raw)
    elif isinstance(raw, str):
        candidate = raw.strip()
    else:
        return None, "invalid_message_id_type"

    if not candidate:
        return None, "missing_message_id"
    if len(candidate) > 128 or candidate.lower() in _MSG_ID_SENTINELS:
        return None, "invalid_message_id_format"
    if any(ch in candidate for ch in ("{", "}", "[", "]", "\r", "\n", "\t")):
        return None, "invalid_message_id_format"
    if not _TRANSPORT_MSG_ID_RE.fullmatch(candidate):
        return None, "invalid_message_id_format"
    if contains_secret(candidate):
        return None, "secret_in_message_id"
    return candidate, ""
