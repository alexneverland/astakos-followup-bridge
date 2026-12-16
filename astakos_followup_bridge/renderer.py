"""Deterministic M3 notification envelope and safe message renderer (zero LLM calls)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime
import hashlib
import re
import unicodedata
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple

from .secrets import contains_secret
from .candidate_rules import CATEGORIES, PENDING, NON_ASSERTIONS, token, _category
from .gate import resolve_gate_tzinfo


@dataclass(frozen=True)
class RenderedNotification:
    """Safe, bounded notification payload ready for delivery or shadow-mode preview."""

    text: str
    line_count: int
    char_count: int
    language: str
    followup_ids: Tuple[str, ...]
    summary: str
    message_sha256: str = ""


_TEMPLATES: Dict[str, Dict[str, str]] = {
    "el": {
        "batch_header": "Μερικές εκκρεμότητες για έλεγχο:",
        "deadline_no_reply": "Ένας έλεγχος για «{label}». Το τακτοποίησες ή εκκρεμεί;",
        "waiting_external": "Έχεις κάποιο νεότερο για «{label}» ή περιμένεις ακόμη;",
        "dependency_gate": "Μπορούμε να προχωρήσουμε με «{label}» ή έχει αλλάξει κάτι;",
        "scheduled_recheck": "Μια υπενθύμιση για «{label}». Ισχύει ακόμη ή το τακτοποίησες;",
        "bullet_deadline_no_reply": "• {label} — Τακτοποιήθηκε ή εκκρεμεί;",
        "bullet_waiting_external": "• {label} — Υπάρχει εξέλιξη ή παραμένει σε αναμονή;",
        "bullet_dependency_gate": "• {label} — Άνοιξε το επόμενο βήμα· προχωράμε;",
        "bullet_scheduled_recheck": "• {label} — Ισχύει ακόμη ή άλλαξε κάτι;",
    },
    "en": {
        "batch_header": "Follow-ups to check in on:",
        "deadline_no_reply": "You had a deadline for \"{label}\". Has it been completed, or is it still pending?",
        "waiting_external": "Checking on \"{label}\". Is there any update, or is it still waiting?",
        "dependency_gate": "\"{label}\" is now unblocked. Should we proceed, or has anything changed?",
        "scheduled_recheck": "A quick check-in on \"{label}\". Is it still pending or resolved?",
        "bullet_deadline_no_reply": "• {label} — Deadline check: completed or still pending?",
        "bullet_waiting_external": "• {label} — Any update yet, or still waiting?",
        "bullet_dependency_gate": "• {label} — Now unblocked; still relevant?",
        "bullet_scheduled_recheck": "• {label} — Scheduled check-in: still pending or resolved?",
    },
}


def _clean_single_line(text: str, *, max_len: int) -> str:
    collapsed = " ".join(str(text or "").split()).strip()
    if len(collapsed) <= max_len:
        return collapsed
    if max_len <= 1:
        return collapsed[:max_len]
    cut = collapsed[: max_len - 1].rsplit(" ", 1)[0].strip()
    if len(cut) < max(8, max_len // 2):
        cut = collapsed[: max_len - 1].strip()
    return f"{cut}…"


def clean_notification_title(value: Any) -> Optional[str]:
    """Accept only a short display subject, not raw prose or an instruction."""
    if not isinstance(value, str) or not 1 <= len(value) <= 96:
        return None
    if any(not (unicodedata.category(c)[0] in "LMN" or c in " .,-–—()'’+") for c in value):
        return None
    title = " ".join(value.split())
    if not title or not any(c.isalpha() for c in title) or contains_secret(title):
        return None
    if re.search(r"[A-Za-z0-9_-]{24,}|[0-9]{6,}", title):
        return None
    if re.search(r"\b(?:www\.|[a-z0-9-]+\.(?:com|net|org|io|ai|gr|gov|edu)\b)", title, re.I):
        return None
    folded = "".join(c for c in unicodedata.normalize("NFKD", title.casefold())
                     if not unicodedata.combining(c)).replace("ς", "σ")
    if re.search(r"\b(?:ignore|disregard|system prompt|password|api key|token|secret|"
                 r"αγνοησε|παρακαμψε|κωδικοσ|μυστικο|οδηγιεσ συστηματοσ)\b", folded):
        return None
    return title


def clean_notification_question(value: Any) -> Optional[str]:
    """A bounded display-only question; reuse title hygiene and reject embedded times."""
    if not isinstance(value, str) or not 2 <= len(value) <= 96:
        return None
    if value[-1] not in "?;\u037e" or any(c.isdigit() for c in value):
        return None
    body = clean_notification_title(value[:-1])
    if not body:
        return None
    return body + ("?" if value[-1] == "?" else ";")


def verified_notification_details(
    item: Mapping[str, Any], snapshot: Mapping[str, Any], *, timezone_name: str,
) -> Dict[str, Any]:
    """Ephemeral display-only projection of an already authorized bound fact.

    Never use a raw fact, episode key, private metadata or guessed dates. Older
    facts without a title still work. Caller runs the live binding checks first.
    """
    cond = item.get("condition")
    if not isinstance(cond, Mapping) or not cond.get("bridge_m5_grant"):
        return {}
    if (snapshot.get("verification_state") != "user_confirmed"
            or not item.get("owner_user_id")
            or snapshot.get("owner_user_id") != item.get("owner_user_id")):
        return {}
    raw = snapshot.get("structured_value")
    env = raw.get("followup_v1") if isinstance(raw, Mapping) else None
    if not isinstance(env, Mapping):
        return {}
    category = _category(env.get("category") or env.get("kind") or env.get("type"))
    if (category not in CATEGORIES or category != cond.get("category")
            or token(env.get("status", env.get("state"))) not in PENDING
            or any(env.get(k) is True for k in NON_ASSERTIONS)
            or any(token(env.get(k)) in NON_ASSERTIONS for k in ("assertion", "modality"))):
        return {}
    details: Dict[str, Any] = {}
    if category == "appointment":
        details["_notification_mode"] = "appointment_prep" if env.get("requires_preparation") is True else "appointment_upcoming"
    title = clean_notification_title(env.get("notification_title"))
    if title:
        details["_notification_title"] = title
        question = clean_notification_question(env.get("notification_question"))
        if question:
            details["_notification_question"] = question
    # Actual event, not the next check or ETA. Never infer a wall-clock time.
    nested = env.get("event")
    nested_start = nested.get("start_at") if isinstance(nested, Mapping) else None
    start = env.get("start_at")
    if start is not None and nested_start is not None and start != nested_start:
        return details
    start = start if start is not None else nested_start
    if not isinstance(start, str) or len(start) > 40:
        return details
    try:
        if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", start):
            day = date.fromisoformat(start)
            details["_notification_event"] = day.strftime("%d/%m/%Y")
        else:
            instant = datetime.fromisoformat(start)
            if instant.tzinfo is not None and re.search(r"[T ][0-9]{2}:[0-9]{2}", start):
                local = instant.astimezone(resolve_gate_tzinfo(timezone_name))
                details["_notification_event"] = local.strftime("%d/%m/%Y, %H:%M")
    except (ValueError, OverflowError):
        pass
    return details


def _format_item_label(item: Mapping[str, Any], *, max_len: int = 160) -> str:
    raw_title = str(item.get("title") or "").strip()
    raw_entity = str(item.get("bound_entity") or "").strip()
    raw_slot = str(item.get("bound_slot_key") or "").strip()

    for candidate in (raw_title, raw_entity, raw_slot):
        if candidate and contains_secret(candidate):
            raise ValueError("secret_detected")

    base = raw_title or raw_entity or raw_slot or "εκκρεμότητα"
    # Include preserved entity/slot hint only when distinct and helpful without crowding
    if raw_entity and raw_entity.lower() not in base.lower() and len(base) + len(raw_entity) + 3 <= max_len:
        base = f"{raw_entity}: {base}"
    title = clean_notification_title(item.get("_notification_title"))
    if title:
        base = title
    event = item.get("_notification_event")
    if isinstance(event, str) and re.fullmatch(r"[0-9]{2}/[0-9]{2}/[0-9]{4}(?:, [0-9]{2}:[0-9]{2})?", event):
        # Reserve space for the explicit event time; never truncate the time.
        suffix = " — " + event
        if max_len > len(suffix) + 8:
            return _clean_single_line(base, max_len=max_len-len(suffix)) + suffix
    return _clean_single_line(base, max_len=max_len)


class NotificationRenderer:
    """Renders concise, check-in style notifications strictly within line/char budgets."""

    def __init__(
        self,
        *,
        default_language: str = "el",
        max_lines: int = 6,
        max_chars: int = 1200,
        custom_templates: Optional[Mapping[str, Mapping[str, str]]] = None,
        prefix: str = "",
        show_notification_details: bool = False,
        show_notification_questions: bool = False,
    ) -> None:
        self.default_language = self._normalize_lang(default_language)
        if type(max_lines) is not int or max_lines < 1:
            raise ValueError("max_lines must be >= 1")
        if type(max_chars) is not int or max_chars < 40:
            raise ValueError("max_chars must be >= 40")
        self.max_lines = max_lines
        self.max_chars = max_chars
        self.prefix = prefix
        self.show_notification_details = show_notification_details is True
        self.show_notification_questions = self.show_notification_details and show_notification_questions is True
        self._custom_override_keys: set[str] = set()
        self.templates: Dict[str, Dict[str, str]] = {
            k: dict(v) for k, v in _TEMPLATES.items()
        }
        if custom_templates:
            for lang, mapping in custom_templates.items():
                norm_lang = self._normalize_lang(lang, allow_custom=True)
                merged = dict(_TEMPLATES.get(norm_lang, _TEMPLATES["en"]))
                merged.update({str(tk): str(tv) for tk, tv in mapping.items()})
                self.templates[norm_lang] = merged
                self._custom_override_keys.update(str(tk) for tk in mapping)

    @staticmethod
    def _normalize_lang(language: Optional[str], *, allow_custom: bool = False) -> str:
        raw = str(language or "").strip().lower()
        if raw in {"el", "el-gr", "greek", "gr"}:
            return "el"
        if raw in {"en", "en-us", "en-gb", "english"}:
            return "en"
        if allow_custom and raw:
            return raw
        return raw if raw else "el"

    def _resolve_lang(self, language: Optional[str]) -> str:
        norm = self._normalize_lang(language or self.default_language, allow_custom=True)
        if norm in self.templates:
            return norm
        raise ValueError(f"Unsupported notification language: {norm!r}")

    @staticmethod
    def _appointment_mode(item: Mapping[str, Any]) -> str:
        explicit = item.get("_notification_mode")
        if explicit in {"appointment_upcoming", "appointment_prep"}:
            return str(explicit)
        cond = item.get("condition")
        if isinstance(cond, Mapping) and cond.get("category") == "appointment":
            title_low = str(item.get("title") or "").casefold()
            if "προετοιμασ" in title_low or "preparation" in title_low:
                return "appointment_prep"
            return "appointment_upcoming"
        return ""

    def render(
        self,
        items: Sequence[Mapping[str, Any]],
        *,
        language: Optional[str] = None,
        max_lines: Optional[int] = None,
        max_chars: Optional[int] = None,
    ) -> RenderedNotification:
        # The persisted-label projection must fit too: review inference only
        # receives these labels. Optional details must never exclude an item
        # that fits without them. Never mask a secret or invalid template.
        generic = [{k: v for k, v in item.items() if not k.startswith("_notification_")} for item in items]
        baseline = self._render_once(generic, language=language, max_lines=max_lines, max_chars=max_chars)
        if not self.show_notification_details or not any(
            k in item for item in items for k in ("_notification_title", "_notification_event", "_notification_mode")
        ):
            return baseline
        detailed = [{k: v for k, v in item.items() if k != "_notification_question"} for item in items]
        try:
            fallback = self._render_once(detailed, language=language, max_lines=max_lines, max_chars=max_chars)
        except ValueError as exc:
            if not str(exc).startswith(("rendered message exceeds line budget", "rendered message exceeds char budget")):
                raise
            fallback = baseline
        if not self.show_notification_questions:
            return fallback
        try:
            return self._render_once(items, language=language, max_lines=max_lines,
                                     max_chars=max_chars, natural=True)
        except ValueError as exc:
            if str(exc).startswith(("rendered message exceeds line budget", "rendered message exceeds char budget")):
                return fallback
            raise

    def _render_once(
        self,
        items: Sequence[Mapping[str, Any]],
        *,
        language: Optional[str] = None,
        max_lines: Optional[int] = None,
        max_chars: Optional[int] = None,
        natural: bool = False,
    ) -> RenderedNotification:
        if not items:
            raise ValueError("cannot render empty notification batch")
        lang = self._resolve_lang(language)
        tpl = self.templates[lang]
        eff_max_lines = self.max_lines if max_lines is None else int(max_lines)
        eff_max_chars = self.max_chars if max_chars is None else int(max_chars)
        if eff_max_lines < 1 or eff_max_chars < 40:
            raise ValueError("invalid notification budget")

        fids: list[str] = []
        formatted_labels: list[str] = []
        # The generic reviewer never receives this projection. No new LLM call.
        def natural_question(item, label):
            if not natural or not clean_notification_title(item.get("_notification_title")):
                return None
            question = clean_notification_question(item.get("_notification_question"))
            event = item.get("_notification_event")
            if question:
                if isinstance(event, str) and re.fullmatch(r"[0-9]{2}/[0-9]{2}/[0-9]{4}(?:, [0-9]{2}:[0-9]{2})?", event):
                    question += " (" + event + ")"
                return question
            mode = self._appointment_mode(item)
            if mode == "appointment_upcoming":
                if lang == "el":
                    return f"Υπενθύμιση: «{label}». Ισχύει κανονικά;"
                return f'Reminder: "{label}". Still on as planned?'
            if mode == "appointment_prep":
                if lang == "el":
                    return f"Είσαι έτοιμος για «{label}» ή εκκρεμεί κάτι;"
                return f'All set for "{label}", or is anything still pending?'
            # Legacy title-only facts remain useful without rewriting memories.
            if lang == "el":
                return "Τι έγινε τελικά με το θέμα «" + label + "»;"
            return "Any news on " + '"' + label + '"?'

        def template_for(item, key):
            if key == "scheduled_recheck" and key not in self._custom_override_keys:
                if self._appointment_mode(item) == "appointment_upcoming":
                    return ("Υπενθύμιση για «{label}». Ισχύει κανονικά;" if lang == "el"
                            else 'Reminder for "{label}". Still on as scheduled?')
            elif key == "bullet_scheduled_recheck" and key not in self._custom_override_keys:
                if self._appointment_mode(item) == "appointment_upcoming":
                    return ("• {label} — Ισχύει κανονικά;" if lang == "el"
                            else "• {label} — Still on as scheduled?")
            return tpl[key]

        if len(items) == 1:
            item = items[0]
            fid = str(item.get("id") or "").strip()
            if not fid:
                raise ValueError("missing_followup_id")
            fids.append(fid)
            kind = str(item.get("trigger_kind") or "scheduled_recheck")
            key = kind if kind in tpl else "scheduled_recheck"
            raw_tpl = template_for(item, key)
            overhead = len(raw_tpl.replace("{label}", ""))
            label_budget = max(24, eff_max_chars - len(self.prefix) - overhead)
            label = _format_item_label(item, max_len=min(200, label_budget))
            question = natural_question(item, label)
            formatted_labels.append(question or label)
            text = question or raw_tpl.format(label=label).strip()
        else:
            header = tpl["batch_header"]
            lines = [header]
            per_item_char_budget = max(32, (eff_max_chars - len(self.prefix) - len(header) - len(items) * 2) // len(items))
            for position, item in enumerate(items, start=1):
                fid = str(item.get("id") or "").strip()
                if not fid:
                    raise ValueError("missing_followup_id")
                fids.append(fid)
                kind = str(item.get("trigger_kind") or "scheduled_recheck")
                bkey = f"bullet_{kind}" if f"bullet_{kind}" in tpl else "bullet_scheduled_recheck"
                raw_tpl = template_for(item, bkey)
                overhead = len(raw_tpl.replace("{label}", ""))
                label_budget = max(20, per_item_char_budget - overhead - len(f"#{position} "))
                label = _format_item_label(item, max_len=min(140, label_budget))
                question = natural_question(item, label)
                formatted_labels.append(question or label)
                bullet = question if question else raw_tpl.format(label=label).strip()
                # Canonical wire marker is independent of the custom display template.
                # Strip only a conventional leading bullet; preserve the remaining prose.
                if not question:
                    bullet = re.sub(r"^[\u2022*\-]\s+", "", bullet, count=1)
                if not bullet or len(bullet.splitlines()) != 1:
                    raise ValueError("invalid_batch_bullet")
                lines.append(f"\u2022 #{position} " + bullet)
            text = "\n".join(lines)

        text = self.prefix + text
        if contains_secret(text):
            raise ValueError("secret_detected")
        non_empty_lines = [ln for ln in text.splitlines() if ln.strip()]
        if len(non_empty_lines) > eff_max_lines:
            raise ValueError(f"rendered message exceeds line budget ({len(non_empty_lines)} > {eff_max_lines})")
        if len(text) > eff_max_chars:
            raise ValueError(f"rendered message exceeds char budget ({len(text)} > {eff_max_chars})")
        for label in formatted_labels:
            if label not in text:
                raise ValueError("rendered_item_missing_from_body")

        summary = _clean_single_line(text, max_len=240)
        normalized = " ".join(text.split())
        message_sha256 = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        return RenderedNotification(
            text=text,
            line_count=len(non_empty_lines),
            char_count=len(text),
            language=lang,
            followup_ids=tuple(fids),
            summary=summary,
            message_sha256=message_sha256,
        )

    def render_bounded(
        self,
        items: Sequence[Mapping[str, Any]],
        *,
        language: Optional[str] = None,
        max_lines: Optional[int] = None,
        max_chars: Optional[int] = None,
    ) -> Tuple[Optional[RenderedNotification], Tuple[str, ...]]:
        """Render the largest prefix of items that genuinely fits without silently dropping any item."""
        if not items:
            return None, ()
        # Validate language & budgets and fail fast if ANY candidate contains secrets or invalid IDs.
        self._resolve_lang(language)
        eff_max_lines = self.max_lines if max_lines is None else int(max_lines)
        eff_max_chars = self.max_chars if max_chars is None else int(max_chars)
        if eff_max_lines < 1 or eff_max_chars < 40:
            raise ValueError("invalid notification budget")

        all_ids: list[str] = []
        for item in items:
            fid = str(item.get("id") or "").strip()
            if not fid:
                raise ValueError("missing_followup_id")
            _format_item_label(item)
            all_ids.append(fid)

        for count in range(len(items), 0, -1):
            try:
                rendered = self.render(
                    items[:count],
                    language=language,
                    max_lines=eff_max_lines,
                    max_chars=eff_max_chars,
                )
                return rendered, tuple(all_ids[count:])
            except ValueError as exc:
                msg = str(exc)
                if "secret_detected" in msg or "Unsupported notification language" in msg:
                    raise
                continue

        return None, tuple(all_ids)
