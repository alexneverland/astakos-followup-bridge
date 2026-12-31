"""M3 Pre-send verification barrier, Hermes CLI transport adapter, Shadow Mode, and DeliveryRunner."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Protocol, Sequence, Tuple, Union

from .authz_bridge import (
    APPLICABLE_CHANNELS,
    OWNER_LINK_TRANSPORTS,
    AstakosReadOnlyClient,
    AstakosReadOnlyError,
    BridgeAccessContext,
    OwnerLinkPolicy,
    _norm_channel,
    _norm_fact_channel,
    can_access_followup,
    can_bind_fact,
    normalize_visibility,
)
from .bridge_store import (
    BridgeStore,
    compute_delivery_idempotency_key,
)
from .gate import (
    AutonomousSnapshot,
    BatchGateDecision,
    GateDecision,
    SendGate,
    event_delivery_expired,
    event_policy_expired,
)
from .renderer import NotificationRenderer, RenderedNotification, verified_notification_details
from .candidate_rules import owner_checkin_allowed, source_notification_suppressed
from .secrets import contains_secret, redact_secrets, validate_transport_message_id
from .structured_rules import evaluate_dependency_rule


_TG_DM_ID_RE = re.compile(r"^[1-9][0-9]{2,20}$")
_HERMES_BASENAMES = frozenset({"hermes.exe", "hermes"})


def _norm_utc_dt(now: Optional[datetime]) -> datetime:
    dt = now or datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_utc_dt(raw: Any) -> Optional[datetime]:
    val = str(raw or "").strip()
    if not val:
        return None
    try:
        dt = datetime.fromisoformat(val)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _is_safe_dm_target(channel: str, ref: str) -> Tuple[bool, str]:
    clean_ch = str(channel or "").strip().lower()
    clean_ref = str(ref or "").strip()
    if not clean_ref or contains_secret(clean_ref):
        return False, "invalid_or_secret_recipient"
    if any(ch.isspace() for ch in clean_ref):
        return False, "invalid_recipient_whitespace"
    if clean_ref.lower().startswith(("bot:", "group:", "channel:")):
        return False, "non_dm_recipient_rejected"
    if clean_ch == "telegram":
        # Personal Telegram DMs use positive numeric chat_ids; negative IDs are groups/supergroups,
        # @handles are public channels/unattested usernames.
        if not _TG_DM_ID_RE.match(clean_ref):
            return False, "telegram_dm_target_must_be_positive_id"
        return True, ""
    if clean_ch == "whatsapp":
        if "@g.us" in clean_ref.lower() or "broadcast" in clean_ref.lower():
            return False, "whatsapp_group_target_rejected"
        return True, ""
    if clean_ch in {"discord", "slack", "signal", "desktop"}:
        if clean_ref.startswith("#"):
            return False, "channel_broadcast_target_rejected"
        return True, ""
    return False, "unsupported_delivery_channel"


class RecipientAuthorizer:
    """Fail-closed resolver & verifier of authorized per-owner DM delivery targets."""

    def __init__(
        self,
        targets: Mapping[Tuple[str, str], str],
        *,
        owner_links: Optional[OwnerLinkPolicy] = None,
    ) -> None:
        cleaned: Dict[Tuple[str, str], str] = {}
        for (owner_id, channel), raw_target in targets.items():
            clean_owner = str(owner_id or "").strip()
            clean_ch = _norm_channel(channel)
            clean_target = str(raw_target or "").strip()
            if not clean_owner or clean_ch is None or not clean_target:
                raise ValueError("Invalid RecipientAuthorizer entry")
            if contains_secret(clean_owner) or contains_secret(clean_target):
                raise ValueError("secret_detected")
            plat, sep, ref = clean_target.partition(":")
            if not sep or plat.strip().lower() != clean_ch:
                raise ValueError(f"Target {clean_target!r} does not match channel {clean_ch!r}")
            ok_dm, dm_err = _is_safe_dm_target(clean_ch, ref)
            if not ok_dm:
                raise ValueError(f"Unsafe target {clean_target!r}: {dm_err}")
            cleaned[(clean_owner, clean_ch)] = f"{clean_ch}:{ref.strip()}"
        self._targets = cleaned
        self.owner_links = owner_links

    def authorize(
        self,
        ctx: BridgeAccessContext,
        fu: Mapping[str, Any],
        *,
        target_override: Optional[str] = None,
    ) -> Tuple[bool, str, str]:
        """Return (ok, reason, verified_target) strictly fail-closed."""
        deliv_ch = _norm_channel(fu.get("delivery_channel"))
        if deliv_ch is None:
            return False, "invalid_delivery_channel", ""
        ok, auth_err = can_access_followup(ctx, fu, channel=deliv_ch)
        if not ok:
            return False, auth_err, ""

        configured = self._targets.get((ctx.owner_user_id, deliv_ch))
        if not configured:
            return False, "recipient_not_configured", ""

        cond = fu.get("condition") if isinstance(fu.get("condition"), Mapping) else {}
        stored_recip = str(cond.get("recipient") or "").strip()
        if stored_recip and stored_recip != configured:
            return False, "recipient_changed", ""

        if target_override is not None:
            clean_override = str(target_override).strip()
            if contains_secret(clean_override):
                return False, "secret_detected", ""
            if clean_override != configured:
                return False, "recipient_mismatch", ""

        _plat, _, ref = configured.partition(":")
        ok_dm, dm_err = _is_safe_dm_target(deliv_ch, ref)
        if not ok_dm:
            return False, dm_err, ""

        if self.owner_links is not None and self.owner_links.linked_owners and deliv_ch in OWNER_LINK_TRANSPORTS:
            mapped_owner = self.owner_links.links.get(deliv_ch, {}).get(ref)
            if mapped_owner != ctx.owner_user_id:
                return False, "recipient_owner_mismatch", ""

        return True, "", configured


def _validate_hermes_candidate(candidate: Path) -> Optional[Path]:
    try:
        resolved = candidate.resolve(strict=True)
    except OSError:
        return None
    if not resolved.is_file():
        return None
    if resolved.name.lower() not in _HERMES_BASENAMES:
        return None
    return resolved


def resolve_hermes_executable(
    *,
    path_env: Optional[str] = None,
    trusted_venv_scripts: Optional[Sequence[Path]] = None,
) -> Tuple[Optional[Path], str]:
    """Resolve Hermes CLI executable safely from PATH or trusted venv Scripts dir only."""
    search_path = os.environ.get("PATH", "") if path_env is None else path_env
    if search_path:
        for exe_name in ("hermes.exe", "hermes"):
            found = shutil.which(exe_name, path=search_path)
            if found:
                valid = _validate_hermes_candidate(Path(found))
                if valid is not None:
                    return valid, ""

    venv_dirs = (
        list(trusted_venv_scripts)
        if trusted_venv_scripts is not None
        else [Path(sys.executable).resolve().parent, Path(sys.prefix).resolve() / "Scripts"]
    )
    for directory in venv_dirs:
        if not isinstance(directory, Path):
            continue
        for exe_name in ("hermes.exe", "hermes"):
            valid = _validate_hermes_candidate(directory / exe_name)
            if valid is not None:
                return valid, ""

    return None, "hermes_executable_not_found"


@dataclass(frozen=True)
class ParsedTransportResult:
    """Strict classification of a Hermes send outcome."""

    outcome: str  # "sent" | "refused" | "failed" | "uncertain"
    message_id: Optional[str] = None
    error_code: str = ""
    detail: str = ""


def _extract_first_json_object(raw_stdout: str) -> Optional[Dict[str, Any]]:
    text = str(raw_stdout or "")
    start = text.find("{")
    if start < 0:
        return None
    try:
        obj, _ = json.JSONDecoder().raw_decode(text[start:])
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def _last_nonempty_line(text: str, *, max_len: int = 160) -> str:
    lines = [ln.strip() for ln in str(text or "").splitlines() if ln.strip()]
    return lines[-1][:max_len] if lines else ""


def parse_hermes_send_result(rc: int, stdout: str, stderr: str) -> ParsedTransportResult:
    """Strictly parse `hermes send --json` output without treating unknown failures as unsent.

    NOTE: Any exit code here occurred AFTER spawning a subprocess, so rc=126/127 without a
    trusted pre-spawn guard is classified as uncertain (pre-spawn errors are returned directly
    by HermesCliTransport before launching a child process).
    """
    clean_stderr_line = redact_secrets(_last_nonempty_line(stderr))
    clean_fallback_line = redact_secrets(_last_nonempty_line(stderr or stdout))
    if rc == 124:
        return ParsedTransportResult(outcome="uncertain", error_code="timeout", detail=clean_stderr_line)
    if rc in (126, 127):
        return ParsedTransportResult(
            outcome="uncertain",
            error_code=f"ambiguous_exit_code_{rc}",
            detail=clean_fallback_line,
        )

    doc = _extract_first_json_object(stdout)
    if doc is None:
        raw_out = str(stdout or "").strip()
        low_err = str(stderr or "").lower()
        is_cli_usage = rc == 2 and not raw_out and ("hermes send:" in low_err or "usage:" in low_err)
        if is_cli_usage:
            return ParsedTransportResult(
                outcome="failed",
                error_code="cli_usage_error",
                detail=clean_stderr_line,
            )
        return ParsedTransportResult(
            outcome="uncertain",
            error_code=f"malformed_json_rc_{rc}",
            detail=clean_fallback_line,
        )

    delivery_tag = str(doc.get("delivery") or "").strip().lower()
    delivered_ids = doc.get("delivered_message_ids")
    has_delivered_ids = isinstance(delivered_ids, list) and len(delivered_ids) > 0
    raw_mid = doc.get("message_id")
    has_mid_marker = raw_mid is not None and raw_mid != "" and raw_mid is not False

    if doc.get("partial_success") is True or delivery_tag in {"partial", "uncertain", "ambiguous"} or has_delivered_ids:
        return ParsedTransportResult(
            outcome="uncertain",
            error_code="partial_or_uncertain_delivery",
            detail=redact_secrets(str(doc.get("error") or delivery_tag or "partial_delivery"))[:180],
        )

    err_text = redact_secrets(str(doc.get("error") or "").strip())
    if err_text or doc.get("success") is not True:
        # Contradictory signs of possible/landed delivery -> ALWAYS uncertain (never failed!)
        if has_mid_marker or (delivery_tag and delivery_tag != "none"):
            return ParsedTransportResult(
                outcome="uncertain",
                error_code="contradictory_delivery_result",
                detail=(err_text or f"delivery={delivery_tag or 'landed'}")[:180],
            )
        if (
            doc.get("skipped") is True
            and not err_text
            and rc == 0
            and delivery_tag in {"", "none"}
            and not has_mid_marker
        ):
            reason = redact_secrets(str(doc.get("reason") or doc.get("note") or "hermes_send_skipped").strip())
            return ParsedTransportResult(
                outcome="refused",
                error_code="hermes_send_skipped",
                detail=reason[:180],
            )
        # Proven NOT sent ONLY when Hermes explicitly stamped delivery='none' without landed markers.
        if delivery_tag == "none" and not has_mid_marker:
            return ParsedTransportResult(
                outcome="failed",
                error_code="proven_not_sent",
                detail=(err_text or f"delivery_none_rc_{rc}")[:180],
            )
        if rc == 2 and not str(stdout or "").strip():
            return ParsedTransportResult(
                outcome="failed",
                error_code="cli_usage_error",
                detail=(err_text or clean_stderr_line)[:180],
            )
        return ParsedTransportResult(
            outcome="uncertain",
            error_code="unconfirmed_error_rc",
            detail=(err_text or f"send_error_rc_{rc}")[:180],
        )

    if doc.get("skipped") is True:
        return ParsedTransportResult(
            outcome="uncertain",
            error_code="contradictory_skipped_and_success",
            detail=redact_secrets(str(doc.get("reason") or doc.get("note") or ""))[:180],
        )

    if delivery_tag not in {"", "delivered"}:
        return ParsedTransportResult(
            outcome="uncertain",
            error_code=f"unexpected_delivery_tag_{delivery_tag}",
            detail=clean_fallback_line,
        )

    if rc != 0:
        return ParsedTransportResult(
            outcome="uncertain",
            error_code=f"nonzero_exit_with_success_{rc}",
            detail=clean_fallback_line,
        )

    clean_mid, mid_err = validate_transport_message_id(raw_mid)
    if clean_mid is None:
        return ParsedTransportResult(
            outcome="uncertain",
            error_code=mid_err or "invalid_message_id",
            detail="hermes send reported success with missing or invalid message_id",
        )
    return ParsedTransportResult(
        outcome="sent",
        message_id=clean_mid,
        detail=redact_secrets(str(doc.get("note") or ""))[:180],
    )


class DeliveryTransport(Protocol):
    """Transport interface decoupling delivery logic from real Hermes CLI / mock tests."""

    def send(
        self,
        *,
        target: str,
        message: str,
        channel: str,
        idempotency_key: str,
        timeout_seconds: int = 120,
    ) -> ParsedTransportResult: ...


class HermesCliTransport:
    """Real Hermes CLI transport (`hermes send --to <target> --json --file -`), disabled by default."""

    def __init__(
        self,
        *,
        live_delivery_enabled: bool = False,
        path_env: Optional[str] = None,
        trusted_venv_scripts: Optional[Sequence[Path]] = None,
        timeout_seconds: int = 120,
    ) -> None:
        self.live_delivery_enabled = bool(live_delivery_enabled)
        self.path_env = path_env
        self.trusted_venv_scripts = list(trusted_venv_scripts) if trusted_venv_scripts is not None else None
        self.timeout_seconds = max(5, int(timeout_seconds))

    def send(
        self,
        *,
        target: str,
        message: str,
        channel: str,
        idempotency_key: str,
        timeout_seconds: Optional[int] = None,
    ) -> ParsedTransportResult:
        _ = (channel, idempotency_key)
        if not self.live_delivery_enabled:
            return ParsedTransportResult(
                outcome="failed",
                error_code="live_delivery_disabled",
                detail="Real delivery is disabled by default",
            )
        if not target or not message or contains_secret(target) or contains_secret(message):
            return ParsedTransportResult(
                outcome="failed",
                error_code="invalid_or_secret_payload",
                detail="Target or message failed pre-spawn validation",
            )
        exe, exe_err = resolve_hermes_executable(
            path_env=self.path_env,
            trusted_venv_scripts=self.trusted_venv_scripts,
        )
        if exe is None:
            return ParsedTransportResult(
                outcome="failed",
                error_code=exe_err,
                detail="Could not locate a trusted hermes executable",
            )
        eff_timeout = self.timeout_seconds if timeout_seconds is None else max(5, int(timeout_seconds))
        argv = [str(exe), "send", "--to", target, "--json", "--file", "-"]
        try:
            proc = subprocess.run(
                argv,
                input=message,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=eff_timeout,
                shell=False,
            )
        except subprocess.TimeoutExpired:
            return ParsedTransportResult(
                outcome="uncertain",
                error_code="timeout",
                detail=f"hermes send timed out after {eff_timeout}s",
            )
        except OSError as exc:
            return ParsedTransportResult(
                outcome="failed",
                error_code="spawn_os_error",
                detail=redact_secrets(f"{type(exc).__name__}: {exc}")[:180],
            )
        return parse_hermes_send_result(proc.returncode, proc.stdout or "", proc.stderr or "")


@dataclass(frozen=True)
class PreSendCheckResult:
    """Result of the 10-point live Pre-send Verification Barrier."""

    ok: bool
    reason: str
    needs_reconciliation: bool
    verified_target: str = ""
    followup: Optional[Dict[str, Any]] = None
    gate_decision: Optional[GateDecision] = None


class PreSendVerifier:
    """10-point live verification barrier right before any delivery attempt."""

    def __init__(
        self,
        store: BridgeStore,
        astakos_client: AstakosReadOnlyClient,
        gate: SendGate,
        recipient_authorizer: RecipientAuthorizer,
    ) -> None:
        self.store = store
        self.astakos_client = astakos_client
        self.gate = gate
        self.recipient_authorizer = recipient_authorizer

    def verify(
        self,
        followup_id: str,
        *,
        ctx: BridgeAccessContext,
        worker_id: Optional[str] = None,
        expected_lease_generation: Optional[int] = None,
        expected_state_version: Optional[int] = None,
        expected_attempt_id: Optional[str] = None,
        expected_idempotency_key: Optional[str] = None,
        expected_bound_fact_id: Optional[str] = None,
        expected_bound_revision: Optional[int] = None,
        expected_target_channel: Optional[str] = None,
        expected_target_recipient: Optional[str] = None,
        target_override: Optional[str] = None,
        require_lease: bool = True,
        now: Optional[datetime] = None,
    ) -> PreSendCheckResult:
        now_dt = _norm_utc_dt(now)
        now_iso = now_dt.isoformat()

        fu = self.store.get_followup(followup_id, ctx=ctx)
        if fu is None:
            return PreSendCheckResult(ok=False, reason="not_found_or_unauthorized", needs_reconciliation=False)

        deliv_ch = str(fu.get("delivery_channel") or "")
        auth_ok, auth_err = can_access_followup(ctx, fu, channel=deliv_ch)
        if not auth_ok:
            return PreSendCheckResult(ok=False, reason=auth_err, needs_reconciliation=False, followup=fu)

        status = str(fu.get("status") or "")
        if status != "active":
            return PreSendCheckResult(ok=False, reason=f"followup_not_active:{status}", needs_reconciliation=False, followup=fu)
        if int(fu.get("sends_count") or 0) >= int(fu.get("max_sends") or 0):
            return PreSendCheckResult(ok=False, reason="max_sends_reached", needs_reconciliation=False, followup=fu)
        if str(fu.get("next_eval_at_utc") or "") > now_iso:
            return PreSendCheckResult(ok=False, reason="not_due", needs_reconciliation=False, followup=fu)
        if fu.get("last_sent_at_utc") and str(fu["last_sent_at_utc"]) >= str(fu["next_eval_at_utc"]):
            return PreSendCheckResult(ok=False, reason="already_sent_in_current_eval_window", needs_reconciliation=False, followup=fu)

        # Lease / generation / state_version check when executing live delivery
        if require_lease:
            clean_w = str(worker_id or "").strip()
            if not clean_w or str(fu.get("lease_owner") or "") != clean_w:
                return PreSendCheckResult(ok=False, reason="lease_not_held", needs_reconciliation=False, followup=fu)
            if not fu.get("lease_until_utc") or str(fu["lease_until_utc"]) <= now_iso:
                return PreSendCheckResult(ok=False, reason="lease_expired", needs_reconciliation=False, followup=fu)
            cur_gen = int(fu.get("lease_generation") or 0)
            if expected_lease_generation is not None and cur_gen != expected_lease_generation:
                return PreSendCheckResult(ok=False, reason="stale_lease_generation", needs_reconciliation=False, followup=fu)
            cur_sv = int(fu.get("state_version") or 1)
            if expected_state_version is not None and cur_sv != expected_state_version:
                return PreSendCheckResult(ok=False, reason="state_version_changed", needs_reconciliation=False, followup=fu)

        if self.store.has_pending_restore_divergence(followup_id, ctx=ctx):
            return PreSendCheckResult(ok=False, reason="pending_restore_divergence", needs_reconciliation=True, followup=fu)

        if self.store.has_uncertain_delivery_attempt(followup_id, ctx=ctx):
            return PreSendCheckResult(ok=False, reason="uncertain_delivery_exists", needs_reconciliation=False, followup=fu)

        claimed_attempts = self.store.get_claimed_delivery_attempts(followup_id, ctx=ctx, channel=deliv_ch)
        matched_attempt: Optional[Dict[str, Any]] = None
        if expected_attempt_id is None:
            if claimed_attempts:
                return PreSendCheckResult(
                    ok=False,
                    reason="delivery_attempt_in_flight",
                    needs_reconciliation=False,
                    followup=fu,
                )
        else:
            clean_w = str(worker_id or "").strip()
            if not require_lease or not clean_w:
                return PreSendCheckResult(
                    ok=False,
                    reason="attempt_worker_required",
                    needs_reconciliation=False,
                    followup=fu,
                )
            if not claimed_attempts:
                return PreSendCheckResult(
                    ok=False,
                    reason="claimed_attempt_missing",
                    needs_reconciliation=False,
                    followup=fu,
                )
            if len(claimed_attempts) > 1:
                return PreSendCheckResult(
                    ok=False,
                    reason="multiple_claimed_attempts",
                    needs_reconciliation=False,
                    followup=fu,
                )
            att = claimed_attempts[0]
            if str(att.get("attempt_id") or "") != expected_attempt_id:
                return PreSendCheckResult(
                    ok=False,
                    reason="claimed_attempt_mismatch",
                    needs_reconciliation=False,
                    followup=fu,
                )
            if str(att.get("worker_id") or "").strip() != clean_w:
                return PreSendCheckResult(
                    ok=False,
                    reason="claimed_attempt_worker_mismatch",
                    needs_reconciliation=False,
                    followup=fu,
                )
            att_gen = int(att.get("lease_generation") or 0)
            if att_gen != int(fu.get("lease_generation") or 0) or (
                expected_lease_generation is not None and att_gen != expected_lease_generation
            ):
                return PreSendCheckResult(
                    ok=False,
                    reason="claimed_attempt_lease_mismatch",
                    needs_reconciliation=False,
                    followup=fu,
                )
            if str(att.get("bound_fact_id") or "") != str(fu.get("bound_fact_id") or "") or (
                expected_bound_fact_id is not None and str(att.get("bound_fact_id") or "") != expected_bound_fact_id
            ):
                return PreSendCheckResult(
                    ok=False,
                    reason="claimed_attempt_fact_mismatch",
                    needs_reconciliation=False,
                    followup=fu,
                )
            if int(att.get("bound_revision") or 0) != int(fu.get("bound_revision") or 0) or (
                expected_bound_revision is not None and int(att.get("bound_revision") or 0) != expected_bound_revision
            ):
                return PreSendCheckResult(
                    ok=False,
                    reason="claimed_attempt_revision_mismatch",
                    needs_reconciliation=False,
                    followup=fu,
                )
            if str(att.get("target_channel") or "") != deliv_ch or (
                expected_target_channel is not None and str(att.get("target_channel") or "") != expected_target_channel
            ):
                return PreSendCheckResult(
                    ok=False,
                    reason="claimed_attempt_channel_mismatch",
                    needs_reconciliation=False,
                    followup=fu,
                )
            if expected_idempotency_key is not None and str(att.get("idempotency_key") or "") != expected_idempotency_key:
                return PreSendCheckResult(
                    ok=False,
                    reason="claimed_attempt_idempotency_mismatch",
                    needs_reconciliation=False,
                    followup=fu,
                )
            matched_attempt = att

        rec_ok, rec_err, verified_target = self.recipient_authorizer.authorize(
            ctx,
            fu,
            target_override=target_override,
        )
        if not rec_ok:
            return PreSendCheckResult(ok=False, reason=rec_err, needs_reconciliation=False, followup=fu)
        if matched_attempt is not None:
            att_recip = str(matched_attempt.get("target_recipient") or "")
            if att_recip != verified_target or (
                expected_target_recipient is not None
                and (verified_target != expected_target_recipient or att_recip != expected_target_recipient)
            ):
                return PreSendCheckResult(
                    ok=False,
                    reason="claimed_attempt_recipient_mismatch",
                    needs_reconciliation=False,
                    followup=fu,
                )

        # Live Astakos fact verification (revision, content hash, structured hash, lineage/metadata)
        bound_fact_id = str(fu["bound_fact_id"])
        try:
            snap = self.astakos_client.get_fact_lineage_snapshot(
                bound_fact_id,
                ctx,
                delivery_channel=deliv_ch,
            )
        except AstakosReadOnlyError as exc:
            return PreSendCheckResult(ok=False, reason=f"astakos_read_error:{exc}", needs_reconciliation=True, followup=fu)

        if snap is None:
            return PreSendCheckResult(ok=False, reason="fact_missing_or_unauthorized", needs_reconciliation=True, followup=fu)

        snap_status = str(snap.get("status") or "")
        if snap_status != "active":
            return PreSendCheckResult(ok=False, reason=f"fact_not_active:{snap_status}", needs_reconciliation=True, followup=fu)

        bind_ok, bind_err = can_bind_fact(ctx, snap, delivery_channel=deliv_ch)
        if not bind_ok:
            return PreSendCheckResult(ok=False, reason=f"fact_binding_denied:{bind_err}", needs_reconciliation=True, followup=fu)

        if str(snap.get("id") or "") != bound_fact_id:
            return PreSendCheckResult(ok=False, reason="fact_id_mismatch", needs_reconciliation=True, followup=fu)
        if int(snap.get("revision") or 0) != int(fu["bound_revision"]):
            return PreSendCheckResult(ok=False, reason="fact_revision_changed", needs_reconciliation=True, followup=fu)
        if str(snap.get("content_sha256") or "") != str(fu["bound_content_sha256"]):
            return PreSendCheckResult(ok=False, reason="fact_content_changed", needs_reconciliation=True, followup=fu)
        if str(snap.get("structured_sha256") or "") != str(fu.get("bound_structured_sha256") or ""):
            return PreSendCheckResult(ok=False, reason="fact_structured_value_changed", needs_reconciliation=True, followup=fu)

        snap_vis = normalize_visibility(snap.get("visibility"), snap.get("scope"))
        snap_app_ch, _ = _norm_fact_channel(snap.get("applicable_channel"))
        if (
            str(snap.get("slot_key") or "").strip() != str(fu.get("bound_slot_key") or "")
            or str(snap.get("entity") or "").strip() != str(fu.get("bound_entity") or "")
            or str(snap.get("attribute") or "").strip() != str(fu.get("bound_attribute") or "")
            or snap_vis != str(fu.get("visibility") or "")
            or snap_app_ch != fu.get("applicable_channel")
        ):
            return PreSendCheckResult(ok=False, reason="fact_metadata_changed", needs_reconciliation=True, followup=fu)

        # A current, explicitly agent-owned (or uncertain) source cannot
        # generate an owner-facing check-in, even for an existing enrollment.
        if source_notification_suppressed(snap.get("structured_value")):
            return PreSendCheckResult(ok=False, reason="source_notification_suppressed",
                                      needs_reconciliation=True, followup=fu)
        if not owner_checkin_allowed(snap.get("structured_value")):
            return PreSendCheckResult(ok=False, reason="not_owner_responsibility",
                                      needs_reconciliation=True, followup=fu)

        # Live temporal checks on Astakos fact + follow-up deadline
        vf_dt = _parse_utc_dt(snap.get("valid_from"))
        if vf_dt is not None and vf_dt > now_dt:
            return PreSendCheckResult(ok=False, reason="fact_not_yet_valid", needs_reconciliation=True, followup=fu)
        vu_dt = _parse_utc_dt(snap.get("valid_until"))
        if vu_dt is not None and vu_dt <= now_dt:
            return PreSendCheckResult(ok=False, reason="fact_valid_until_passed", needs_reconciliation=True, followup=fu)

        cond = fu.get("condition") if isinstance(fu.get("condition"), Mapping) else {}
        send_on_deadline = (
            str(fu.get("trigger_kind") or "") == "deadline_no_reply"
            and bool(cond.get("send_on_deadline_passed"))
        )
        dl_dt = _parse_utc_dt(fu.get("deadline_utc"))
        if dl_dt is not None and dl_dt <= now_dt and not send_on_deadline:
            return PreSendCheckResult(ok=False, reason="followup_deadline_passed", needs_reconciliation=True, followup=fu)

        if event_policy_expired(cond, now_dt):
            return PreSendCheckResult(
                ok=False,
                reason="event_policy_boundary_passed",
                needs_reconciliation=True,
                followup=fu,
            )

        if event_delivery_expired(cond, now_dt):
            return PreSendCheckResult(
                ok=False,
                reason="event_delivery_boundary_passed",
                needs_reconciliation=True,
                followup=fu,
            )

        # Live dependency verification
        dep_fid = str(fu.get("dependency_followup_id") or "").strip() or None
        if dep_fid is not None:
            dep_fu = self.store.get_followup(dep_fid, ctx=ctx)
            if dep_fu is None or str(dep_fu.get("status") or "") != "completed":
                return PreSendCheckResult(ok=False, reason="dependency_followup_not_completed", needs_reconciliation=True, followup=fu)

        dep_fact_id = str(fu.get("dependency_fact_id") or "").strip() or None
        if dep_fact_id is not None:
            try:
                dep_snap = self.astakos_client.get_fact_lineage_snapshot(
                    dep_fact_id,
                    ctx,
                    delivery_channel=deliv_ch,
                )
            except AstakosReadOnlyError as exc:
                return PreSendCheckResult(ok=False, reason=f"astakos_dep_read_error:{exc}", needs_reconciliation=True, followup=fu)
            if dep_snap is None or str(dep_snap.get("status") or "") != "active":
                return PreSendCheckResult(ok=False, reason="dependency_fact_not_active", needs_reconciliation=True, followup=fu)
            dep_rule = cond.get("dependency") if isinstance(cond.get("dependency"), Mapping) else None
            if dep_rule is not None:
                dep_eval = evaluate_dependency_rule(dep_rule, dep_snap.get("structured_value"))
                if not dep_eval.get("satisfied"):
                    return PreSendCheckResult(ok=False, reason="dependency_condition_not_satisfied", needs_reconciliation=True, followup=fu)

        # Final SendGate check immediately prior to dispatch (exempt only this exact verified claimed reservation)
        auth_att = (
            (
                str(matched_attempt["attempt_id"]),
                followup_id,
                str(worker_id or "").strip(),
                int(fu.get("lease_generation") or 0),
            )
            if matched_attempt is not None
            else None
        )
        gate_dec = self.gate.evaluate_followup(fu, ctx=ctx, now=now_dt, authorized_attempt=auth_att)
        if not gate_dec.eligible:
            return PreSendCheckResult(
                ok=False,
                reason=f"send_gate:{gate_dec.decision}:{gate_dec.reason}",
                needs_reconciliation=False,
                followup=fu,
                gate_decision=gate_dec,
            )

        return PreSendCheckResult(
            ok=True,
            reason="verified",
            needs_reconciliation=False,
            verified_target=verified_target,
            followup={**fu, **verified_notification_details(fu, snap, timezone_name=self.gate.policy.timezone)},
            gate_decision=gate_dec,
        )


@dataclass(frozen=True)
class ShadowRunReport:
    """Zero-side-effect preview of what the Bridge would send at this instant."""

    evaluated_at_utc: str
    open_followups_count: int
    due_followup_ids: Tuple[str, ...]
    would_send_followup_ids: Tuple[str, ...]
    held_followup_ids: Dict[str, str]
    pre_send_rejected: Dict[str, str]
    deferred_batch_overflow: Tuple[str, ...]
    delivery_channel: Optional[str]
    authorized_target: Optional[str]
    rendered_message: Optional[str]
    rendered_line_count: int
    rendered_char_count: int
    autonomous_snapshot: AutonomousSnapshot
    topic_overlaps: Dict[str, Tuple[str, ...]]
    live_delivery_executed: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "evaluated_at_utc": self.evaluated_at_utc,
            "open_followups_count": self.open_followups_count,
            "due_followup_ids": list(self.due_followup_ids),
            "would_send_followup_ids": list(self.would_send_followup_ids),
            "held_followup_ids": dict(self.held_followup_ids),
            "pre_send_rejected": dict(self.pre_send_rejected),
            "deferred_batch_overflow": list(self.deferred_batch_overflow),
            "delivery_channel": self.delivery_channel,
            "authorized_target": self.authorized_target,
            "rendered_message": self.rendered_message,
            "rendered_line_count": self.rendered_line_count,
            "rendered_char_count": self.rendered_char_count,
            "autonomous_snapshot": {
                "status": self.autonomous_snapshot.status,
                "last_send_ts": self.autonomous_snapshot.last_send_ts,
                "active_subjects": list(self.autonomous_snapshot.active_subjects),
                "error": self.autonomous_snapshot.error,
            },
            "topic_overlaps": {k: list(v) for k, v in self.topic_overlaps.items()},
            "live_delivery_executed": self.live_delivery_executed,
        }


@dataclass(frozen=True)
class DeliveryReport:
    """Audit outcome for one deliver_followup() or deliver_batch() execution."""

    status: str  # "sent" | "refused" | "failed" | "uncertain" | "aborted_pre_send" | "late_evidence_recorded" | "noop"
    reason: str
    followup_ids: Tuple[str, ...] = ()
    attempt_ids: Tuple[str, ...] = ()
    message_id: Optional[str] = None
    verified_target: str = ""
    needs_reconciliation: Tuple[str, ...] = ()
    late_evidence_ids: Tuple[int, ...] = ()
    rendered_summary: str = ""


class DeliveryRunner:
    """Leased, verified, fail-closed M3/M3.1 delivery orchestrator with mandatory shadow mode."""

    def __init__(
        self,
        store: BridgeStore,
        astakos_client: AstakosReadOnlyClient,
        gate: SendGate,
        renderer: NotificationRenderer,
        recipient_authorizer: RecipientAuthorizer,
        transport: Optional[DeliveryTransport] = None,
        *,
        live_delivery_enabled: bool = False,
        clock: Optional[Callable[[], datetime]] = None,
    ) -> None:
        self.store = store
        self.astakos_client = astakos_client
        self.gate = gate
        self.renderer = renderer
        self.recipient_authorizer = recipient_authorizer
        self.live_delivery_enabled = bool(live_delivery_enabled)
        self.clock: Callable[[], datetime] = clock or (lambda: datetime.now(timezone.utc))
        self.transport: DeliveryTransport = (
            transport
            if transport is not None
            else HermesCliTransport(live_delivery_enabled=self.live_delivery_enabled)
        )
        self.verifier = PreSendVerifier(store, astakos_client, gate, recipient_authorizer)

    def _now(self, override: Optional[Union[datetime, Callable[[], datetime]]] = None) -> datetime:
        if callable(override):
            return _norm_utc_dt(override())
        if override is not None:
            return _norm_utc_dt(override)
        return _norm_utc_dt(self.clock())

    def _effective_eval_window(
        self,
        followup_id: str,
        fu: Mapping[str, Any],
        *,
        ctx: BridgeAccessContext,
        explicit_window: Optional[str],
    ) -> str:
        if explicit_window:
            return explicit_window
        base = str(fu["next_eval_at_utc"])
        attempts = self.store.get_delivery_attempts(followup_id, ctx=ctx)
        prefix = f"{followup_id}|{fu['bound_fact_id']}|{int(fu['bound_revision'])}|{base}"
        # Count prior proven-failed attempts (only when no sent/uncertain/claimed occurred in this window)
        failed_in_window = 0
        for att in attempts:
            if (
                str(att["bound_fact_id"]) == str(fu["bound_fact_id"])
                and int(att["bound_revision"]) == int(fu["bound_revision"])
                and str(att["status"]) == "failed"
                and str(att["created_at_utc"]) >= base[:10]
            ):
                failed_in_window += 1
        _ = prefix
        return f"{base}#retry={failed_in_window}" if failed_in_window > 0 else base

    def _list_all_open_followups(self, ctx: BridgeAccessContext) -> List[Dict[str, Any]]:
        rows: List[Dict[str, Any]] = []
        after_id = ""
        while True:
            page = self.store.list_open_followups_page(ctx=ctx, after_id=after_id, limit=200)
            if not page:
                break
            rows.extend(page)
            after_id = str(page[-1]["id"])
            if len(page) < 200:
                break
        return rows

    def run_shadow(
        self,
        *,
        ctx: BridgeAccessContext,
        now: Optional[Union[datetime, Callable[[], datetime]]] = None,
        language: Optional[str] = None,
        target_override: Optional[str] = None,
        candidate_ids: Optional[frozenset[str]] = None,
    ) -> ShadowRunReport:
        """Compute complete gate, pre-send verification, target, and rendered text without side effects."""
        now_dt = self._now(now)
        now_iso = now_dt.isoformat()
        if not ctx.profile_id or not ctx.owner_user_id or _norm_channel(ctx.verified_channel) is None:
            return ShadowRunReport(
                evaluated_at_utc=now_iso,
                open_followups_count=0,
                due_followup_ids=(),
                would_send_followup_ids=(),
                held_followup_ids={},
                pre_send_rejected={},
                deferred_batch_overflow=(),
                delivery_channel=None,
                authorized_target=None,
                rendered_message=None,
                rendered_line_count=0,
                rendered_char_count=0,
                autonomous_snapshot=AutonomousSnapshot(status="absent"),
                topic_overlaps={},
                live_delivery_executed=False,
            )

        open_rows = self._list_all_open_followups(ctx)
        if candidate_ids is not None:
            open_rows = [row for row in open_rows if row["id"] in candidate_ids]
        batch_dec: BatchGateDecision = self.gate.evaluate_batch(
            open_rows, ctx=ctx, now=now_dt, autonomous_diagnostics=True,
        )
        by_id = {str(r["id"]): r for r in open_rows}

        due_ids: List[str] = []
        held_reasons: Dict[str, str] = {}
        for fid, dec in batch_dec.decisions.items():
            row = by_id[fid]
            is_due_status = str(row.get("next_eval_at_utc") or "") <= now_iso and dec.decision not in {
                "terminal",
                "unauthorized",
            }
            if is_due_status and not (row.get("last_sent_at_utc") and str(row["last_sent_at_utc"]) >= str(row["next_eval_at_utc"])):
                if dec.decision != "not_due":
                    due_ids.append(fid)
            if not dec.eligible:
                held_reasons[fid] = f"{dec.decision}:{dec.reason}"

        verified_items: List[Dict[str, Any]] = []
        pre_send_rejected: Dict[str, str] = {}
        verified_target: Optional[str] = None
        deliv_ch: Optional[str] = None

        for fid in batch_dec.eligible_ids:
            chk = self.verifier.verify(
                fid,
                ctx=ctx,
                require_lease=False,
                target_override=target_override,
                now=now_dt,
            )
            if chk.ok and chk.followup is not None:
                verified_items.append(chk.followup)
                verified_target = chk.verified_target
                deliv_ch = str(chk.followup["delivery_channel"])
            else:
                pre_send_rejected[fid] = chk.reason
                held_reasons[fid] = f"pre_send_rejected:{chk.reason}"

        rendered: Optional[RenderedNotification] = None
        final_ids: List[str] = []
        render_deferred: Tuple[str, ...] = ()
        if verified_items:
            try:
                rendered, render_deferred = self.renderer.render_bounded(
                    verified_items,
                    language=language,
                    max_lines=self.gate.policy.max_message_lines,
                    max_chars=self.gate.policy.max_message_chars,
                )
                if rendered is not None:
                    final_ids = list(rendered.followup_ids)
                for dfid in render_deferred:
                    held_reasons[dfid] = "render_deferred:message_budget"
            except ValueError as exc:
                for it in verified_items:
                    pre_send_rejected[str(it["id"])] = str(exc)
                    held_reasons[str(it["id"])] = f"render_rejected:{exc}"

        all_deferred = (*batch_dec.deferred_batch_overflow, *render_deferred)
        return ShadowRunReport(
            evaluated_at_utc=now_iso,
            open_followups_count=len(open_rows),
            due_followup_ids=tuple(due_ids),
            would_send_followup_ids=tuple(final_ids),
            held_followup_ids=held_reasons,
            pre_send_rejected=pre_send_rejected,
            deferred_batch_overflow=all_deferred,
            delivery_channel=deliv_ch if final_ids else None,
            authorized_target=verified_target if final_ids else None,
            rendered_message=rendered.text if rendered else None,
            rendered_line_count=rendered.line_count if rendered else 0,
            rendered_char_count=rendered.char_count if rendered else 0,
            autonomous_snapshot=batch_dec.autonomous_snapshot,
            topic_overlaps=batch_dec.topic_overlaps,
            live_delivery_executed=False,
        )

    def _finalize_or_record_late(
        self,
        *,
        attempt_id: str,
        followup_id: str,
        ctx: BridgeAccessContext,
        worker_id: str,
        lease_generation: int,
        parsed: ParsedTransportResult,
        target: str,
        summary: str,
        now_dt: datetime,
        batch_position: Optional[Tuple[int, int]] = None,
        message_sha256: Optional[str] = None,
    ) -> Tuple[str, Optional[int], str]:
        """Try finalizing attempt; if fenced/expired/terminal, require verified recorded evidence."""
        clean_err = redact_secrets(parsed.error_code) if parsed.error_code else None
        clean_detail = redact_secrets(parsed.detail)
        fin = self.store.finalize_delivery_attempt(
            attempt_id,
            status=parsed.outcome,
            ctx=ctx,
            worker_id=worker_id,
            lease_generation=lease_generation,
            message_id=parsed.message_id,
            error_code=clean_err,
            summary=summary,
            now=now_dt,
            batch_position=batch_position,
            message_sha256=message_sha256,
        )
        if fin.get("status") == "finalized":
            return "finalized", None, str(fin.get("followup_status") or "")

        rej_reason = str(fin.get("reason") or "finalize_rejected")
        ev_kind = (
            "late_confirmed_receipt"
            if parsed.outcome == "sent"
            else ("late_timeout_report" if "timeout" in (clean_err or "").lower() else "late_error_report")
        )
        try:
            ev = self.store.record_late_delivery_evidence(
                attempt_id,
                ctx=ctx,
                worker_id=worker_id,
                lease_generation=lease_generation,
                evidence_kind=ev_kind,
                message_id=parsed.message_id if ev_kind == "late_confirmed_receipt" else None,
                error_code=clean_err or rej_reason,
                target_recipient=target,
                raw_outcome=f"{parsed.outcome}:{clean_detail}"[:200],
                observed_at=now_dt,
                now=now_dt,
            )
        except Exception as exc:
            _ = followup_id
            return "late_failed", None, f"late_evidence_error:{type(exc).__name__}"

        ev_status = str(ev.get("status") or "") if isinstance(ev, dict) else ""
        ev_id = ev.get("evidence_id") if isinstance(ev, dict) else None
        if ev_status in {"recorded", "already_recorded"} and type(ev_id) is int and ev_id > 0:
            return "late", ev_id, rej_reason
        fail_reason = str(ev.get("reason") or "late_evidence_rejected") if isinstance(ev, dict) else "late_evidence_rejected"
        return "late_failed", None, fail_reason

    def _release_leased_records(
        self,
        records: Sequence[Mapping[str, Any]],
        *,
        ctx: BridgeAccessContext,
        worker_id: str,
        now_dt: datetime,
    ) -> None:
        for rec in records:
            try:
                self.store.release_lease(
                    str(rec["followup_id"]),
                    ctx=ctx,
                    worker_id=worker_id,
                    lease_generation=int(rec["lease_generation"]),
                    now=now_dt,
                )
            except Exception:
                pass

    def _verify_rendered_payload_integrity(
        self,
        rendered: RenderedNotification,
        verified_items: Sequence[Mapping[str, Any]],
    ) -> Tuple[bool, str]:
        if tuple(str(it["id"]) for it in verified_items) != rendered.followup_ids:
            return False, "batch_membership_mismatch"
        if contains_secret(rendered.text):
            return False, "secret_detected"
        non_empty = [ln for ln in rendered.text.splitlines() if ln.strip()]
        if len(non_empty) > self.gate.policy.max_message_lines:
            return False, "render_line_budget_exceeded"
        if len(rendered.text) > self.gate.policy.max_message_chars:
            return False, "render_char_budget_exceeded"
        return True, ""

    def _abort_claimed_attempts_pre_dispatch(
        self,
        claimed_records: Sequence[Mapping[str, Any]],
        *,
        ctx: BridgeAccessContext,
        worker_id: str,
        error_code: str,
        now_dt: datetime,
    ) -> None:
        clean_err = redact_secrets(f"pre_dispatch_aborted:{error_code}")[:120]
        for rec in claimed_records:
            try:
                self.store.abort_pre_dispatch_attempt(
                    str(rec["attempt_id"]),
                    ctx=ctx,
                    worker_id=worker_id,
                    lease_generation=int(rec["lease_generation"]),
                    error_code=clean_err,
                    now=now_dt,
                )
            except Exception:
                pass

    def _verify_ready_for_dispatch(
        self,
        claimed_records: Sequence[Mapping[str, Any]],
        *,
        rendered: RenderedNotification,
        ctx: BridgeAccessContext,
        worker_id: str,
        reservation_token: str,
        reservation_gen: int,
        expected_delivery_channel: str,
        expected_target: str,
        target_override: Optional[str],
        now_dt: datetime,
    ) -> Tuple[bool, str, Tuple[str, ...]]:
        """Final post-claim verification barrier immediately before transport invocation.

        Note on distributed boundary: SQLite WAL verification reads and the external
        transport RPC (``hermes send``) cannot participate in a single atomic transaction,
        so a narrow unavoidable race window remains between this final read and the RPC.
        """
        if not claimed_records:
            return False, "claimed_attempts_empty", ()

        claimed_fids = tuple(str(r["followup_id"]) for r in claimed_records)
        if len(set(claimed_fids)) != len(claimed_fids) or claimed_fids != rendered.followup_ids:
            return False, "claimed_attempts_payload_mismatch", ()

        attempt_ids = tuple(str(r.get("attempt_id") or "").strip() for r in claimed_records)
        if any(not aid for aid in attempt_ids) or len(set(attempt_ids)) != len(attempt_ids):
            return False, "invalid_or_duplicate_attempt_ids", ()

        dispatch_verified_items: List[Dict[str, Any]] = []
        for rec in claimed_records:
            fid = str(rec["followup_id"])
            fu_prev = rec["followup"]
            chk = self.verifier.verify(
                fid,
                ctx=ctx,
                worker_id=worker_id,
                expected_lease_generation=int(rec["lease_generation"]),
                expected_state_version=rec.get("state_version"),
                expected_attempt_id=str(rec["attempt_id"]),
                expected_idempotency_key=str(rec["idempotency_key"]),
                expected_bound_fact_id=str(fu_prev["bound_fact_id"]),
                expected_bound_revision=int(fu_prev["bound_revision"]),
                expected_target_channel=expected_delivery_channel,
                expected_target_recipient=expected_target,
                target_override=target_override,
                require_lease=True,
                now=now_dt,
            )
            if not chk.ok or chk.followup is None:
                reason = chk.reason if len(claimed_records) == 1 else f"{fid}:{chk.reason}"
                return False, reason, ((fid,) if chk.needs_reconciliation else ())
            if chk.verified_target != expected_target:
                return False, "claimed_attempt_recipient_mismatch", ()
            if str(chk.followup.get("delivery_channel") or "") != expected_delivery_channel:
                return False, "claimed_attempt_channel_mismatch", ()
            dispatch_verified_items.append(chk.followup)

        res_row = self.store.get_owner_delivery_reservation(
            profile_id=ctx.profile_id,
            owner_user_id=ctx.owner_user_id,
        )
        if res_row is None:
            return False, "owner_reservation_missing", ()
        if (
            str(res_row.get("worker_id") or "") != str(worker_id or "").strip()
            or str(res_row.get("reservation_token") or "") != reservation_token
            or int(res_row.get("reservation_gen") or 0) != reservation_gen
        ):
            return False, "stale_owner_reservation", ()
        if str(res_row.get("status") or "") != "dispatched":
            return False, f"invalid_owner_reservation_status:{res_row.get('status')}", ()
        if not res_row.get("lease_until_utc") or str(res_row["lease_until_utc"]) <= now_dt.isoformat():
            return False, "owner_reservation_expired", ()
        if str(res_row.get("delivery_channel") or "") != expected_delivery_channel:
            return False, "owner_reservation_channel_mismatch", ()
        try:
            res_fids = json.loads(str(res_row.get("followup_ids_json") or "[]"))
        except ValueError:
            res_fids = []
        if res_fids != list(claimed_fids):
            return False, "owner_reservation_followups_mismatch", ()

        ok_pay, pay_err = self._verify_rendered_payload_integrity(rendered, dispatch_verified_items)
        if not ok_pay:
            return False, pay_err, ()

        return True, "dispatch_verified", ()

    def deliver_followup(
        self,
        followup_id: str,
        *,
        ctx: BridgeAccessContext,
        worker_id: str,
        eval_window: Optional[str] = None,
        target_override: Optional[str] = None,
        language: Optional[str] = None,
        lease_seconds: int = 120,
        now: Optional[Union[datetime, Callable[[], datetime]]] = None,
    ) -> DeliveryReport:
        """Deliver one follow-up with owner reservation, bounded render, final barrier, and fenced receipt."""
        if not self.live_delivery_enabled:
            return DeliveryReport(
                status="refused",
                reason="live_delivery_disabled",
                followup_ids=(followup_id,),
            )

        t_start = self._now(now)
        self.store.reclaim_expired_leases(now=t_start)

        cooldown_s = int(self.gate.policy.cooldown_minutes) * 60
        owner_res = self.store.acquire_owner_delivery_reservation(
            ctx=ctx,
            worker_id=worker_id,
            delivery_channel=ctx.verified_channel or "",
            followup_ids=(followup_id,),
            lease_seconds=lease_seconds,
            cooldown_seconds=cooldown_s,
            now=t_start,
        )
        if owner_res.get("status") != "reserved":
            return DeliveryReport(
                status="refused",
                reason=str(owner_res.get("reason") or "owner_delivery_busy"),
                followup_ids=(followup_id,),
            )

        res_token = str(owner_res["reservation_token"])
        res_gen = int(owner_res["reservation_gen"])

        def _finish_owner(outcome: str, at_dt: datetime) -> None:
            self.store.finish_owner_delivery_reservation(
                ctx=ctx,
                worker_id=worker_id,
                reservation_token=res_token,
                reservation_gen=res_gen,
                outcome=outcome,
                now=at_dt,
            )

        claim = self.store.claim_due_followup(
            followup_id,
            ctx=ctx,
            worker_id=worker_id,
            lease_seconds=lease_seconds,
            now=t_start,
        )
        if claim.get("status") != "claimed":
            _finish_owner("released", self._now(now))
            return DeliveryReport(
                status="refused",
                reason=str(claim.get("reason") or "not_claimed"),
                followup_ids=(followup_id,),
            )

        lease_gen = int(claim["lease_generation"])
        fu_after_claim = self.store.get_followup(followup_id, ctx=ctx)
        state_ver = int(fu_after_claim.get("state_version") or 1) if fu_after_claim else None

        # Step 1: Initial verify before render
        chk1 = self.verifier.verify(
            followup_id,
            ctx=ctx,
            worker_id=worker_id,
            expected_lease_generation=lease_gen,
            expected_state_version=state_ver,
            target_override=target_override,
            require_lease=True,
            now=self._now(now),
        )
        if not chk1.ok or chk1.followup is None:
            t_abort = self._now(now)
            self.store.release_lease(
                followup_id,
                ctx=ctx,
                worker_id=worker_id,
                lease_generation=lease_gen,
                now=t_abort,
            )
            _finish_owner("failed", t_abort)
            return DeliveryReport(
                status="aborted_pre_send",
                reason=chk1.reason,
                followup_ids=(followup_id,),
                needs_reconciliation=((followup_id,) if chk1.needs_reconciliation else ()),
            )

        # Step 2: Bounded rendering (never truncates silently)
        try:
            rendered, deferred = self.renderer.render_bounded(
                [chk1.followup],
                language=language,
                max_lines=self.gate.policy.max_message_lines,
                max_chars=self.gate.policy.max_message_chars,
            )
        except ValueError as exc:
            t_abort = self._now(now)
            self.store.release_lease(
                followup_id,
                ctx=ctx,
                worker_id=worker_id,
                lease_generation=lease_gen,
                now=t_abort,
            )
            _finish_owner("failed", t_abort)
            return DeliveryReport(
                status="aborted_pre_send",
                reason=f"render_rejected:{exc}",
                followup_ids=(followup_id,),
            )

        if rendered is None or deferred or rendered.followup_ids != (followup_id,):
            t_abort = self._now(now)
            self.store.release_lease(
                followup_id,
                ctx=ctx,
                worker_id=worker_id,
                lease_generation=lease_gen,
                now=t_abort,
            )
            _finish_owner("failed", t_abort)
            return DeliveryReport(
                status="aborted_pre_send",
                reason="render_budget_exceeded",
                followup_ids=(followup_id,),
            )

        # Step 3: Final Pre-Send Verification Barrier right before attempt claim & transport
        t_final = self._now(now)
        chk_final = self.verifier.verify(
            followup_id,
            ctx=ctx,
            worker_id=worker_id,
            expected_lease_generation=lease_gen,
            expected_state_version=state_ver,
            target_override=target_override,
            require_lease=True,
            now=t_final,
        )
        if not chk_final.ok or chk_final.followup is None:
            self.store.release_lease(
                followup_id,
                ctx=ctx,
                worker_id=worker_id,
                lease_generation=lease_gen,
                now=t_final,
            )
            _finish_owner("failed", t_final)
            return DeliveryReport(
                status="aborted_pre_send",
                reason=chk_final.reason,
                followup_ids=(followup_id,),
                needs_reconciliation=((followup_id,) if chk_final.needs_reconciliation else ()),
            )

        ok_pay, pay_err = self._verify_rendered_payload_integrity(rendered, [chk_final.followup])
        if not ok_pay:
            self.store.release_lease(
                followup_id,
                ctx=ctx,
                worker_id=worker_id,
                lease_generation=lease_gen,
                now=t_final,
            )
            _finish_owner("failed", t_final)
            return DeliveryReport(
                status="aborted_pre_send",
                reason=pay_err,
                followup_ids=(followup_id,),
            )

        fu = chk_final.followup
        target = chk_final.verified_target
        deliv_ch = str(fu["delivery_channel"])

        eff_window = self._effective_eval_window(
            followup_id,
            fu,
            ctx=ctx,
            explicit_window=eval_window,
        )
        idem_key = compute_delivery_idempotency_key(
            followup_id,
            str(fu["bound_fact_id"]),
            int(fu["bound_revision"]),
            eff_window,
        )
        att_res = self.store.claim_delivery_attempt(
            followup_id,
            ctx=ctx,
            worker_id=worker_id,
            idempotency_key=idem_key,
            bound_fact_id=str(fu["bound_fact_id"]),
            bound_revision=int(fu["bound_revision"]),
            target_channel=deliv_ch,
            target_recipient=target,
            lease_generation=lease_gen,
            now=self._now(now),
        )
        if att_res.get("status") != "claimed":
            t_abort = self._now(now)
            self.store.release_lease(
                followup_id,
                ctx=ctx,
                worker_id=worker_id,
                lease_generation=lease_gen,
                now=t_abort,
            )
            _finish_owner("failed", t_abort)
            rej = str(att_res.get("reason") or att_res.get("status") or "attempt_not_claimed")
            return DeliveryReport(
                status="refused",
                reason=rej,
                followup_ids=(followup_id,),
            )

        attempt_id = str(att_res["attempt_id"])
        claimed_rec = {
            "followup_id": followup_id,
            "followup": fu,
            "lease_generation": lease_gen,
            "state_version": state_ver,
            "attempt_id": attempt_id,
            "idempotency_key": idem_key,
            "verified_target": target,
        }
        disp_res = self.store.mark_owner_reservation_dispatched(
            ctx=ctx,
            worker_id=worker_id,
            reservation_token=res_token,
            reservation_gen=res_gen,
            followup_ids=(followup_id,),
            delivery_channel=deliv_ch,
            now=self._now(now),
        )
        if disp_res.get("status") != "dispatched":
            t_abort = self._now(now)
            disp_err = str(disp_res.get("reason") or "pre_dispatch_reservation_expired")
            self._abort_claimed_attempts_pre_dispatch(
                [claimed_rec],
                ctx=ctx,
                worker_id=worker_id,
                error_code=disp_err,
                now_dt=t_abort,
            )
            _finish_owner("failed", t_abort)
            return DeliveryReport(
                status="aborted_pre_send",
                reason=disp_err,
                followup_ids=(followup_id,),
                attempt_ids=(attempt_id,),
            )

        t_dispatch = self._now(now)
        disp_ok, disp_reason, disp_reconcile = self._verify_ready_for_dispatch(
            [claimed_rec],
            rendered=rendered,
            ctx=ctx,
            worker_id=worker_id,
            reservation_token=res_token,
            reservation_gen=res_gen,
            expected_delivery_channel=deliv_ch,
            expected_target=target,
            target_override=target_override,
            now_dt=t_dispatch,
        )
        if not disp_ok:
            t_abort = self._now(now)
            self._abort_claimed_attempts_pre_dispatch(
                [claimed_rec],
                ctx=ctx,
                worker_id=worker_id,
                error_code=disp_reason,
                now_dt=t_abort,
            )
            _finish_owner("failed", t_abort)
            return DeliveryReport(
                status="aborted_pre_send",
                reason=disp_reason,
                followup_ids=(followup_id,),
                attempt_ids=(attempt_id,),
                needs_reconciliation=disp_reconcile,
            )

        try:
            parsed = self.transport.send(
                target=target,
                message=rendered.text,
                channel=deliv_ch,
                idempotency_key=idem_key,
            )
        except Exception as exc:
            parsed = ParsedTransportResult(
                outcome="uncertain",
                error_code="transport_exception",
                detail=redact_secrets(f"{type(exc).__name__}: {exc}")[:180],
            )

        post_now = self._now(now)
        kind, ev_id, fin_note = self._finalize_or_record_late(
            attempt_id=attempt_id,
            followup_id=followup_id,
            ctx=ctx,
            worker_id=worker_id,
            lease_generation=lease_gen,
            parsed=parsed,
            target=target,
            summary=rendered.summary,
            now_dt=post_now,
            message_sha256=rendered.message_sha256 or None,
        )
        if kind == "finalized":
            if parsed.outcome == "sent":
                _finish_owner("sent", post_now)
            elif parsed.outcome in {"failed", "refused"}:
                _finish_owner("failed", post_now)
            else:
                _finish_owner("uncertain", post_now)
            return DeliveryReport(
                status=parsed.outcome,
                reason=redact_secrets(parsed.error_code) or parsed.outcome,
                followup_ids=(followup_id,),
                attempt_ids=(attempt_id,),
                message_id=parsed.message_id,
                verified_target=target,
                rendered_summary=rendered.summary,
            )

        _finish_owner("uncertain", post_now)
        if kind == "late":
            return DeliveryReport(
                status="late_evidence_recorded",
                reason=fin_note,
                followup_ids=(followup_id,),
                attempt_ids=(attempt_id,),
                message_id=parsed.message_id,
                verified_target=target,
                late_evidence_ids=(int(ev_id),),
                rendered_summary=rendered.summary,
            )
        return DeliveryReport(
            status="late_evidence_failed",
            reason=fin_note,
            followup_ids=(followup_id,),
            attempt_ids=(attempt_id,),
            message_id=parsed.message_id,
            verified_target=target,
            rendered_summary=rendered.summary,
        )

    def deliver_batch(
        self,
        *,
        ctx: BridgeAccessContext,
        worker_id: str,
        eval_window: Optional[str] = None,
        target_override: Optional[str] = None,
        language: Optional[str] = None,
        lease_seconds: int = 120,
        now: Optional[Union[datetime, Callable[[], datetime]]] = None,
        approved_versions: Optional[Mapping[str, int]] = None,
        dispatch_allowed: Optional[Callable[[bool], bool]] = None,
    ) -> DeliveryReport:
        """Select, reserve, lease, bounded-render, final-verify, and deliver up to max_batch_size items."""
        if not self.live_delivery_enabled:
            return DeliveryReport(status="refused", reason="live_delivery_disabled")

        def authorized(*, consume: bool = False) -> bool:
            if dispatch_allowed is None:
                return approved_versions is None
            try:
                return dispatch_allowed(consume)
            except Exception:
                return False

        if not authorized():
            return DeliveryReport(status="refused", reason="review_authorization_changed")

        t_start = self._now(now)
        self.store.reclaim_expired_leases(now=t_start, defer_dispatched_reservations=approved_versions is not None)

        open_rows = self._list_all_open_followups(ctx)
        if approved_versions is not None:
            open_rows = [row for row in open_rows if row["id"] in approved_versions]
        batch_dec = self.gate.evaluate_batch(open_rows, ctx=ctx, now=t_start)
        if not batch_dec.eligible_ids:
            reason = "no_eligible_followups"
            if batch_dec.held_by_reason:
                reason = next(iter(batch_dec.held_by_reason))
            return DeliveryReport(status="noop", reason=reason)

        cooldown_s = int(self.gate.policy.cooldown_minutes) * 60
        owner_res = self.store.acquire_owner_delivery_reservation(
            ctx=ctx,
            worker_id=worker_id,
            delivery_channel=batch_dec.selected_group_key[2] if batch_dec.selected_group_key else (ctx.verified_channel or ""),
            followup_ids=batch_dec.eligible_ids,
            lease_seconds=lease_seconds,
            cooldown_seconds=cooldown_s,
            now=t_start,
        )
        if owner_res.get("status") != "reserved":
            return DeliveryReport(
                status="refused",
                reason=str(owner_res.get("reason") or "owner_delivery_busy"),
            )

        res_token = str(owner_res["reservation_token"])
        res_gen = int(owner_res["reservation_gen"])

        def _finish_owner(outcome: str, at_dt: datetime) -> None:
            self.store.finish_owner_delivery_reservation(
                ctx=ctx,
                worker_id=worker_id,
                reservation_token=res_token,
                reservation_gen=res_gen,
                outcome=outcome,
                now=at_dt,
            )

        candidate_records: List[Dict[str, Any]] = []
        needs_reconcile: List[str] = []
        aborted_reasons: List[str] = []
        verified_target = ""

        # Phase 1: Per-followup lease & initial verify (NO delivery_attempts claimed yet!)
        for fid in batch_dec.eligible_ids:
            t_step = self._now(now)
            claim = self.store.claim_due_followup(
                fid,
                ctx=ctx,
                worker_id=worker_id,
                lease_seconds=lease_seconds,
                now=t_step,
                expected_state_version=approved_versions.get(fid) if approved_versions is not None else None,
            )
            if claim.get("status") != "claimed":
                aborted_reasons.append(f"{fid}:{claim.get('reason')}")
                continue
            lease_gen = int(claim["lease_generation"])
            fu_claimed = self.store.get_followup(fid, ctx=ctx)
            state_ver = int(fu_claimed.get("state_version") or 1) if fu_claimed else None
            if approved_versions is not None:
                state_ver = approved_versions[fid] + 1

            chk = self.verifier.verify(
                fid,
                ctx=ctx,
                worker_id=worker_id,
                expected_lease_generation=lease_gen,
                expected_state_version=state_ver,
                target_override=target_override,
                require_lease=True,
                now=t_step,
            )
            if not chk.ok or chk.followup is None:
                self.store.release_lease(
                    fid,
                    ctx=ctx,
                    worker_id=worker_id,
                    lease_generation=lease_gen,
                    now=t_step,
                )
                aborted_reasons.append(f"{fid}:{chk.reason}")
                if chk.needs_reconciliation:
                    needs_reconcile.append(fid)
                continue

            if not verified_target:
                verified_target = chk.verified_target
            elif verified_target != chk.verified_target:
                self.store.release_lease(
                    fid,
                    ctx=ctx,
                    worker_id=worker_id,
                    lease_generation=lease_gen,
                    now=t_step,
                )
                aborted_reasons.append(f"{fid}:target_group_mismatch")
                continue

            candidate_records.append(
                {
                    "followup_id": fid,
                    "followup": chk.followup,
                    "lease_generation": lease_gen,
                    "state_version": state_ver,
                    "verified_target": chk.verified_target,
                }
            )

        if not candidate_records:
            _finish_owner("failed", self._now(now))
            return DeliveryReport(
                status="aborted_pre_send",
                reason="; ".join(aborted_reasons) or "all_items_aborted_pre_send",
                needs_reconciliation=tuple(needs_reconcile),
            )

        # Phase 2: Bounded render BEFORE claiming attempts; immediately release deferred leases!
        try:
            rendered, deferred_ids = self.renderer.render_bounded(
                [r["followup"] for r in candidate_records],
                language=language,
                max_lines=self.gate.policy.max_message_lines,
                max_chars=self.gate.policy.max_message_chars,
            )
        except ValueError as exc:
            t_abort = self._now(now)
            self._release_leased_records(candidate_records, ctx=ctx, worker_id=worker_id, now_dt=t_abort)
            _finish_owner("failed", t_abort)
            return DeliveryReport(
                status="aborted_pre_send",
                reason=f"render_rejected:{exc}",
                needs_reconciliation=tuple(needs_reconcile),
            )

        deferred_set = set(deferred_ids)
        kept_records = [r for r in candidate_records if r["followup_id"] not in deferred_set]
        deferred_records = [r for r in candidate_records if r["followup_id"] in deferred_set]
        if deferred_records:
            self._release_leased_records(deferred_records, ctx=ctx, worker_id=worker_id, now_dt=self._now(now))

        if rendered is None or not kept_records:
            t_abort = self._now(now)
            self._release_leased_records(kept_records, ctx=ctx, worker_id=worker_id, now_dt=t_abort)
            _finish_owner("failed", t_abort)
            return DeliveryReport(
                status="aborted_pre_send",
                reason="render_budget_exceeded",
                needs_reconciliation=tuple(needs_reconcile),
            )

        # Phase 3: Final Pre-Send Barrier right before claim_delivery_attempt & dispatch
        t_final = self._now(now)
        final_verified_items: List[Dict[str, Any]] = []
        final_targets: List[str] = []
        for rec in kept_records:
            fid = str(rec["followup_id"])
            chk_f = self.verifier.verify(
                fid,
                ctx=ctx,
                worker_id=worker_id,
                expected_lease_generation=int(rec["lease_generation"]),
                expected_state_version=rec["state_version"],
                target_override=target_override,
                require_lease=True,
                now=t_final,
            )
            if not chk_f.ok or chk_f.followup is None:
                aborted_reasons.append(f"{fid}:{chk_f.reason}")
                if chk_f.needs_reconciliation:
                    needs_reconcile.append(fid)
                self._release_leased_records(kept_records, ctx=ctx, worker_id=worker_id, now_dt=t_final)
                _finish_owner("failed", t_final)
                return DeliveryReport(
                    status="aborted_pre_send",
                    reason="; ".join(aborted_reasons),
                    needs_reconciliation=tuple(needs_reconcile),
                )
            final_verified_items.append(chk_f.followup)
            final_targets.append(chk_f.verified_target)

        ok_pay, pay_err = self._verify_rendered_payload_integrity(rendered, final_verified_items)
        if not ok_pay or len(set(final_targets)) != 1:
            self._release_leased_records(kept_records, ctx=ctx, worker_id=worker_id, now_dt=t_final)
            _finish_owner("failed", t_final)
            return DeliveryReport(
                status="aborted_pre_send",
                reason=pay_err or "recipient_group_mismatch",
                needs_reconciliation=tuple(needs_reconcile),
            )

        verified_target = final_targets[0]

        # Phase 4: Claim delivery_attempts ONLY for final verified rendered items
        claimed_records: List[Dict[str, Any]] = []
        for idx, rec in enumerate(kept_records):
            fu = final_verified_items[idx]
            fid = str(fu["id"])
            eff_window = self._effective_eval_window(
                fid,
                fu,
                ctx=ctx,
                explicit_window=eval_window,
            )
            idem_key = compute_delivery_idempotency_key(
                fid,
                str(fu["bound_fact_id"]),
                int(fu["bound_revision"]),
                eff_window,
            )
            t_claim = self._now(now)
            att = self.store.claim_delivery_attempt(
                fid,
                ctx=ctx,
                worker_id=worker_id,
                idempotency_key=idem_key,
                bound_fact_id=str(fu["bound_fact_id"]),
                bound_revision=int(fu["bound_revision"]),
                target_channel=str(fu["delivery_channel"]),
                target_recipient=verified_target,
                lease_generation=int(rec["lease_generation"]),
                now=t_claim,
            )
            if att.get("status") != "claimed":
                self._abort_claimed_attempts_pre_dispatch(
                    claimed_records,
                    ctx=ctx,
                    worker_id=worker_id,
                    error_code="attempt_claim_aborted",
                    now_dt=t_claim,
                )
                remaining = [r for r in kept_records[idx:]]
                self._release_leased_records(remaining, ctx=ctx, worker_id=worker_id, now_dt=t_claim)
                _finish_owner("failed", t_claim)
                return DeliveryReport(
                    status="aborted_pre_send",
                    reason=str(att.get("reason") or att.get("status") or "attempt_not_claimed"),
                    needs_reconciliation=tuple(needs_reconcile),
                )
            claimed_records.append(
                {
                    **rec,
                    "followup": fu,
                    "attempt_id": str(att["attempt_id"]),
                    "idempotency_key": idem_key,
                }
            )

        fids = tuple(str(r["followup_id"]) for r in claimed_records)
        attempt_ids = tuple(str(r["attempt_id"]) for r in claimed_records)
        deliv_ch = str(claimed_records[0]["followup"]["delivery_channel"])

        t_disp = self._now(now)
        disp_res = self.store.mark_owner_reservation_dispatched(
            ctx=ctx,
            worker_id=worker_id,
            reservation_token=res_token,
            reservation_gen=res_gen,
            followup_ids=fids,
            delivery_channel=deliv_ch,
            now=t_disp,
        )
        if disp_res.get("status") != "dispatched":
            disp_err = str(disp_res.get("reason") or "pre_dispatch_reservation_expired")
            self._abort_claimed_attempts_pre_dispatch(
                claimed_records,
                ctx=ctx,
                worker_id=worker_id,
                error_code=disp_err,
                now_dt=t_disp,
            )
            _finish_owner("failed", t_disp)
            return DeliveryReport(
                status="aborted_pre_send",
                reason=disp_err,
                followup_ids=fids,
                attempt_ids=attempt_ids,
                needs_reconciliation=tuple(needs_reconcile),
            )

        t_dispatch = self._now(now)
        disp_ok, disp_reason, disp_reconcile = self._verify_ready_for_dispatch(
            claimed_records,
            rendered=rendered,
            ctx=ctx,
            worker_id=worker_id,
            reservation_token=res_token,
            reservation_gen=res_gen,
            expected_delivery_channel=deliv_ch,
            expected_target=verified_target,
            target_override=target_override,
            now_dt=t_dispatch,
        )
        if disp_ok and not authorized(consume=True):
            disp_ok, disp_reason = False, "review_authorization_changed"
        if not disp_ok:
            t_abort = self._now(now)
            self._abort_claimed_attempts_pre_dispatch(
                claimed_records,
                ctx=ctx,
                worker_id=worker_id,
                error_code=disp_reason,
                now_dt=t_abort,
            )
            _finish_owner("failed", t_abort)
            return DeliveryReport(
                status="aborted_pre_send",
                reason=disp_reason,
                followup_ids=fids,
                attempt_ids=attempt_ids,
                needs_reconciliation=tuple(dict.fromkeys([*needs_reconcile, *disp_reconcile])),
            )

        batch_idem = "|".join(str(r["idempotency_key"]) for r in claimed_records)
        try:
            parsed = self.transport.send(
                target=verified_target,
                message=rendered.text,
                channel=deliv_ch,
                idempotency_key=batch_idem,
            )
        except Exception as exc:
            parsed = ParsedTransportResult(
                outcome="uncertain",
                error_code="transport_exception",
                detail=redact_secrets(f"{type(exc).__name__}: {exc}")[:180],
            )

        post_now = self._now(now)
        late_ev_ids: List[int] = []
        any_late = False
        any_late_failed = False
        last_late_reason = ""
        for position, rec in enumerate(claimed_records, start=1):
            kind, ev_id, fin_note = self._finalize_or_record_late(
                attempt_id=str(rec["attempt_id"]),
                followup_id=str(rec["followup_id"]),
                ctx=ctx,
                worker_id=worker_id,
                lease_generation=int(rec["lease_generation"]),
                parsed=parsed,
                target=verified_target,
                summary=rendered.summary,
                now_dt=post_now,
                batch_position=(position, len(rendered.followup_ids)),
                message_sha256=rendered.message_sha256 or None,
            )
            if kind == "late":
                any_late = True
                last_late_reason = fin_note
                if ev_id is not None:
                    late_ev_ids.append(ev_id)
            elif kind == "late_failed":
                any_late_failed = True
                last_late_reason = fin_note

        if any_late_failed:
            _finish_owner("uncertain", post_now)
            rep_status = "late_evidence_failed"
            rep_reason = last_late_reason or "late_evidence_failed"
        elif any_late:
            _finish_owner("uncertain", post_now)
            rep_status = "late_evidence_recorded"
            rep_reason = last_late_reason or redact_secrets(parsed.error_code) or "late_evidence_recorded"
        else:
            if parsed.outcome == "sent":
                _finish_owner("sent", post_now)
            elif parsed.outcome in {"failed", "refused"}:
                _finish_owner("failed", post_now)
            else:
                _finish_owner("uncertain", post_now)
            rep_status = parsed.outcome
            rep_reason = redact_secrets(parsed.error_code) or parsed.outcome

        return DeliveryReport(
            status=rep_status,
            reason=rep_reason,
            followup_ids=fids,
            attempt_ids=attempt_ids,
            message_id=parsed.message_id,
            verified_target=verified_target,
            needs_reconciliation=tuple(needs_reconcile),
            late_evidence_ids=tuple(late_ev_ids),
            rendered_summary=rendered.summary,
        )
