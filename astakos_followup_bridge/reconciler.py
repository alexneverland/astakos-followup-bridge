"""Deterministic Astakos curator_log & lineage Reconciler (Milestone M2 + M2.1 Hardening)."""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
import hashlib
import sqlite3
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple

from .authz_bridge import (
    AstakosReadOnlyClient,
    AstakosReadOnlyError,
    BridgeAccessContext,
    _norm_channel,
    _norm_fact_channel,
    can_bind_fact,
    is_interval_current,
    normalize_visibility,
)
from .bridge_store import (
    OPEN_STATUSES,
    TERMINAL_STATUSES,
    BridgeStore,
    utc_now,
    validate_timezone,
)
from .candidate_rules import (
    _primary_schedule_signature,
    candidate_groups,
    is_owner_followup_acknowledged,
    is_owner_followup_reschedule,
    is_owner_scheduled_recheck,
    project_structure,
)
from .gate import event_policy_expired
from .structured_rules import (
    evaluate_binding_rule,
    evaluate_dependency_rule,
    extract_json_path,
)


class _TransientReconcileConflict(RuntimeError):
    """Internal marker for CAS / concurrent mutation retries in Reconciler."""


NON_AUTO_ACTIVATE_STATUSES = frozenset(
    {"proposed", "blocked", "needs_recheck", "needs_rebind_review"}
)

TEMPORARY_CLEANUP_CATEGORIES = frozenset(
    {"reply", "confirmation", "delivery", "repair", "recheck", "task", "dependency"}
)
COMMITMENT_CLEANUP_CATEGORIES = frozenset(
    {"job_application", "commitment", "administrative", "deadline", "appointment"}
)


@dataclass(frozen=True)
class LifecycleCleanupPolicy:
    """Configurable inactivity expiry thresholds for unresolved open follow-ups.

    Never infers completion from elapsed time; stale items transition to ``expired``
    while preserving underlying Memory facts, history, and delivery receipts.
    """

    enabled: bool = True
    temporary_inactivity_days: int = 7
    commitment_inactivity_days: int = 30

    def __post_init__(self) -> None:
        if type(self.enabled) is not bool:
            raise ValueError("lifecycle_cleanup.enabled must be a bool")
        for field_name, val in (
            ("temporary_inactivity_days", self.temporary_inactivity_days),
            ("commitment_inactivity_days", self.commitment_inactivity_days),
        ):
            if type(val) is not int or not (0 <= val <= 365):
                raise ValueError(f"lifecycle_cleanup.{field_name} must be an int in 0..365")

    def threshold_for(self, condition: Mapping[str, Any]) -> Tuple[str, int]:
        cat = str(condition.get("category") or "").strip().lower()
        if cat in TEMPORARY_CLEANUP_CATEGORIES:
            return "temporary", self.temporary_inactivity_days
        return "commitment", self.commitment_inactivity_days


@dataclass(frozen=True)
class ReconcileAction:
    """Audit summary of one state/binding action taken during reconciliation."""

    followup_id: str
    action: str
    old_status: str
    new_status: str
    old_fact_id: str
    new_fact_id: str
    reason: str
    curator_log_id: Optional[int] = None


@dataclass(frozen=True)
class ReconcileReport:
    """Summary report for one deterministic Reconciler.reconcile() pass."""

    processed_followups: int
    curator_entries_scanned: int
    leases_reclaimed: int
    cursor_before: int
    cursor_after: int
    actions: List[ReconcileAction]
    errors: List[Dict[str, Any]]
    restore_detected: bool = False
    deferred_count: int = 0


def _child_ids_from_snapshot(snap: Dict[str, Any]) -> List[str]:
    seen: Set[str] = set()
    out: List[str] = []
    for raw in snap.get("superseded_by_ids") or ():
        clean = str(raw or "").strip()
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
    if not out and snap.get("superseded_by"):
        scalar = str(snap["superseded_by"]).strip()
        if scalar:
            out.append(scalar)
    return out


def _parse_utc_dt(value: Any) -> Optional[datetime]:
    if not value:
        return None
    raw = str(value).strip()
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw)
    except (ValueError, TypeError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _primary_anchors_changed(old_snap: Dict[str, Any], target: Dict[str, Any]) -> bool:
    """True when primary schedule anchors (start_at/event.start_at/due_at/deadline) differ between revisions."""
    old_sv = old_snap.get("structured_value")
    new_sv = target.get("structured_value")
    if not isinstance(old_sv, dict) or not isinstance(new_sv, dict):
        return False
    old_proj = {"structured": project_structure(old_sv), "markers": list(old_snap.get("state_markers") or ())}
    new_proj = {"structured": project_structure(new_sv), "markers": list(target.get("state_markers") or ())}
    old_sig = _primary_schedule_signature(old_proj)
    new_sig = _primary_schedule_signature(new_proj)
    if old_sig is None or new_sig is None:
        return False
    if old_sig[0] != new_sig[0]:
        return False
    if old_sig[1] and new_sig[1] and old_sig[1] != new_sig[1]:
        return False
    return old_sig[2] != new_sig[2]


def _cas_kwargs(fu: Dict[str, Any], *, respect_active_lease: bool = True) -> Dict[str, Any]:
    return {
        "expected_bound_fact_id": str(fu["bound_fact_id"]),
        "expected_bound_revision": int(fu["bound_revision"]),
        "expected_status": str(fu["status"]),
        "expected_state_version": int(fu.get("state_version") or 1),
        "respect_active_lease": respect_active_lease,
    }


class Reconciler:
    """Local deterministic Reconciler syncing Bridge follow-ups with Astakos lineage."""

    def __init__(
        self,
        store: BridgeStore,
        astakos_client: AstakosReadOnlyClient,
        *,
        max_lineage_depth: int = 16,
        cleanup_policy: Optional[LifecycleCleanupPolicy] = None,
    ) -> None:
        self.store = store
        self.astakos_client = astakos_client
        self.max_lineage_depth = max(1, int(max_lineage_depth))
        self.cleanup_policy = cleanup_policy if cleanup_policy is not None else LifecycleCleanupPolicy()

    @staticmethod
    def _cursor_key(ctx: BridgeAccessContext) -> str:
        ch = _norm_channel(ctx.verified_channel) or ""
        raw = f"{ctx.profile_id}|{ctx.owner_user_id}|{ch}"
        if ctx.scheduled_review_only:
            raw += "|scheduled_review"
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
        return f"curator_cursor:{digest}"

    @staticmethod
    def _mutation_seq_key(ctx: BridgeAccessContext) -> str:
        ch = _norm_channel(ctx.verified_channel) or ""
        raw = f"{ctx.profile_id}|{ctx.owner_user_id}|{ch}"
        if ctx.scheduled_review_only:
            raw += "|scheduled_review"
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
        return f"astakos_mutation_seq:{digest}"

    def _resolve_lineage_frontier(
        self,
        start_snap: Dict[str, Any],
        *,
        ctx: BridgeAccessContext,
        delivery_channel: str,
        now_dt: datetime,
    ) -> Dict[str, Any]:
        """Traverse superseded_by_ids DAG/chain safely with cycle, split, & authz guards."""
        start_id = str(start_snap["id"])
        initial_children = _child_ids_from_snapshot(start_snap)
        queue: List[Tuple[str, int, frozenset[str]]] = [
            (cid, 1, frozenset({start_id})) for cid in initial_children
        ]
        visited: Set[str] = set()
        active_candidates: Dict[str, Dict[str, Any]] = {}
        expired_leaves: List[str] = []
        forgotten_leaves: List[str] = []
        archived_leaves: List[str] = []
        revoked_leaves: List[str] = []
        inaccessible_leaves: List[str] = []
        intermediate_nodes: List[Tuple[str, int]] = []
        ambiguous = False
        split_detected = len(initial_children) > 1

        while queue:
            nid, depth, path = queue.pop(0)
            if nid in path or depth > self.max_lineage_depth:
                ambiguous = True
                continue
            if nid in visited:
                continue
            visited.add(nid)

            # Each node comes from a verified predecessor's explicit forward lineage.
            child_ctx = ctx
            if ctx.scheduled_review_only:
                child_ctx = replace(ctx, scheduled_fact_ids=ctx.scheduled_fact_ids | {nid})
            child_snap = self.astakos_client.get_fact_lineage_snapshot(
                nid,
                child_ctx,
                delivery_channel=delivery_channel,
            )
            if child_snap is None:
                inaccessible_leaves.append(nid)
                continue

            status = str(child_snap.get("status") or "")
            if status == "superseded":
                intermediate_nodes.append((nid, max(1, int(child_snap.get("revision") or 1))))
                next_ids = _child_ids_from_snapshot(child_snap)
                if len(next_ids) > 1:
                    split_detected = True
                if not next_ids:
                    inaccessible_leaves.append(nid)
                else:
                    next_path = path | {nid}
                    for gid in next_ids:
                        queue.append((gid, depth + 1, next_path))
                continue

            if status == "forgotten":
                forgotten_leaves.append(nid)
                continue
            if status == "revoked":
                revoked_leaves.append(nid)
                continue
            if status == "archived":
                archived_leaves.append(nid)
                continue
            if status == "active":
                vu_dt = _parse_utc_dt(child_snap.get("valid_until"))
                if vu_dt is not None and vu_dt <= now_dt:
                    expired_leaves.append(nid)
                    continue
                vf_dt = _parse_utc_dt(child_snap.get("valid_from"))
                if vf_dt is not None and vf_dt > now_dt:
                    # Future-valid active descendant; keep snapshot if authorized by lineage
                    ok_bind, _ = can_bind_fact(ctx, child_snap, delivery_channel=delivery_channel)
                    if ok_bind:
                        active_candidates[nid] = child_snap
                    else:
                        inaccessible_leaves.append(nid)
                    continue
                auth_fact = self.astakos_client.get_authorized_fact(
                    nid,
                    child_ctx,
                    delivery_channel=delivery_channel,
                    now=now_dt,
                )
                if auth_fact is None or not can_bind_fact(ctx, auth_fact, delivery_channel=delivery_channel)[0]:
                    inaccessible_leaves.append(nid)
                    continue
                active_candidates[nid] = auth_fact
                continue

            inaccessible_leaves.append(nid)

        return {
            "active_candidates": active_candidates,
            "expired_leaves": expired_leaves,
            "forgotten_leaves": forgotten_leaves,
            "archived_leaves": archived_leaves,
            "revoked_leaves": revoked_leaves,
            "inaccessible_leaves": inaccessible_leaves,
            "intermediate_nodes": intermediate_nodes,
            "ambiguous": ambiguous,
            "split_detected": split_detected,
        }

    @staticmethod
    def _check_semantic_continuity(
        *,
        fu: Dict[str, Any],
        old_snap: Dict[str, Any],
        target: Dict[str, Any],
        is_merge: bool,
        split_detected: bool,
    ) -> Tuple[bool, str]:
        """Verify semantic identity & bound field continuity before any automatic rebind."""
        old_entity = str(fu.get("bound_entity") or old_snap.get("entity") or "").strip().lower()
        new_entity = str(target.get("entity") or "").strip().lower()
        if old_entity and new_entity != old_entity:
            return False, "entity_changed"

        old_attr = str(fu.get("bound_attribute") or old_snap.get("attribute") or "").strip().lower()
        new_attr = str(target.get("attribute") or "").strip().lower()
        if old_attr:
            if is_merge:
                if new_attr and new_attr != old_attr:
                    return False, "attribute_changed"
            elif new_attr != old_attr:
                return False, "attribute_changed"

        old_slot = str(fu.get("bound_slot_key") or "").strip().lower()
        new_slot = str(target.get("slot_key") or "").strip().lower()
        if not is_merge and old_slot and new_slot != old_slot:
            return False, "slot_key_changed"

        cond = fu.get("condition") if isinstance(fu.get("condition"), dict) else {}
        binding_rule = cond.get("binding") if isinstance(cond.get("binding"), dict) else None
        if binding_rule is not None and binding_rule.get("field_path"):
            found, val = extract_json_path(target.get("structured_value"), str(binding_rule["field_path"]))
            if not found or val is None:
                if is_merge:
                    return False, "merge_bound_field_missing"
                if split_detected:
                    return False, "split_bound_field_missing"

        if split_detected:
            # In a SPLIT_UPDATE where only one surviving active child remains,
            # require explicit preservation of slot_key or structured binding field.
            if not old_slot and binding_rule is None:
                return False, "split_ambiguous_surviving_child"

        return True, ""

    def _apply_store_mutation_res(
        self,
        *,
        res: Dict[str, Any],
        fu: Dict[str, Any],
        action_name: str,
        new_fact_id: str,
        reason: str,
        curator_log_id: Optional[int],
    ) -> Tuple[str, Optional[ReconcileAction]]:
        status = res.get("status")
        if status == "transitioned":
            return "ok", ReconcileAction(
                followup_id=str(fu["id"]),
                action=action_name,
                old_status=str(fu["status"]),
                new_status=str(res["new_status"]),
                old_fact_id=str(fu["bound_fact_id"]),
                new_fact_id=new_fact_id,
                reason=reason,
                curator_log_id=curator_log_id,
            )
        if status == "rebound":
            return "ok", ReconcileAction(
                followup_id=str(fu["id"]),
                action=action_name,
                old_status=str(fu["status"]),
                new_status=str(res["new_status"]),
                old_fact_id=str(fu["bound_fact_id"]),
                new_fact_id=str(res["new_fact_id"]),
                reason=reason,
                curator_log_id=curator_log_id,
            )
        if status == "unchanged":
            return "noop", None

        rej_reason = str(res.get("reason") or "")
        if rej_reason in {"active_lease_held", "delivery_attempt_in_flight"}:
            return "deferred", None
        if rej_reason == "orphaned_attempt_marked_uncertain":
            return "ok", ReconcileAction(
                followup_id=str(fu["id"]),
                action="orphaned_attempt_uncertain",
                old_status=str(fu["status"]),
                new_status="uncertain_sent",
                old_fact_id=str(fu["bound_fact_id"]),
                new_fact_id=str(fu["bound_fact_id"]),
                reason="lease_expired_with_claimed_attempt",
                curator_log_id=curator_log_id,
            )
        if rej_reason in {"cas_conflict", "target_fact_stale", "bound_fact_changed_before_expiry"}:
            raise _TransientReconcileConflict(rej_reason)
        if rej_reason.startswith("terminal_status_immutable:") or rej_reason == "followup_uncertain_immutable":
            return "noop", None
        raise RuntimeError(f"Reconciler mutation rejected for {fu['id']}: {rej_reason}")

    def _transition_with_cas(
        self,
        *,
        fu: Dict[str, Any],
        new_status: str,
        action_name: str,
        event_type: str,
        reason: str,
        ctx: BridgeAccessContext,
        curator_log_id: Optional[int],
        detail: Optional[Dict[str, Any]],
        now: Optional[datetime],
        next_eval_at_utc: Optional[str] = None,
        deadline_utc: Optional[str] = None,
        record_event_if_same_status: bool = False,
        verify_bound_fact_unchanged: bool = False,
        expected_fact_snapshot: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, Optional[ReconcileAction]]:
        res = self.store.transition_status(
            fu["id"],
            new_status,
            ctx=ctx,
            actor="reconciler",
            event_type=event_type,
            reason=reason,
            detail=detail,
            curator_log_id=curator_log_id,
            next_eval_at_utc=next_eval_at_utc,
            deadline_utc=deadline_utc,
            record_event_if_same_status=record_event_if_same_status,
            verify_bound_fact_unchanged=verify_bound_fact_unchanged,
            expected_fact_snapshot=expected_fact_snapshot,
            astakos_client=self.astakos_client if verify_bound_fact_unchanged else None,
            now=now,
            **_cas_kwargs(fu),
        )
        return self._apply_store_mutation_res(
            res=res,
            fu=fu,
            action_name=action_name,
            new_fact_id=str(fu["bound_fact_id"]),
            reason=reason,
            curator_log_id=curator_log_id,
        )

    def _evaluate_and_rebind(
        self,
        *,
        fu: Dict[str, Any],
        old_snap: Dict[str, Any],
        target: Dict[str, Any],
        ctx: BridgeAccessContext,
        default_event_type: str,
        default_action_name: str,
        default_reason: str,
        previous_link_role: str,
        intermediate_fact_ids: Sequence[Tuple[str, int]],
        curator_log_id: Optional[int],
        now_dt: datetime,
        extra_detail: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, Optional[ReconcileAction]]:
        old_status = str(fu["status"])
        cond = fu.get("condition") if isinstance(fu.get("condition"), dict) else {}
        binding_rule = cond.get("binding") if isinstance(cond.get("binding"), dict) else None

        next_eval_override: Optional[str] = None
        deadline_override: Optional[str] = None
        ev_type = default_event_type
        act_name = default_action_name
        eff_reason = default_reason
        detail_extra: Dict[str, Any] = dict(extra_detail or {})

        vf_dt = _parse_utc_dt(target.get("valid_from"))
        old_cat = str(cond.get("source_category") or cond.get("category") or "").strip().lower()
        cur_cat = str(cond.get("category") or "").strip().lower()
        old_groups = candidate_groups(project_structure(old_snap.get("structured_value") or {}))
        tgt_groups = candidate_groups(project_structure(target.get("structured_value") or {}))
        old_ep = str(old_groups[0][1].get("episode_key") or "").strip() if len(old_groups) == 1 else ""
        tgt_ep = str(tgt_groups[0][1].get("episode_key") or "").strip() if len(tgt_groups) == 1 else ""
        tgt_cat = tgt_groups[0][0] if len(tgt_groups) == 1 else ""
        ack_match = bool(
            is_owner_followup_acknowledged(target)
            and (not old_cat or tgt_cat in {old_cat, cur_cat})
            and (not old_ep or not tgt_ep or tgt_ep == old_ep)
        )
        if vf_dt is not None and vf_dt > now_dt:
            target_status = (
                old_status
                if old_status in {"proposed", "needs_recheck", "needs_rebind_review"}
                else "blocked"
            )
            ev_type = "FACT_FUTURE_VALID"
            act_name = "rebound_future_blocked"
            eff_reason = "bound_fact_not_yet_valid"
        elif ack_match:
            target_status = "completed"
            ev_type = "STRUCTURED_STATUS_COMPLETED"
            act_name = "response_acknowledged"
            eff_reason = "response_acknowledged"
        elif binding_rule is not None:
            decision = evaluate_binding_rule(
                binding_rule,
                target.get("structured_value"),
                previous_structured_value=old_snap.get("structured_value"),
                followup_timezone=str(fu.get("timezone") or "UTC"),
                now_dt=now_dt,
                tz_validator=validate_timezone,
            )
            outcome = str(decision["outcome"])
            eff_reason = str(decision.get("reason") or default_reason)
            detail_extra.update(decision.get("detail") or {})

            if outcome == "reschedule":
                next_eval_override = str(decision["next_eval_at_utc"])
                if decision.get("deadline_utc"):
                    deadline_override = str(decision["deadline_utc"])
                target_status = old_status if old_status in NON_AUTO_ACTIVATE_STATUSES else "active"
                ev_type = "REBOUND_RESCHEDULED"
                act_name = "rebound_rescheduled"
            elif outcome == "complete":
                target_status = "completed"
                ev_type = "STRUCTURED_STATUS_COMPLETED"
                act_name = "structured_completed"
            elif outcome == "cancel":
                target_status = "cancelled"
                ev_type = "STRUCTURED_STATUS_CANCELLED"
                act_name = "structured_cancelled"
            elif outcome == "expired":
                if decision.get("deadline_utc"):
                    deadline_override = str(decision["deadline_utc"])
                if decision.get("next_eval_at_utc"):
                    next_eval_override = str(decision["next_eval_at_utc"])
                target_status = "expired"
                ev_type = "DEADLINE_EXPIRED"
                act_name = "expired_structured_deadline"
            elif outcome == "active":
                target_status = old_status if old_status in NON_AUTO_ACTIVATE_STATUSES else "active"
                ev_type = "STRUCTURED_VALUE_UPDATED"
                act_name = "structured_updated_active"
            else:
                target_status = (
                    old_status
                    if old_status in {"proposed", "blocked", "needs_rebind_review"}
                    else "needs_recheck"
                )
                ev_type = "BINDING_FIELD_INVALID"
                act_name = "binding_needs_recheck"
        else:
            target_status = (
                old_status
                if old_status in {"proposed", "blocked", "needs_rebind_review"}
                else "needs_recheck"
            )

        # Do not prematurely downgrade or leave stale event_policy_expiry on an
        # active M5-managed follow-up when a replacement moves primary schedule
        # anchors or carries an owner-scheduled explicit check/reschedule.
        anchors_changed = _primary_anchors_changed(old_snap, target)
        is_managed_owner_update = bool(
            old_status == "active"
            and cond.get("bridge_m5_grant")
            and (is_owner_scheduled_recheck(target) or is_owner_followup_reschedule(target))
        )
        check_binding_path = str((binding_rule or {}).get("field_path") or "")
        stale_check_reschedule = bool(
            is_managed_owner_update
            and anchors_changed
            and check_binding_path in {"followup_v1.check_at", "followup_v1.recheck_at"}
            and target_status == "active"
        )
        if is_managed_owner_update and (target_status == "needs_recheck" or stale_check_reschedule):
            if ctx.candidate_grant == cond.get("bridge_m5_grant"):
                return "deferred", None
            if stale_check_reschedule:
                target_status = "needs_recheck"
                ev_type = "REBOUND_UPDATE"
                act_name = "rebound_update"
                next_eval_override = None
                deadline_override = None

        res = self.store.rebind_followup(
            fu["id"],
            str(target["id"]),
            ctx=ctx,
            actor="reconciler",
            event_type=ev_type,
            new_status=target_status,
            previous_link_role=previous_link_role,
            intermediate_fact_ids=intermediate_fact_ids,
            curator_log_id=curator_log_id,
            reason=eff_reason,
            detail=detail_extra,
            next_eval_at_utc=next_eval_override,
            deadline_utc=deadline_override,
            expected_target_revision=int(target["revision"]),
            expected_target_sha256=str(target["content_sha256"]),
            expected_target_structured_sha256=str(target["structured_sha256"]),
            astakos_client=self.astakos_client,
            now=now_dt,
            **_cas_kwargs(fu),
        )
        return self._apply_store_mutation_res(
            res=res,
            fu=fu,
            action_name=act_name,
            new_fact_id=str(target["id"]),
            reason=eff_reason,
            curator_log_id=curator_log_id,
        )

    def _reconcile_superseded(
        self,
        *,
        fu: Dict[str, Any],
        snap: Dict[str, Any],
        ctx: BridgeAccessContext,
        curator_log_id: Optional[int],
        now_dt: datetime,
    ) -> Tuple[str, Optional[ReconcileAction]]:
        fid = str(fu["id"])
        old_status = str(fu["status"])
        bound_fact_id = str(fu["bound_fact_id"])
        deliv_ch = str(fu["delivery_channel"])

        frontier = self._resolve_lineage_frontier(
            snap,
            ctx=ctx,
            delivery_channel=deliv_ch,
            now_dt=now_dt,
        )
        candidates: Dict[str, Dict[str, Any]] = frontier["active_candidates"]
        if ctx.scheduled_review_only:
            visited = frozenset(candidates) | frozenset(fid for fid, _ in frontier["intermediate_nodes"])
            ctx = replace(ctx, scheduled_fact_ids=ctx.scheduled_fact_ids | visited)
        inaccessible: List[str] = frontier["inaccessible_leaves"]
        ambiguous: bool = bool(frontier["ambiguous"])
        split_detected: bool = bool(frontier["split_detected"])

        if len(candidates) == 1 and not ambiguous and not inaccessible:
            target = next(iter(candidates.values()))
            merged_from = [str(x) for x in (target.get("merged_from") or [])]
            is_merge = len(merged_from) > 1
            cont_ok, cont_reason = self._check_semantic_continuity(
                fu=fu,
                old_snap=snap,
                target=target,
                is_merge=is_merge,
                split_detected=split_detected,
            )
            if cont_ok:
                return self._evaluate_and_rebind(
                    fu=fu,
                    old_snap=snap,
                    target=target,
                    ctx=ctx,
                    default_event_type="REBOUND_MERGE" if is_merge else "REBOUND_UPDATE",
                    default_action_name="rebound_merge" if is_merge else "rebound_update",
                    default_reason="bound_fact_merged" if is_merge else "bound_fact_updated",
                    previous_link_role="merged_source" if is_merge else "previous_version",
                    intermediate_fact_ids=frontier["intermediate_nodes"],
                    curator_log_id=curator_log_id,
                    now_dt=now_dt,
                    extra_detail={
                        "old_slot_key": str(fu.get("bound_slot_key") or ""),
                        "new_slot_key": str(target.get("slot_key") or ""),
                        "merged_from_count": len(merged_from),
                    },
                )
            review_reason = cont_reason
        else:
            review_reason = (
                "lineage_ambiguous" if (ambiguous and not candidates) else "bound_fact_split_ambiguous"
            )

        if len(candidates) >= 1 or ambiguous:
            existing_links = {
                (l["fact_id"], l["role"], int(l["fact_revision"]))
                for l in self.store.get_fact_links(fid, ctx=ctx)
            }
            added_candidate = False
            for cid, cand in sorted(candidates.items()):
                crev = max(1, int(cand.get("revision") or 1))
                if (cid, "split_candidate", crev) not in existing_links:
                    link_res = self.store.add_fact_link(
                        fid,
                        cid,
                        role="split_candidate",
                        fact_revision=crev,
                        ctx=ctx,
                        astakos_client=self.astakos_client,
                        now=now_dt,
                    )
                    if link_res.get("status") == "linked":
                        added_candidate = True

            if old_status != "needs_rebind_review":
                return self._transition_with_cas(
                    fu=fu,
                    new_status="needs_rebind_review",
                    action_name="split_rebind_review",
                    event_type="SPLIT_REBIND_REVIEW",
                    reason=review_reason,
                    ctx=ctx,
                    curator_log_id=curator_log_id,
                    detail={
                        "old_fact_id": bound_fact_id,
                        "candidate_fact_ids": sorted(candidates.keys()),
                        "inaccessible_count": len(inaccessible),
                        "ambiguous": ambiguous,
                        "split_detected": split_detected,
                    },
                    now=now_dt,
                )
            if added_candidate:
                return "ok", ReconcileAction(
                    followup_id=fid,
                    action="split_candidates_updated",
                    old_status=old_status,
                    new_status=old_status,
                    old_fact_id=bound_fact_id,
                    new_fact_id=bound_fact_id,
                    reason="split_candidates_refreshed",
                    curator_log_id=curator_log_id,
                )
            return "noop", None

        # Zero active candidates remain
        if frontier["forgotten_leaves"]:
            return self._transition_with_cas(
                fu=fu,
                new_status="cancelled",
                action_name="cancelled_forgotten",
                event_type="FACT_FORGOTTEN",
                reason="replacement_fact_forgotten",
                ctx=ctx,
                curator_log_id=curator_log_id,
                detail={"old_fact_id": bound_fact_id, "forgotten_ids": frontier["forgotten_leaves"]},
                now=now_dt,
            )
        if frontier["revoked_leaves"]:
            return self._transition_with_cas(
                fu=fu,
                new_status="cancelled",
                action_name="cancelled_revoked",
                event_type="FACT_REVOKED",
                reason="replacement_fact_revoked",
                ctx=ctx,
                curator_log_id=curator_log_id,
                detail={"old_fact_id": bound_fact_id, "revoked_ids": frontier["revoked_leaves"]},
                now=now_dt,
            )
        if frontier["archived_leaves"] and not inaccessible:
            return self._transition_with_cas(
                fu=fu,
                new_status="expired",
                action_name="expired_archived",
                event_type="FACT_ARCHIVED",
                reason="replacement_fact_archived",
                ctx=ctx,
                curator_log_id=curator_log_id,
                detail={"old_fact_id": bound_fact_id, "archived_ids": frontier["archived_leaves"]},
                now=now_dt,
            )
        if frontier["expired_leaves"] and not inaccessible:
            return self._transition_with_cas(
                fu=fu,
                new_status="expired",
                action_name="expired_valid_until",
                event_type="FACT_VALIDITY_EXPIRED",
                reason="replacement_fact_valid_until_passed",
                ctx=ctx,
                curator_log_id=curator_log_id,
                detail={"old_fact_id": bound_fact_id, "expired_ids": frontier["expired_leaves"]},
                now=now_dt,
            )
        return self._transition_with_cas(
            fu=fu,
            new_status="cancelled",
            action_name="cancelled_missing_or_revoked",
            event_type="FACT_MISSING_OR_REVOKED",
            reason="replacement_fact_missing_or_unauthorized",
            ctx=ctx,
            curator_log_id=curator_log_id,
            detail={"old_fact_id": bound_fact_id, "inaccessible_ids": inaccessible},
            now=now_dt,
        )

    def _has_dependency_cycle(self, followup_id: str, *, ctx: BridgeAccessContext) -> bool:
        """Detect cycles along dependency_followup_id links safely."""
        seen: Set[str] = {followup_id}
        cur_id = followup_id
        for _ in range(32):
            row = self.store.get_followup(cur_id, ctx=ctx)
            if row is None:
                return False
            nxt = str(row.get("dependency_followup_id") or "").strip()
            if not nxt:
                return False
            if nxt in seen:
                return True
            seen.add(nxt)
            cur_id = nxt
        return True

    def _reconcile_blocked_dependencies(
        self,
        *,
        fu: Dict[str, Any],
        ctx: BridgeAccessContext,
        curator_log_id: Optional[int],
        now_dt: datetime,
        primary_future_valid: bool,
    ) -> Tuple[str, Optional[ReconcileAction]]:
        fid = str(fu["id"])
        deliv_ch = str(fu["delivery_channel"])
        dep_fid = str(fu.get("dependency_followup_id") or "").strip() or None
        dep_fact_id = str(fu.get("dependency_fact_id") or "").strip() or None
        cond = fu.get("condition") if isinstance(fu.get("condition"), dict) else {}
        dep_rule = cond.get("dependency") if isinstance(cond.get("dependency"), dict) else None

        if dep_fid is not None and self._has_dependency_cycle(fid, ctx=ctx):
            return self._transition_with_cas(
                fu=fu,
                new_status="needs_recheck",
                action_name="dependency_cycle_detected",
                event_type="DEPENDENCY_CYCLE_DETECTED",
                reason="dependency_cycle_detected",
                ctx=ctx,
                curator_log_id=curator_log_id,
                detail={"dependency_followup_id": dep_fid},
                now=now_dt,
            )

        dep_fu_satisfied = True
        if dep_fid is not None:
            dep_fu = self.store.get_followup(dep_fid, ctx=ctx)
            if dep_fu is None or dep_fu["status"] in {"cancelled", "expired"}:
                return self._transition_with_cas(
                    fu=fu,
                    new_status="needs_recheck",
                    action_name="dependency_terminated",
                    event_type="DEPENDENCY_TERMINATED",
                    reason="dependency_followup_terminated",
                    ctx=ctx,
                    curator_log_id=curator_log_id,
                    detail={
                        "dependency_followup_id": dep_fid,
                        "dependency_status": dep_fu["status"] if dep_fu else "missing",
                    },
                    now=now_dt,
                )
            dep_fu_satisfied = dep_fu["status"] == "completed"

        dep_fact_satisfied = True
        if dep_fact_id is not None:
            dep_link_rev: Optional[int] = None
            for link in self.store.get_fact_links(fid, ctx=ctx):
                if link["role"] == "dependency" and link["fact_id"] == dep_fact_id:
                    dep_link_rev = int(link["fact_revision"])
                    break
            dep_snap = self.astakos_client.get_fact_lineage_snapshot(
                dep_fact_id,
                ctx,
                delivery_channel=deliv_ch,
            )
            if dep_snap is None or dep_snap["status"] in {"forgotten", "archived", "revoked"}:
                return self._transition_with_cas(
                    fu=fu,
                    new_status="needs_recheck",
                    action_name="dependency_invalidated",
                    event_type="DEPENDENCY_FACT_INVALIDATED",
                    reason="dependency_fact_invalidated",
                    ctx=ctx,
                    curator_log_id=curator_log_id,
                    detail={
                        "dependency_fact_id": dep_fact_id,
                        "dependency_fact_status": dep_snap["status"] if dep_snap else "missing",
                    },
                    now=now_dt,
                )

            if dep_rule is None:
                dep_expired = bool(
                    dep_snap.get("valid_until")
                    and not is_interval_current(str(dep_snap.get("valid_from") or ""), dep_snap.get("valid_until"), now_dt)
                )
                dep_rev = int(dep_snap.get("revision") or 1)
                if dep_snap["status"] == "superseded" or dep_expired or (dep_link_rev is not None and dep_rev > dep_link_rev):
                    return self._transition_with_cas(
                        fu=fu,
                        new_status="needs_recheck",
                        action_name="dependency_changed",
                        event_type="DEPENDENCY_FACT_CHANGED",
                        reason="dependency_fact_changed",
                        ctx=ctx,
                        curator_log_id=curator_log_id,
                        detail={
                            "dependency_fact_id": dep_fact_id,
                            "dependency_fact_status": dep_snap["status"],
                            "dependency_revision": dep_rev,
                            "expected_revision": dep_link_rev,
                        },
                        now=now_dt,
                    )
                dep_fact_satisfied = dep_fid is not None
            else:
                # Explicit structured condition dependency: inspect active replacement if superseded
                eval_snap: Optional[Dict[str, Any]] = dep_snap
                if dep_snap["status"] == "superseded":
                    dep_frontier = self._resolve_lineage_frontier(
                        dep_snap,
                        ctx=ctx,
                        delivery_channel=deliv_ch,
                        now_dt=now_dt,
                    )
                    dep_cands = dep_frontier["active_candidates"]
                    if len(dep_cands) == 1 and not dep_frontier["ambiguous"] and not dep_frontier["inaccessible_leaves"]:
                        eval_snap = next(iter(dep_cands.values()))
                    elif dep_frontier["forgotten_leaves"] or dep_frontier["revoked_leaves"] or dep_frontier["inaccessible_leaves"]:
                        return self._transition_with_cas(
                            fu=fu,
                            new_status="needs_recheck",
                            action_name="dependency_invalidated",
                            event_type="DEPENDENCY_FACT_INVALIDATED",
                            reason="dependency_fact_invalidated",
                            ctx=ctx,
                            curator_log_id=curator_log_id,
                            detail={"dependency_fact_id": dep_fact_id},
                            now=now_dt,
                        )
                    else:
                        return self._transition_with_cas(
                            fu=fu,
                            new_status="needs_recheck",
                            action_name="dependency_changed",
                            event_type="DEPENDENCY_FACT_CHANGED",
                            reason="dependency_fact_ambiguous",
                            ctx=ctx,
                            curator_log_id=curator_log_id,
                            detail={"dependency_fact_id": dep_fact_id},
                            now=now_dt,
                        )
                if eval_snap is None or eval_snap["status"] != "active":
                    return "noop", None
                if not is_interval_current(
                    str(eval_snap.get("valid_from") or ""),
                    eval_snap.get("valid_until"),
                    now_dt,
                ):
                    return "noop", None
                dep_fact_satisfied, _ = evaluate_dependency_rule(dep_rule, eval_snap.get("structured_value"))

        if primary_future_valid:
            return "noop", None

        if (dep_fid is not None or dep_fact_id is not None) and dep_fu_satisfied and dep_fact_satisfied:
            unblock_ev = "DEPENDENCY_CONDITION_SATISFIED" if (dep_rule is not None and dep_fact_id is not None) else "DEPENDENCY_UNBLOCKED"
            unblock_reason = "dependency_condition_satisfied" if (dep_rule is not None and dep_fact_id is not None) else "dependency_followup_completed"
            return self._transition_with_cas(
                fu=fu,
                new_status="active",
                action_name="dependency_unblocked",
                event_type=unblock_ev,
                reason=unblock_reason,
                ctx=ctx,
                curator_log_id=curator_log_id,
                detail={
                    **({"dependency_followup_id": dep_fid} if dep_fid else {}),
                    **({"dependency_fact_id": dep_fact_id} if dep_fact_id else {}),
                },
                now=now_dt,
            )

        if dep_fid is None and dep_fact_id is None:
            # Unblock follow-up previously blocked solely due to future valid_from
            return self._transition_with_cas(
                fu=fu,
                new_status="active",
                action_name="fact_became_valid",
                event_type="FACT_BECAME_VALID",
                reason="bound_fact_valid_from_reached",
                ctx=ctx,
                curator_log_id=curator_log_id,
                detail={"bound_fact_id": fu["bound_fact_id"]},
                now=now_dt,
            )
        return "noop", None

    def _reconcile_followup_once(
        self,
        followup_id: str,
        *,
        ctx: BridgeAccessContext,
        curator_log_id: Optional[int],
        restore_detected: bool,
        now_dt: datetime,
        revoked_log_ts: Optional[str] = None,
    ) -> Tuple[str, Optional[ReconcileAction]]:
        fu = self.store.get_followup(followup_id, ctx=ctx)
        if fu is None:
            return "noop", None
        old_status = str(fu["status"])
        if old_status in TERMINAL_STATUSES:
            return "noop", None

        now_iso = utc_now(now_dt)
        bound_fact_id = str(fu["bound_fact_id"])
        if ctx.scheduled_review_only and any(
            fu[key] and fu[key] not in ctx.scheduled_fact_ids
            for key in ("bound_fact_id", "dependency_fact_id")
        ):
            return "deferred", None
        deliv_ch = str(fu["delivery_channel"])
        has_restore_hold = self.store.has_pending_restore_divergence(followup_id, ctx=ctx)
        snap = self.astakos_client.get_fact_lineage_snapshot(
            bound_fact_id,
            ctx,
            delivery_channel=deliv_ch,
        )

        # uncertain_sent MUST NEVER be reactivated or rebound; only explicit FORGET/purge closes it.
        if old_status == "uncertain_sent":
            if snap is None:
                if has_restore_hold:
                    return "noop", None
                if restore_detected:
                    return self._transition_with_cas(
                        fu=fu,
                        new_status="uncertain_sent",
                        action_name="restore_divergence_uncertain_hold",
                        event_type="ASTAKOS_RESTORE_DETECTED",
                        reason="astakos_backup_restore_divergence",
                        ctx=ctx,
                        curator_log_id=curator_log_id,
                        detail={"old_fact_id": bound_fact_id},
                        record_event_if_same_status=True,
                        now=now_dt,
                    )
                return self._transition_with_cas(
                    fu=fu,
                    new_status="cancelled",
                    action_name="cancelled_missing_or_revoked",
                    event_type="FACT_MISSING_OR_REVOKED",
                    reason="bound_fact_missing_or_unauthorized",
                    ctx=ctx,
                    curator_log_id=curator_log_id,
                    detail={"old_fact_id": bound_fact_id},
                    now=now_dt,
                )
            if snap["status"] == "forgotten":
                return self._transition_with_cas(
                    fu=fu,
                    new_status="cancelled",
                    action_name="cancelled_forgotten",
                    event_type="FACT_FORGOTTEN",
                    reason="bound_fact_forgotten",
                    ctx=ctx,
                    curator_log_id=curator_log_id,
                    detail={"old_fact_id": bound_fact_id},
                    now=now_dt,
                )
            return "noop", None

        if snap is None:
            if has_restore_hold:
                return "noop", None
            if restore_detected:
                return self._transition_with_cas(
                    fu=fu,
                    new_status="needs_recheck",
                    action_name="restore_divergence_recheck",
                    event_type="ASTAKOS_RESTORE_DETECTED",
                    reason="astakos_backup_restore_divergence",
                    ctx=ctx,
                    curator_log_id=curator_log_id,
                    detail={"old_fact_id": bound_fact_id},
                    record_event_if_same_status=True,
                    now=now_dt,
                )
            return self._transition_with_cas(
                fu=fu,
                new_status="cancelled",
                action_name="cancelled_missing_or_revoked",
                event_type="FACT_MISSING_OR_REVOKED",
                reason="bound_fact_missing_or_unauthorized",
                ctx=ctx,
                curator_log_id=curator_log_id,
                detail={"old_fact_id": bound_fact_id},
                now=now_dt,
            )

        snap_status = str(snap.get("status") or "")
        if snap_status == "forgotten":
            return self._transition_with_cas(
                fu=fu,
                new_status="cancelled",
                action_name="cancelled_forgotten",
                event_type="FACT_FORGOTTEN",
                reason="bound_fact_forgotten",
                ctx=ctx,
                curator_log_id=curator_log_id,
                detail={"old_fact_id": bound_fact_id},
                now=now_dt,
            )

        snap_rev = int(snap.get("revision") or 1)
        if snap_rev < int(fu["bound_revision"]):
            if has_restore_hold:
                return "noop", None
            return self._transition_with_cas(
                fu=fu,
                new_status="needs_recheck",
                action_name="restore_divergence_recheck",
                event_type="ASTAKOS_RESTORE_DETECTED",
                reason="astakos_backup_restore_revision_regression",
                ctx=ctx,
                curator_log_id=curator_log_id,
                detail={"old_fact_id": bound_fact_id, "bridge_revision": int(fu["bound_revision"]), "astakos_revision": snap_rev},
                record_event_if_same_status=True,
                now=now_dt,
            )

        if has_restore_hold:
            return "noop", None
        if snap_status == "revoked":
            return self._transition_with_cas(
                fu=fu,
                new_status="cancelled",
                action_name="cancelled_revoked",
                event_type="FACT_REVOKED",
                reason="bound_fact_revoked",
                ctx=ctx,
                curator_log_id=curator_log_id,
                detail={"old_fact_id": bound_fact_id},
                now=now_dt,
            )
        if snap_status == "active" and revoked_log_ts is not None:
            revoked_dt = _parse_utc_dt(revoked_log_ts)
            created_dt = _parse_utc_dt(fu.get("created_at_utc"))
            was_revoked_after_creation = (
                revoked_dt > created_dt
                if (revoked_dt is not None and created_dt is not None)
                else (snap_rev > int(fu["bound_revision"]))
            )
            if was_revoked_after_creation:
                return self._transition_with_cas(
                    fu=fu,
                    new_status="cancelled",
                    action_name="cancelled_revoked",
                    event_type="FACT_REVOKED",
                    reason="bound_fact_revoked_then_restored",
                    ctx=ctx,
                    curator_log_id=curator_log_id,
                    detail={"old_fact_id": bound_fact_id},
                    now=now_dt,
                )
        if snap_status == "archived":
            return self._transition_with_cas(
                fu=fu,
                new_status="expired",
                action_name="expired_archived",
                event_type="FACT_ARCHIVED",
                reason="bound_fact_archived",
                ctx=ctx,
                curator_log_id=curator_log_id,
                detail={"old_fact_id": bound_fact_id},
                now=now_dt,
            )
        if snap_status == "superseded":
            return self._reconcile_superseded(
                fu=fu,
                snap=snap,
                ctx=ctx,
                curator_log_id=curator_log_id,
                now_dt=now_dt,
            )
        if snap_status != "active":
            return self._transition_with_cas(
                fu=fu,
                new_status="cancelled",
                action_name="cancelled_missing_or_revoked",
                event_type="FACT_MISSING_OR_REVOKED",
                reason=f"bound_fact_unexpected_status:{snap_status}",
                ctx=ctx,
                curator_log_id=curator_log_id,
                detail={"old_fact_id": bound_fact_id},
                now=now_dt,
            )

        # Independent temporal checks: valid_from (even without valid_until), valid_until, deadline_utc
        vf_dt = _parse_utc_dt(snap.get("valid_from"))
        vu_dt = _parse_utc_dt(snap.get("valid_until"))
        primary_future_valid = bool(vf_dt is not None and vf_dt > now_dt)

        # Compute same-ID drift before enforcing expiry equality so an already-stale
        # Bridge binding reconciles/rebinds cleanly instead of livelocking on
        # bound_fact_changed_before_expiry.
        snap_sha = str(snap.get("content_sha256") or "")
        snap_struct_sha = str(snap.get("structured_sha256") or "")
        snap_slot = str(snap.get("slot_key") or "").strip()
        snap_vis = normalize_visibility(snap.get("visibility"), snap.get("scope"))
        snap_app_ch, _ = _norm_fact_channel(snap.get("applicable_channel"))
        snap_origin_ch = str(snap.get("origin_channel") or "").strip().lower()
        snap_entity = str(snap.get("entity") or "").strip()
        snap_attr = str(snap.get("attribute") or "").strip()
        snap_vf_iso = vf_dt.isoformat() if vf_dt is not None else None
        snap_vu_iso = vu_dt.isoformat() if vu_dt is not None else None

        non_vf_drifted = (
            snap_rev != int(fu["bound_revision"])
            or snap_sha != str(fu["bound_content_sha256"])
            or (bool(fu.get("bound_structured_sha256")) and snap_struct_sha != str(fu.get("bound_structured_sha256") or ""))
            or (not fu.get("bound_structured_sha256") and bool(snap.get("structured_value")))
            or snap_vu_iso != fu.get("bound_valid_until_utc")
            or snap_slot != str(fu.get("bound_slot_key") or "")
            or snap_vis != str(fu["visibility"])
            or snap_app_ch != fu.get("applicable_channel")
            or snap_origin_ch != str(fu.get("origin_channel") or "")
            or snap_entity != str(fu.get("bound_entity") or "")
            or snap_attr != str(fu.get("bound_attribute") or "")
        )
        vf_drifted = fu.get("bound_valid_from_utc") is not None and snap_vf_iso != fu.get("bound_valid_from_utc")

        # Check valid_until expiration first (rebind_followup refuses already-expired
        # facts), verifying against the exact snapshot read above so an already-drifted
        # expired fact does not livelock while concurrent writes still reject and retry.
        if vu_dt is not None and vu_dt <= now_dt:
            return self._transition_with_cas(
                fu=fu,
                new_status="expired",
                action_name="expired_valid_until",
                event_type="FACT_VALIDITY_EXPIRED",
                reason="bound_fact_valid_until_passed",
                ctx=ctx,
                curator_log_id=curator_log_id,
                detail={"old_fact_id": bound_fact_id, "valid_until": str(snap.get("valid_until"))},
                verify_bound_fact_unchanged=True,
                expected_fact_snapshot={
                    "revision": snap_rev,
                    "content_sha256": snap_sha,
                    "structured_sha256": snap_struct_sha,
                },
                now=now_dt,
            )

        if non_vf_drifted:
            return self._evaluate_and_rebind(
                fu=fu,
                old_snap=snap,
                target=snap,
                ctx=ctx,
                default_event_type="FACT_CONTENT_DRIFT",
                default_action_name="content_drift_recheck",
                default_reason="same_id_content_or_metadata_drift",
                previous_link_role="previous_version",
                intermediate_fact_ids=(),
                curator_log_id=curator_log_id,
                now_dt=now_dt,
                extra_detail={"reason": "same_id_content_or_metadata_drift"},
            )

        if fu.get("deadline_utc") and str(fu["deadline_utc"]) <= now_iso:
            return self._transition_with_cas(
                fu=fu,
                new_status="expired",
                action_name="expired_deadline",
                event_type="DEADLINE_EXPIRED",
                reason="followup_deadline_passed",
                ctx=ctx,
                curator_log_id=curator_log_id,
                detail={"old_fact_id": bound_fact_id, "deadline_utc": str(fu["deadline_utc"])},
                verify_bound_fact_unchanged=True,
                now=now_dt,
            )

        cond = fu.get("condition") if isinstance(fu.get("condition"), dict) else {}
        if event_policy_expired(cond, now_dt):
            return self._transition_with_cas(
                fu=fu,
                new_status="expired",
                action_name="expired_event_policy",
                event_type="EVENT_POLICY_EXPIRED",
                reason="event_policy_boundary_passed",
                ctx=ctx,
                curator_log_id=curator_log_id,
                detail={
                    "old_fact_id": bound_fact_id,
                    "event_policy_expiry": str(cond.get("event_policy_expiry") or ""),
                },
                verify_bound_fact_unchanged=True,
                now=now_dt,
            )

        if primary_future_valid:
            if old_status == "active":
                return self._transition_with_cas(
                    fu=fu,
                    new_status="blocked",
                    action_name="blocked_future_valid",
                    event_type="FACT_FUTURE_VALID",
                    reason="bound_fact_not_yet_valid",
                    ctx=ctx,
                    curator_log_id=curator_log_id,
                    detail={"old_fact_id": bound_fact_id, "valid_from": str(snap.get("valid_from") or "")},
                    now=now_dt,
                )
            return "noop", None

        if old_status == "blocked":
            if vf_drifted and not fu.get("dependency_followup_id") and not fu.get("dependency_fact_id"):
                res = self.store.rebind_followup(
                    fu["id"],
                    bound_fact_id,
                    ctx=ctx,
                    actor="reconciler",
                    event_type="FACT_BECAME_VALID",
                    new_status="active",
                    reason="bound_fact_valid_from_reached",
                    curator_log_id=curator_log_id,
                    expected_target_revision=snap_rev,
                    expected_target_sha256=snap_sha,
                    expected_target_structured_sha256=snap_struct_sha,
                    astakos_client=self.astakos_client,
                    now=now_dt,
                    **_cas_kwargs(fu),
                )
                return self._apply_store_mutation_res(
                    res=res,
                    fu=fu,
                    action_name="fact_became_valid",
                    new_fact_id=bound_fact_id,
                    reason="bound_fact_valid_from_reached",
                    curator_log_id=curator_log_id,
                )
            return self._reconcile_blocked_dependencies(
                fu=fu,
                ctx=ctx,
                curator_log_id=curator_log_id,
                now_dt=now_dt,
                primary_future_valid=primary_future_valid,
            )

        if vf_drifted:
            return self._evaluate_and_rebind(
                fu=fu,
                old_snap=snap,
                target=snap,
                ctx=ctx,
                default_event_type="FACT_CONTENT_DRIFT",
                default_action_name="content_drift_recheck",
                default_reason="same_id_content_or_metadata_drift",
                previous_link_role="previous_version",
                intermediate_fact_ids=(),
                curator_log_id=curator_log_id,
                now_dt=now_dt,
                extra_detail={"reason": "same_id_content_or_metadata_drift"},
            )

        # Configurable automatic inactivity cleanup: never infer completion from time,
        # and never expire uncertain_sent, blocked, needs_rebind_review, proposed, restore holds,
        # active leases, or follow-ups whose scheduled evaluation, hard deadline, or event policy
        # boundary is still in the future.
        if self.cleanup_policy.enabled and old_status in {"active", "needs_recheck"}:
            tier, threshold_days = self.cleanup_policy.threshold_for(cond)
            if threshold_days > 0:
                next_eval_dt = _parse_utc_dt(fu.get("next_eval_at_utc"))
                deadline_dt = _parse_utc_dt(fu.get("deadline_utc"))
                policy_exp_dt = _parse_utc_dt(cond.get("event_policy_expiry"))
                if (
                    (next_eval_dt is None or next_eval_dt <= now_dt)
                    and (deadline_dt is None or deadline_dt <= now_dt)
                    and (policy_exp_dt is None or policy_exp_dt <= now_dt)
                ):
                    activity_pts = [
                        dt
                        for dt in (
                            _parse_utc_dt(fu.get("last_sent_at_utc")),
                            _parse_utc_dt(fu.get("updated_at_utc")),
                            _parse_utc_dt(fu.get("created_at_utc")),
                            next_eval_dt,
                            deadline_dt,
                        )
                        if dt is not None
                    ]
                    if activity_pts:
                        last_activity_dt = max(activity_pts)
                        if (now_dt - last_activity_dt) >= timedelta(days=threshold_days):
                            return self._transition_with_cas(
                                fu=fu,
                                new_status="expired",
                                action_name=f"expired_stale_{tier}",
                                event_type="STALE_INACTIVITY_EXPIRED",
                                reason=f"stale_{tier}_inactive",
                                ctx=ctx,
                                curator_log_id=curator_log_id,
                                detail={
                                    "old_fact_id": bound_fact_id,
                                    "cleanup_tier": tier,
                                    "inactivity_days": threshold_days,
                                },
                                verify_bound_fact_unchanged=True,
                                now=now_dt,
                            )
        return "noop", None

    def reconcile_followup(
        self,
        followup_id: str,
        *,
        ctx: BridgeAccessContext,
        curator_log_id: Optional[int] = None,
        restore_detected: bool = False,
        now: Optional[datetime] = None,
    ) -> Optional[ReconcileAction]:
        """Reconcile a single authorized open follow-up deterministically with 1 CAS retry."""
        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_dt = now_dt.astimezone(timezone.utc)

        for attempt in range(2):
            try:
                _status, action = self._reconcile_followup_once(
                    followup_id,
                    ctx=ctx,
                    curator_log_id=curator_log_id,
                    restore_detected=restore_detected,
                    now_dt=now_dt,
                )
                return action
            except _TransientReconcileConflict:
                if attempt == 0:
                    continue
                raise
        return None

    def reconcile(
        self,
        *,
        ctx: BridgeAccessContext,
        reclaim_leases: bool = True,
        batch_limit: int = 200,
        followup_page_size: int = 100,
        now: Optional[datetime] = None,
    ) -> ReconcileReport:
        """Run one deterministic, paginated, crash-safe incremental reconciliation pass."""
        if not ctx.profile_id or not ctx.owner_user_id or _norm_channel(ctx.verified_channel) is None:
            return ReconcileReport(
                processed_followups=0,
                curator_entries_scanned=0,
                leases_reclaimed=0,
                cursor_before=0,
                cursor_after=0,
                actions=[],
                errors=[{"reason": "unauthorized_context"}],
            )

        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_dt = now_dt.astimezone(timezone.utc)

        cursor_key = self._cursor_key(ctx)
        seq_key = self._mutation_seq_key(ctx)
        cursor_before = int(self.store.get_cursor(cursor_key) or "0")
        raw_prev_seq = self.store.get_cursor(seq_key)
        prev_seq = int(raw_prev_seq) if raw_prev_seq is not None else None

        leases_reclaimed = 0
        if reclaim_leases:
            leases_reclaimed = self.store.reclaim_expired_leases(
                now=now_dt, defer_dispatched_reservations=ctx.scheduled_review_only,
            )

        entries_scanned = 0
        log_by_fact: Dict[str, int] = {}
        revoked_in_log: Dict[str, str] = {}
        scan_cursor = cursor_before
        restore_detected = False
        cur_mseq = 0
        errors: List[Dict[str, Any]] = []

        try:
            cur_mseq = self.astakos_client.get_mutation_seq()
            max_log_id = self.astakos_client.get_max_curator_log_id(ctx.profile_id)
            if (prev_seq is not None and cur_mseq < prev_seq) or (max_log_id < cursor_before):
                restore_detected = True
                scan_cursor = 0

            while True:
                page = self.astakos_client.read_curator_log_since(
                    scan_cursor,
                    ctx=ctx,
                    limit=batch_limit,
                )
                for entry in page.entries:
                    entries_scanned += 1
                    tid = str(entry.get("target_id") or "").strip()
                    if tid:
                        log_by_fact[tid] = int(entry["id"])
                        if entry.get("action") == "REVOKE":
                            revoked_in_log[tid] = str(entry.get("ts") or "")
                if page.next_cursor_id <= scan_cursor:
                    break
                scan_cursor = page.next_cursor_id
                if not page.has_more:
                    break
        except (AstakosReadOnlyError, sqlite3.Error) as exc:
            return ReconcileReport(
                processed_followups=0,
                curator_entries_scanned=entries_scanned,
                leases_reclaimed=leases_reclaimed,
                cursor_before=cursor_before,
                cursor_after=cursor_before,
                actions=[],
                errors=[{"stage": "scan", "error": str(exc)}],
                restore_detected=restore_detected,
            )

        # Keyset-paginate ALL authorized open follow-ups (no 500-row ceiling)
        actions: List[ReconcileAction] = []
        processed = 0
        deferred_count = 0
        after_id = ""
        page_size = max(1, min(500, int(followup_page_size)))

        while True:
            page_rows = self.store.list_open_followups_page(
                ctx=ctx,
                after_id=after_id,
                limit=page_size,
            )
            if not page_rows:
                break
            for fu in page_rows:
                processed += 1
                log_id = log_by_fact.get(str(fu["bound_fact_id"]))
                try:
                    status_tag: Optional[str] = None
                    act: Optional[ReconcileAction] = None
                    for attempt in range(2):
                        try:
                            status_tag, act = self._reconcile_followup_once(
                                fu["id"],
                                ctx=ctx,
                                curator_log_id=log_id,
                                restore_detected=restore_detected,
                                now_dt=now_dt,
                                revoked_log_ts=revoked_in_log.get(str(fu["bound_fact_id"])),
                            )
                            break
                        except _TransientReconcileConflict:
                            if attempt == 0:
                                continue
                            raise
                    if status_tag == "deferred":
                        deferred_count += 1
                    elif act is not None:
                        actions.append(act)
                except (AstakosReadOnlyError, sqlite3.Error, RuntimeError) as exc:
                    errors.append({"followup_id": fu["id"], "error": str(exc)})
            after_id = str(page_rows[-1]["id"])
            if len(page_rows) < page_size:
                break

        cursor_after = cursor_before
        if not errors and deferred_count == 0:
            checkpoint_cursor = scan_cursor
            if scan_cursor > cursor_before or restore_detected or raw_prev_seq is None or cur_mseq != prev_seq:
                eff_c, _ = self.store.checkpoint_reconcile_cursors(
                    cursor_key=cursor_key,
                    cursor_value=checkpoint_cursor,
                    seq_key=seq_key,
                    seq_value=cur_mseq,
                    allow_reset=restore_detected,
                    expected_cursor=cursor_before if restore_detected else None,
                    expected_seq=prev_seq if restore_detected else None,
                    now=now_dt,
                )
                cursor_after = eff_c
            else:
                cursor_after = cursor_before

        return ReconcileReport(
            processed_followups=processed,
            curator_entries_scanned=entries_scanned,
            leases_reclaimed=leases_reclaimed,
            cursor_before=cursor_before,
            cursor_after=cursor_after,
            actions=actions,
            errors=errors,
            restore_detected=restore_detected,
            deferred_count=deferred_count,
        )

    def _plan_manual_rebind_schedule(
        self,
        *,
        fu: Dict[str, Any],
        target: Dict[str, Any],
        old_snap: Optional[Dict[str, Any]],
        requested_status: str,
        default_event_type: str,
        reschedule_event_type: str,
        recheck_event_type: str,
        future_valid_event_type: str,
        now_dt: datetime,
    ) -> Dict[str, Any]:
        vu_dt = _parse_utc_dt(target.get("valid_until"))
        if vu_dt is not None and vu_dt <= now_dt:
            return {
                "new_status": "expired",
                "event_type": "FACT_VALIDITY_EXPIRED",
                "reason": "bound_fact_valid_until_passed",
                "next_eval_at_utc": None,
                "deadline_utc": None,
                "detail": {"valid_until": str(target.get("valid_until") or "")},
            }

        vf_dt = _parse_utc_dt(target.get("valid_from"))
        if vf_dt is not None and vf_dt > now_dt:
            return {
                "new_status": "blocked",
                "event_type": future_valid_event_type,
                "reason": "bound_fact_not_yet_valid",
                "next_eval_at_utc": None,
                "deadline_utc": None,
                "detail": {"valid_from": str(target.get("valid_from") or "")},
            }

        cond = fu.get("condition") if isinstance(fu.get("condition"), dict) else {}
        binding_rule = cond.get("binding") if isinstance(cond.get("binding"), dict) else None
        if binding_rule is None:
            return {
                "new_status": requested_status,
                "event_type": default_event_type,
                "reason": "",
                "next_eval_at_utc": None,
                "deadline_utc": None,
                "detail": {},
            }

        decision = evaluate_binding_rule(
            binding_rule,
            target.get("structured_value"),
            previous_structured_value=(old_snap or {}).get("structured_value"),
            followup_timezone=str(fu.get("timezone") or "UTC"),
            now_dt=now_dt,
            tz_validator=validate_timezone,
        )
        outcome = str(decision["outcome"])
        eff_reason = str(decision.get("reason") or "")
        detail_extra = dict(decision.get("detail") or {})

        if outcome == "reschedule":
            return {
                "new_status": requested_status,
                "event_type": reschedule_event_type,
                "reason": eff_reason,
                "next_eval_at_utc": str(decision["next_eval_at_utc"]),
                "deadline_utc": str(decision["deadline_utc"]) if decision.get("deadline_utc") else None,
                "detail": detail_extra,
            }
        if outcome == "active":
            return {
                "new_status": requested_status,
                "event_type": default_event_type,
                "reason": eff_reason,
                "next_eval_at_utc": None,
                "deadline_utc": None,
                "detail": detail_extra,
            }
        if outcome == "complete":
            return {
                "new_status": "completed",
                "event_type": "STRUCTURED_STATUS_COMPLETED",
                "reason": eff_reason,
                "next_eval_at_utc": None,
                "deadline_utc": None,
                "detail": detail_extra,
            }
        if outcome == "cancel":
            return {
                "new_status": "cancelled",
                "event_type": "STRUCTURED_STATUS_CANCELLED",
                "reason": eff_reason,
                "next_eval_at_utc": None,
                "deadline_utc": None,
                "detail": detail_extra,
            }
        if outcome == "expired":
            return {
                "new_status": "expired",
                "event_type": "DEADLINE_EXPIRED",
                "reason": eff_reason,
                "next_eval_at_utc": str(decision["next_eval_at_utc"]) if decision.get("next_eval_at_utc") else None,
                "deadline_utc": str(decision["deadline_utc"]) if decision.get("deadline_utc") else None,
                "detail": detail_extra,
            }
        return {
            "new_status": "needs_recheck",
            "event_type": recheck_event_type,
            "reason": eff_reason or "binding_field_missing_or_invalid",
            "next_eval_at_utc": None,
            "deadline_utc": None,
            "detail": detail_extra,
        }

    def resolve_rebind_review(
        self,
        followup_id: str,
        target_fact_id: str,
        *,
        ctx: BridgeAccessContext,
        actor: str = "user_tool",
        target_status: str = "active",
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Explicitly resolve a needs_rebind_review follow-up onto a verified lineage candidate."""
        clean_target = str(target_fact_id or "").strip() if isinstance(target_fact_id, str) else ""
        if not clean_target:
            return {"status": "rejected", "reason": "invalid_fact_id"}
        if target_status not in {"active", "blocked", "needs_recheck"}:
            return {"status": "rejected", "reason": "invalid_status"}

        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_dt = now_dt.astimezone(timezone.utc)

        fu = self.store.get_followup(followup_id, ctx=ctx)
        if fu is None:
            return {"status": "rejected", "reason": "not_found"}
        if fu["status"] != "needs_rebind_review":
            return {"status": "rejected", "reason": "followup_not_in_rebind_review"}

        links = self.store.get_fact_links(followup_id, ctx=ctx)
        split_candidates = {l["fact_id"] for l in links if l["role"] == "split_candidate"}
        if split_candidates and clean_target not in split_candidates:
            return {"status": "rejected", "reason": "target_not_in_split_candidates"}

        # Live lineage check: ensure clean_target is an actual authorized descendant of bound_fact_id
        snap = self.astakos_client.get_fact_lineage_snapshot(
            str(fu["bound_fact_id"]),
            ctx,
            delivery_channel=str(fu["delivery_channel"]),
        )
        if snap is None:
            return {"status": "rejected", "reason": "bound_fact_missing_or_unauthorized"}
        frontier = self._resolve_lineage_frontier(
            snap,
            ctx=ctx,
            delivery_channel=str(fu["delivery_channel"]),
            now_dt=now_dt,
        )
        valid_descendants = set(frontier["active_candidates"].keys())
        if clean_target not in valid_descendants:
            return {"status": "rejected", "reason": "target_not_valid_descendant"}

        target = frontier["active_candidates"][clean_target]
        plan = self._plan_manual_rebind_schedule(
            fu=fu,
            target=target,
            old_snap=snap,
            requested_status=target_status,
            default_event_type="REBIND_RESOLVED",
            reschedule_event_type="REBIND_RESOLVED_RESCHEDULED",
            recheck_event_type="REBIND_RESOLVED_NEEDS_RECHECK",
            future_valid_event_type="REBIND_RESOLVED_FUTURE_VALID",
            now_dt=now_dt,
        )
        detail = {
            **plan["detail"],
            "resolved_split_candidates": sorted(split_candidates or valid_descendants),
        }
        return self.store.rebind_followup(
            followup_id,
            clean_target,
            ctx=ctx,
            actor=actor,
            event_type=plan["event_type"],
            new_status=plan["new_status"],
            previous_link_role="previous_version",
            intermediate_fact_ids=frontier["intermediate_nodes"],
            reason=plan["reason"],
            detail=detail,
            next_eval_at_utc=plan["next_eval_at_utc"],
            deadline_utc=plan["deadline_utc"],
            expected_bound_fact_id=str(fu["bound_fact_id"]),
            expected_bound_revision=int(fu["bound_revision"]),
            expected_status="needs_rebind_review",
            expected_state_version=int(fu.get("state_version") or 1),
            expected_target_revision=int(target["revision"]),
            expected_target_sha256=str(target["content_sha256"]),
            expected_target_structured_sha256=str(target["structured_sha256"]),
            respect_active_lease=True,
            astakos_client=self.astakos_client,
            now=now_dt,
        )

    def resolve_restore_divergence(
        self,
        followup_id: str,
        *,
        ctx: BridgeAccessContext,
        resolution: str = "reverify",
        target_fact_id: Optional[str] = None,
        actor: str = "user_tool",
        target_status: str = "active",
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Explicitly resolve an ASTAKOS_RESTORE_DETECTED divergence hold."""
        clean_res = str(resolution or "").strip().lower()
        if clean_res not in {"reverify", "rebind", "cancel"}:
            return {"status": "rejected", "reason": "invalid_resolution"}
        if target_status not in {"active", "blocked", "needs_recheck"}:
            return {"status": "rejected", "reason": "invalid_status"}

        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_dt = now_dt.astimezone(timezone.utc)

        fu = self.store.get_followup(followup_id, ctx=ctx)
        if fu is None:
            return {"status": "rejected", "reason": "not_found"}
        if not self.store.has_pending_restore_divergence(followup_id, ctx=ctx):
            return {"status": "rejected", "reason": "no_pending_restore_divergence"}

        if clean_res == "cancel":
            return self.store.transition_status(
                followup_id,
                "cancelled",
                ctx=ctx,
                actor=actor,
                event_type="RESTORE_DIVERGENCE_CANCELLED",
                reason="restore_divergence_cancelled_by_user",
                detail={"old_fact_id": str(fu["bound_fact_id"])},
                respect_active_lease=True,
                now=now_dt,
                **_cas_kwargs(fu),
            )

        if str(fu["status"]) == "uncertain_sent":
            return {"status": "rejected", "reason": "uncertain_sent_requires_manual_cancel"}

        if clean_res == "reverify":
            snap = self.astakos_client.get_fact_lineage_snapshot(
                str(fu["bound_fact_id"]),
                ctx,
                delivery_channel=str(fu["delivery_channel"]),
            )
            if snap is None or str(snap.get("status") or "") != "active":
                return {"status": "rejected", "reason": "restore_divergence_still_present"}
            if int(snap.get("revision") or 1) < int(fu["bound_revision"]):
                return {"status": "rejected", "reason": "restore_divergence_still_present"}
            target = snap
        else:
            clean_target = str(target_fact_id or "").strip() if isinstance(target_fact_id, str) else ""
            if not clean_target:
                return {"status": "rejected", "reason": "invalid_fact_id"}
            target = self.astakos_client.get_fact_lineage_snapshot(
                clean_target,
                ctx,
                delivery_channel=str(fu["delivery_channel"]),
            )
            if target is None or str(target.get("status") or "") != "active":
                return {"status": "rejected", "reason": "target_fact_missing_or_unauthorized"}

        plan = self._plan_manual_rebind_schedule(
            fu=fu,
            target=target,
            old_snap=None,
            requested_status=target_status,
            default_event_type="RESTORE_DIVERGENCE_RESOLVED",
            reschedule_event_type="RESTORE_DIVERGENCE_RESOLVED",
            recheck_event_type="RESTORE_DIVERGENCE_RESOLVED_NEEDS_RECHECK",
            future_valid_event_type="RESTORE_DIVERGENCE_RESOLVED_FUTURE_VALID",
            now_dt=now_dt,
        )
        detail = {
            **plan["detail"],
            "resolution": clean_res,
        }
        return self.store.rebind_followup(
            followup_id,
            str(target["id"]),
            ctx=ctx,
            actor=actor,
            event_type=plan["event_type"],
            new_status=plan["new_status"],
            previous_link_role="previous_version",
            reason=plan["reason"] or f"restore_divergence_{clean_res}",
            detail=detail,
            next_eval_at_utc=plan["next_eval_at_utc"],
            deadline_utc=plan["deadline_utc"],
            expected_bound_fact_id=str(fu["bound_fact_id"]),
            expected_bound_revision=int(fu["bound_revision"]),
            expected_status=str(fu["status"]),
            expected_state_version=int(fu.get("state_version") or 1),
            expected_target_revision=int(target["revision"]),
            expected_target_sha256=str(target["content_sha256"]),
            expected_target_structured_sha256=str(target["structured_sha256"]),
            respect_active_lease=True,
            astakos_client=self.astakos_client,
            now=now_dt,
        )
