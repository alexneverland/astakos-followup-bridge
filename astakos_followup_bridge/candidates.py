"""Owner-granted M5 candidate processing and transactional materialization."""

from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import json
from uuid import uuid4

from .authz_bridge import CandidateReadScope, can_access_followup, is_interval_current
from .bridge_store import (
    LIFETIME_MAX_SENDS, OPEN_STATUSES, _is_race_induced_needs_recheck_tx,
    successful_attempt_started_at, utc_now,
)
from .candidate_rules import (
    CATEGORIES, CLASSIFIER_VERSION, DEFAULT_EVENT_RECHECK_CUTOFF, EVENT_CUTOFF, SAFE_ID,
    canonical, classify, fingerprint, confirmed_recheck_anchor, confirmed_reschedule_anchor,
    candidate_groups, _instant,
)

_AUTO_EXPIRED_CLOSE_REASONS = frozenset({
    "event_policy_boundary_passed",
    "stale_temporary_inactive",
    "stale_commitment_inactive",
    "followup_deadline_passed",
    "bound_fact_valid_until_passed",
    "time_passed",
    "outside_fact_validity",
})

LEVELS = {"detect": 1, "create": 2, "enroll": 3}
CHANGE_ACTIONS = {
    "ADD", "UPDATE", "SPLIT_UPDATE", "MERGE", "FORGET",
    "ARCHIVE", "ARCHIVE_EXPIRED_SLOT", "ARCHIVE_UNCONFIRMED", "DEDUP_SUPERSEDE", "REVOKE",
    "FEEDBACK_HELPFUL", "FEEDBACK_OUTDATED",
}
NON_AUTO_ACTIVATE_STATUSES = frozenset({"proposed", "blocked", "needs_recheck", "needs_rebind_review"})
PAGE_SIZE = 50
SWEEP_SIZE = 25
PROPOSED_REVAL_INTERVAL_SECONDS = 3600
TERMINAL_LINEAGE_REPAIR = 1


@dataclass(frozen=True)
class AutomaticPolicy:
    ceiling: int = 0
    include_unscoped: bool = False
    recheck_hours: dict[str, int] = field(default_factory=dict)
    event_recheck_cutoff: str = DEFAULT_EVENT_RECHECK_CUTOFF

    @classmethod
    def load(cls, read):
        switches = [read(key, False) for key in (
            "automatic_detection", "automatic_creation", "automatic_enrollment", "automatic_include_unscoped",
        )]
        if any(type(value) is not bool for value in switches):
            raise ValueError("invalid_automatic_policy")
        detect, create, enroll, unscoped = switches
        hours = read("automatic_recheck_hours", {})
        cutoff = read("automatic_event_recheck_cutoff", DEFAULT_EVENT_RECHECK_CUTOFF)
        if (
            create and not detect or enroll and not create or not isinstance(hours, dict)
            or not isinstance(cutoff, str) or not EVENT_CUTOFF.fullmatch(cutoff)
            or any(key not in CATEGORIES or type(value) is not int or not 1 <= value <= 720
                   for key, value in hours.items())
        ):
            raise ValueError("invalid_automatic_policy")
        return cls(int(detect) + int(create) + int(enroll), unscoped, dict(hours), cutoff)


def scope_key(config):
    return fingerprint([config.profile_id, config.owner, config.channel])


def _consent_key(config):
    return "m5_policy:" + scope_key(config)


def _signature(config):
    policy = config.automatic
    fields = [config.recipient, policy.ceiling, policy.include_unscoped, policy.recheck_hours]
    if policy.event_recheck_cutoff != DEFAULT_EVENT_RECHECK_CUTOFF:
        fields.append(policy.event_recheck_cutoff)
    gate = getattr(config, "gate_policy", None)
    if gate is not None and (gate.timezone, gate.quiet_start_hour, gate.quiet_end_hour) != ("Europe/Athens", 23, 8):
        fields.append({"gate": [gate.timezone, gate.quiet_start_hour, gate.quiet_end_hour]})
    if getattr(config, "automatic_post_event_outcome_checkin", False):
        fields.append("post-event-outcome-checkin-v1")
    if getattr(config, "automatic_adaptive_outcome_checkin", False):
        fields.append("adaptive-outcome-checkin-v1")
    return fingerprint(fields)


def _read_state(conn, key):
    row = conn.execute("SELECT v FROM kv WHERE k = ?", (key,)).fetchone()
    return json.loads(row["v"]) if row else {}


def _write_state(conn, key, state):
    conn.execute(
        "INSERT INTO kv(k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
        (key, canonical(state)),
    )


def _write_state_cas(conn, key, state, expected_raw):
    updated = conn.execute(
        "UPDATE kv SET v = ? WHERE k = ? AND v = ?",
        (canonical(state), key, expected_raw),
    )
    if updated.rowcount != 1:
        raise RuntimeError("candidate_cursor_cas_conflict")


def _is_stale_grant(config, state):
    return bool(
        state.get("level", 0) > 0
        and not state.get("restore_hold")
        and (
            config.channel != "telegram"
            or state.get("signature") != _signature(config)
            or not 0 < state.get("level", 0) <= config.automatic.ceiling
        )
    )


def _revoke_stale_state_tx(conn, key, config):
    raw_row = conn.execute("SELECT v FROM kv WHERE k = ?", (key,)).fetchone()
    if not raw_row:
        return {}
    raw = raw_row["v"]
    state = json.loads(raw)
    if not _is_stale_grant(config, state):
        return state
    revoked = {"epoch": state.get("epoch", 0) + 1, "level": 0, "signature": ""}
    _write_state_cas(conn, key, revoked, raw)
    return revoked


def current_grant(config, store):
    key = _consent_key(config)
    state = json.loads(store.get_kv(key) or "{}")
    if _is_stale_grant(config, state):
        state = store._write_tx("candidate_revoke_stale", lambda conn: _revoke_stale_state_tx(conn, key, config))
    if config.channel != "telegram" or not config.automatic.ceiling:
        return ""
    return _state_grant(config, state)


def automatic_creation_authorized(config, store):
    """Read the actual owner grant, not just the configured automatic ceiling."""
    if not config.cron_enabled:
        return False
    state = json.loads(store.get_kv(_consent_key(config)) or "{}")
    return bool(_state_grant(config, state) and state.get("level", 0) >= LEVELS["create"])


def _state_grant(config, state):
    if (
        config.channel != "telegram" or state.get("restore_hold") or state.get("signature") != _signature(config)
        or not 0 < state.get("level", 0) <= config.automatic.ceiling
    ):
        return ""
    return fingerprint([scope_key(config), state["signature"], state["epoch"]])


def _is_scope_m5_managed(bound, scope):
    """True when bound is an M5-managed follow-up belonging to this exact profile/owner/channel scope."""
    if bound is None:
        return False
    if (bound["profile_id"] != scope.ctx.profile_id
            or bound["owner_user_id"] != scope.ctx.owner_user_id
            or bound["delivery_channel"] != scope.ctx.verified_channel):
        return False
    try:
        cond = json.loads(bound["condition_json"] or "{}")
    except (ValueError, TypeError):
        return False
    return isinstance(cond, dict) and bool(str(cond.get("bridge_m5_grant") or "").strip())


def _managed_fu_ctx(scope, bound, **extra):
    """Build a follow-up access context for an M5-managed record under an active scope grant."""
    if bound is None:
        return None
    if scope.grant and _is_scope_m5_managed(bound, scope):
        try:
            cond = json.loads(bound["condition_json"] or "{}")
        except (ValueError, TypeError):
            cond = {}
        stored_grant = str(cond.get("bridge_m5_grant") or "").strip()
        if stored_grant:
            return replace(
                scope.ctx,
                review_dependency_ids=frozenset({bound["id"]}),
                candidate_grant=stored_grant,
                **extra,
            )
    return replace(scope.ctx, review_dependency_ids=frozenset({bound["id"]}), **extra)


def _tracked_id(raw):
    return raw if isinstance(raw, str) and SAFE_ID.fullmatch(raw) else ""


class _OrphanedAttemptDeferred(RuntimeError):
    def __init__(self, followup_id: str, expected_status: str, state_version: int, grant: str):
        super().__init__("candidate_close_deferred")
        self.followup_id = followup_id
        self.expected_status = expected_status
        self.state_version = state_version
        self.grant = grant


class CandidateProcessor:
    def __init__(self, config, ctx, store, memory, *, clock=None, policy_loader=None, gate_policy=None):
        self.config = config
        self.ctx = ctx
        self.store = store
        self.memory = memory
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.policy_loader = policy_loader
        self.gate_policy = gate_policy if gate_policy is not None else getattr(config, "gate_policy", None)
        self.scope_id = scope_key(config)
        self.key = _consent_key(config)

    def _active_context(self, grant):
        return replace(self.ctx, scheduled_review_only=True, candidate_grant=grant)

    def _require_interactive_owner(self):
        # The slash command supplies the trusted direct-session context.
        if (self.ctx.scheduled_review_only or self.ctx.verified_channel != "telegram"
                or self.config.channel != "telegram" or self.ctx.profile_id != self.config.profile_id
                or self.ctx.owner_user_id != self.config.owner or not self.ctx.gateway_session_key):
            raise PermissionError("interactive_owner_required")
        self.config.links()

    def set_policy(self, level):
        self._require_interactive_owner()
        if type(level) is not int or not 0 <= level <= self.config.automatic.ceiling:
            return {"status": "blocked_by_profile_settings"}

        def write(conn):
            self.config.links()
            state = _read_state(conn, self.key)
            if (state.get("level") == level and not state.get("restore_hold")
                    and state.get("signature") == _signature(self.config)):
                return {"status": "unchanged", "level": level}
            epoch = state.get("epoch", 0) + 1
            state = {"epoch": epoch, "level": level, "signature": _signature(self.config)}
            if level:
                grant = _state_grant(self.config, state)
                scope = CandidateReadScope(
                self._active_context(grant), grant, self.config.automatic.include_unscoped,
                verified_recipient=f"{self.config.channel}:{self.config.recipient}",
            )
                head, _, _ = self.memory.candidate_changes(scope, 0, limit=1)
                state.update(cursor=head[0], sequence=head[1], anchor=head[2], sweep="",
                             terminal_lineage_repair=TERMINAL_LINEAGE_REPAIR)
            _write_state(conn, self.key, state)
            return {"status": "enabled" if level else "disabled", "level": level, "epoch": epoch}

        return self.store._write_tx("candidate_policy", write)

    def proposals(self):
        self._require_interactive_owner()
        found = []
        now = self.clock()
        cursor_ts = None
        cursor_id = ""
        while len(found) < 20:
            with self.store._lock:
                if cursor_ts is None:
                    rows = self.store._conn.execute(
                        """SELECT id,source_fact_id,category,reason,updated_at FROM candidate_cases
                           WHERE scope=? AND decision='proposed' ORDER BY updated_at DESC, id ASC LIMIT 50""",
                        (self.scope_id,),
                    ).fetchall()
                else:
                    rows = self.store._conn.execute(
                        """SELECT id,source_fact_id,category,reason,updated_at FROM candidate_cases
                           WHERE scope=? AND decision='proposed'
                             AND (updated_at < ? OR (updated_at = ? AND id > ?))
                           ORDER BY updated_at DESC, id ASC LIMIT 50""",
                        (self.scope_id, cursor_ts, cursor_ts, cursor_id),
                    ).fetchall()
            if not rows:
                break
            for row in rows:
                # A proposal may show its source only while that same source is currently owner-readable.
                fact = self.memory.get_authorized_fact(
                    row["source_fact_id"], self.ctx, delivery_channel=self.ctx.verified_channel, now=now,
                )
                if fact is not None and fact["owner_user_id"] == self.ctx.owner_user_id:
                    found.append({
                        "id": row["id"],
                        "source_fact_id": row["source_fact_id"],
                        "category": row["category"],
                        "reason": row["reason"],
                    })
                    if len(found) == 20:
                        break
            if len(rows) < 50:
                break
            cursor_ts = rows[-1]["updated_at"]
            cursor_id = rows[-1]["id"]
        return {"proposals": found}

    def dismiss(self, candidate_id):
        self._require_interactive_owner()
        if not _tracked_id(candidate_id):
            return {"status": "not_found"}

        def write(conn):
            case = conn.execute(
                "SELECT * FROM candidate_cases WHERE scope=? AND id=? AND decision='proposed'",
                (self.scope_id, candidate_id),
            ).fetchone()
            if case is None:
                return {"status": "not_found"}
            self._save_state(conn, case, "suppressed", "owner_dismissed", self.clock(), clear=True)
            return {"status": "dismissed"}

        return self.store._write_tx("candidate_dismiss", write)

    def diagnostics(self):
        current_grant(self.config, self.store)
        state = json.loads(self.store.get_kv(self.key) or "{}")
        with self.store._lock:
            rows = self.store._conn.execute(
                "SELECT decision, reason, COUNT(*) AS n FROM candidate_cases WHERE scope=? GROUP BY decision, reason",
                (self.scope_id,),
            ).fetchall()
        counts = {}
        reasons = {}
        for row in rows:
            counts[row["decision"]] = counts.get(row["decision"], 0) + row["n"]
            if row["decision"] == "rejected":
                reasons[row["reason"]] = reasons.get(row["reason"], 0) + row["n"]
        out = {
            "status": "restore_hold" if state.get("restore_hold") else
                      "enabled" if _state_grant(self.config, state) else "disabled",
            "ceiling": self.config.automatic.ceiling,
            "level": state.get("level", 0) if _state_grant(self.config, state) else 0,
            "detected": sum(counts.values()), "decisions": counts, "rejections": reasons,
            "last_page_size": state.get("last_page_size", 0),
            "processing_failures": state.get("processing_failures", 0),
        }
        mem_cfg = self.config.home / "astakos_memory" / "config.json"
        if not self.config.automatic.include_unscoped and mem_cfg.is_file():
            try:
                parsed = json.loads(mem_cfg.read_text(encoding="utf-8"))
                if isinstance(parsed, dict) and parsed.get("shared_owner_channels") is True:
                    out["warnings"] = ["shared_owner_channels_requires_include_unscoped"]
            except Exception:
                pass
        return out

    def record_failure(self):
        def write(conn):
            state = _read_state(conn, self.key)
            state["processing_failures"] = state.get("processing_failures", 0) + 1
            _write_state(conn, self.key, state)

        self.store._write_tx("candidate_failure", write)

    def tick(self):
        if not current_grant(self.config, self.store):
            return 0
        now = self.clock()

        def write(conn):
            raw_row = conn.execute("SELECT v FROM kv WHERE k = ?", (self.key,)).fetchone()
            if raw_row is None:
                return 0
            raw_before = raw_row["v"]
            state = json.loads(raw_before)
            if _is_stale_grant(self.config, state):
                _revoke_stale_state_tx(conn, self.key, self.config)
                return 0
            grant = _state_grant(self.config, state)
            if not grant:
                return 0
            orig_cursor = int(state["cursor"])
            orig_seq = int(state["sequence"])
            self.config.links()
            scope = CandidateReadScope(
                self._active_context(grant), grant, self.config.automatic.include_unscoped,
                verified_recipient=f"{self.config.channel}:{self.config.recipient}",
            )
            head, anchor, page = self.memory.candidate_changes(scope, orig_cursor, limit=PAGE_SIZE)
            if (head[0] < orig_cursor or head[1] < orig_seq or anchor != state["anchor"]):
                state["restore_hold"] = True
                _write_state_cas(conn, self.key, state, raw_before)
                return 0

            fresh_active_in_tick = set()
            for entry in page:
                _, action, fact_id, _ = entry[:4]
                event_ts = entry[4] if len(entry) > 4 else ""
                if action in CHANGE_ACTIONS and _tracked_id(fact_id):
                    self._consume(
                        conn, scope, state, action, fact_id, now,
                        event_ts=event_ts,
                        fresh_active_in_tick=fresh_active_in_tick,
                    )
            self._reclassify_upgraded(conn, scope, state, now)
            if (
                state["level"] >= LEVELS["create"]
                and grant
                and (
                    state.get("grant_reconcile_epoch") != state["epoch"]
                    or state.get("grant_reconcile_cursor")
                )
            ):
                self._reconcile_renewed_grants(conn, scope, state, now)
            if state.get("terminal_lineage_repair") != TERMINAL_LINEAGE_REPAIR:
                # Resume a bounded sweep of already tracked cases after upgrading.
                state["terminal_lineage_repair"] = TERMINAL_LINEAGE_REPAIR
                state["sweep"] = ""
                state["sweep_pending"] = True
            if head[1] != orig_seq:
                state["sweep"] = ""
                state["sweep_pending"] = True
            retry_at = state.get("sweep_retry_at")
            if retry_at and retry_at <= utc_now(now):
                state.pop("sweep_retry_at", None)
                state["sweep"] = ""
                state["sweep_pending"] = True
            if head[1] != orig_seq or state.get("sweep_pending"):
                self._sweep(conn, scope, state, now)
            else:
                terminal_drift = conn.execute(
                    """SELECT 1 FROM candidate_cases c
                       JOIN followups f ON f.id = c.followup_id
                       WHERE c.scope = ? AND c.decision IN ('accepted', 'enrolled')
                         AND f.status IN ('completed', 'expired', 'cancelled') LIMIT 1""",
                    (self.scope_id,),
                ).fetchone()
                if terminal_drift is not None:
                    state["sweep"] = ""
                    self._sweep(conn, scope, state, now)
            # Time-based re-evaluation of proposed candidates independent of Memory mutation_seq.
            prop_due = _instant(state.get("proposed_reval_at"))
            if state.get("proposed_sweep_cursor") or prop_due is None or now >= prop_due:
                self._sweep_proposed_staleness(conn, scope, state, now)
            self.config.links()
            if self.policy_loader and _signature(self.policy_loader()) != state["signature"]:
                raise PermissionError("candidate_policy_changed")
            if page:
                next_cursor = int(page[-1][0])
                if next_cursor < orig_cursor:
                    raise RuntimeError("candidate_cursor_regression")
                state["cursor"] = next_cursor
                state["anchor"] = page[-1][3]
            if int(head[1]) < orig_seq:
                raise RuntimeError("candidate_sequence_regression")
            state["sequence"] = int(head[1])
            state["last_page_size"] = len(page)
            if page or json.loads(raw_before) != state:
                _write_state_cas(conn, self.key, state, raw_before)
            return len(page)

        try:
            return self.store._write_tx("candidate_tick", write)
        except _OrphanedAttemptDeferred as exc:
            # Candidate closure and cursor advancement rolled back; persist the orphan quarantine durably.
            self.store.transition_status(
                exc.followup_id,
                exc.expected_status,
                ctx=replace(self._active_context(exc.grant), review_dependency_ids=frozenset({exc.followup_id})),
                actor="m5_policy",
                respect_active_lease=True,
                expected_status=exc.expected_status,
                expected_state_version=exc.state_version,
                event_type="CANDIDATE_ORPHAN_QUARANTINE",
                now=now,
            )
            raise RuntimeError("candidate_close_deferred") from None

    def _case(self, conn, fact_id):
        return conn.execute(
            """SELECT c.* FROM candidate_cases c JOIN candidate_fact_links l ON l.candidate_id=c.id
               WHERE l.scope=? AND l.fact_id=?""", (self.scope_id, fact_id),
        ).fetchone()

    def _fact(self, scope, fact_id, *, allow_unscoped_lineage=False):
        return self.memory.get_candidate_fact(
            replace(scope, fact_ids=frozenset({fact_id})),
            fact_id,
            allow_unscoped_lineage=allow_unscoped_lineage,
        )

    def _save_state(self, conn, case, status, reason, now, *, clear=False):
        if case["decision"] == status and case["reason"] == reason and case["classifier"] == CLASSIFIER_VERSION:
            return
        changed = conn.execute(
            """UPDATE candidate_cases SET decision=?, reason=?, classifier=?, updated_at=?, state_version=state_version+1,
               category=CASE WHEN ? THEN '' ELSE category END,
               trigger_kind=CASE WHEN ? THEN '' ELSE trigger_kind END,
               next_eval_at=CASE WHEN ? THEN NULL ELSE next_eval_at END,
               deadline=CASE WHEN ? THEN NULL ELSE deadline END,
               semantic=CASE WHEN ? THEN '' ELSE semantic END,
               schedule_policy=CASE WHEN ? THEN '' ELSE schedule_policy END
               WHERE id=? AND state_version=?""",
            (status, reason, CLASSIFIER_VERSION, utc_now(now), clear, clear, clear, clear, clear, clear,
             case["id"], case["state_version"]),
        )
        if changed.rowcount != 1:
            raise RuntimeError("candidate_case_fenced")

    def _link(self, conn, case_id, fact_id):
        conn.execute(
            "INSERT OR IGNORE INTO candidate_fact_links(scope, fact_id, candidate_id) VALUES (?, ?, ?)",
            (self.scope_id, fact_id, case_id),
        )

    def _close(self, conn, scope, followup, action, fact_id, fact_revision, now):
        fu_ctx = _managed_fu_ctx(scope, followup)
        if self.store.has_pending_restore_divergence(followup["id"], ctx=fu_ctx):
            return False
        latest = self._fact(scope, fact_id)
        if (
            latest is None
            or int(latest["revision"]) != int(fact_revision)
            or latest["status"] != "active"
            or not is_interval_current(latest["valid_from"], latest["valid_until"], now)
        ):
            raise RuntimeError("candidate_close_deferred")
        # Bind the terminal evidence and close in one fenced transaction. No
        # scheduling field is required on a user-confirmed terminal envelope.
        decision = classify(
            latest, self.config.automatic.recheck_hours, now,
            event_recheck_cutoff=self.config.automatic.event_recheck_cutoff,
            gate_policy=self.gate_policy,
            post_event_outcome_checkin=bool(getattr(self.config, "automatic_post_event_outcome_checkin", False)),
            adaptive_outcome_checkin=bool(getattr(self.config, "automatic_adaptive_outcome_checkin", False)),
        )
        if (decision.status != "resolved"
                or action != ("completed" if decision.reason in {"confirmed_completion", "response_acknowledged"} else "cancelled")):
            raise RuntimeError("candidate_close_deferred")
        fu_ctx = replace(fu_ctx, scheduled_fact_ids=frozenset({fact_id}))
        result = self.store.rebind_followup(
            followup["id"], fact_id, ctx=fu_ctx, actor="m5_policy",
            new_status=action, event_type="CANDIDATE_CONFIRMED_END",
            reason=decision.reason, respect_active_lease=True,
            expected_bound_fact_id=followup["bound_fact_id"],
            expected_bound_revision=int(followup["bound_revision"]),
            expected_status=followup["status"],
            expected_state_version=int(followup["state_version"]),
            expected_target_revision=int(fact_revision),
            expected_target_structured_sha256=latest["structured_sha256"],
            astakos_client=self.memory, _candidate_transaction=conn, now=now,
        )
        self._handle_tx_result(result, followup, scope, grant=fu_ctx.candidate_grant)
        return True

    def _resolve_parents(self, conn, scope, fact, now):
        fact_id = fact["id"]
        parents = {}
        for raw in fact["parents"][:PAGE_SIZE]:
            parent_id = _tracked_id(raw)
            case = self._case(conn, parent_id) if parent_id else None
            if case is None:
                continue
            parent = self._fact(scope, parent_id)
            if (parent and fact_id in parent["children"] and parent["status"] == "superseded"
                    and (case["source_fact_id"] == parent_id or case["reason"] == "ambiguous_lineage")):
                parents[case["id"]] = case
        if len(parents) > 1 or len(fact["parents"]) > PAGE_SIZE or (len(fact["parents"]) > 1 and bool(parents)):
            for parent in parents.values():
                if parent["decision"] != "suppressed":
                    self._save_state(conn, parent, "proposed", "ambiguous_lineage", now)
            if parents:
                self._link(conn, sorted(parents)[0], fact_id)
            return None, True
        if not parents and len(fact["parents"]) == 1:
            # Several UPDATEs may commit before the next tick. Walk only a
            # reciprocal, unbranched, owner-readable chain; never infer
            # ancestry from an episode-key dedup link.
            child = fact
            seen = {fact_id}
            crossed_unscoped = False
            for _ in range(PAGE_SIZE):
                if len(child["parents"]) != 1:
                    break
                parent_id = _tracked_id(child["parents"][0])
                if not parent_id or parent_id in seen:
                    break
                seen.add(parent_id)
                parent = self._fact(scope, parent_id)
                if parent is None and not scope.include_unscoped:
                    parent = self._fact(scope, parent_id, allow_unscoped_lineage=True)
                    if parent is not None:
                        crossed_unscoped = True
                if (parent is None or parent["status"] != "superseded"
                        or parent["children"] != [child["id"]]
                        or int(parent["revision"]) >= int(child["revision"])
                        or parent["verification_state"] != "user_confirmed"
                        or parent.get("source_veto")):
                    break
                case = self._case(conn, parent_id)
                if case is not None and case["source_fact_id"] == parent_id:
                    if crossed_unscoped:
                        bound = (conn.execute("SELECT * FROM followups WHERE id=?", (case["followup_id"],)).fetchone()
                                 if case["followup_id"] else None)
                        if (bound is None or bound["owner_user_id"] != scope.ctx.owner_user_id
                                or json.loads(bound["condition_json"]).get("bridge_m5_grant") != scope.grant):
                            break
                    parents[case["id"]] = case
                    break
                child = parent
        return parents, False

    def _handle_tx_result(self, result, bound, scope, *, grant=None):
        if result.get("reason") == "orphaned_attempt_marked_uncertain":
            raise _OrphanedAttemptDeferred(
                bound["id"],
                str(bound["status"]),
                int(bound["state_version"]),
                grant or scope.grant,
            )
        if result.get("status") not in {"rebound", "transitioned", "unchanged"}:
            raise RuntimeError("candidate_close_deferred")

    def _expire_or_hold_invalid(self, conn, scope, state, case, fact, now):
        if case is None:
            return
        self._link(conn, case["id"], fact["id"])
        if (case["decision"] in {"suppressed", "revoked"} or case["reason"] == "ambiguous_lineage"
                or case["policy_epoch"] != state["epoch"]):
            return
        if case["followup_id"]:
            bound = conn.execute("SELECT * FROM followups WHERE id=?", (case["followup_id"],)).fetchone()
            if bound is not None:
                if bound["status"] == "cancelled":
                    self._save_state(conn, case, "suppressed", "owner_cancelled", now, clear=True)
                    return
                if bound["status"] not in OPEN_STATUSES:
                    self._save_state(conn, case, "suppressed", "followup_terminal", now, clear=True)
                    return
                managed = json.loads(bound["condition_json"]).get("bridge_m5_grant") == scope.grant
                if managed:
                    fu_ctx = replace(scope.ctx, review_dependency_ids=frozenset({bound["id"]}))
                    if not can_access_followup(fu_ctx, dict(bound))[0]:
                        return
                    if self.store.has_pending_restore_divergence(bound["id"], ctx=fu_ctx):
                        self._save_state(conn, case, case["decision"], "restore_hold", now)
                        return
                    if bound["status"] not in {"uncertain_sent", "needs_rebind_review"}:
                        vf = fact.get("valid_from")
                        try:
                            vf_dt = datetime.fromisoformat(vf).astimezone(timezone.utc) if vf else None
                        except (ValueError, TypeError):
                            vf_dt = None
                        not_yet_valid = (
                            fact["status"] == "active" and vf_dt is not None and vf_dt > now.astimezone(timezone.utc)
                        )
                        target_status = "needs_recheck" if not_yet_valid else "expired"
                        if target_status == "expired":
                            latest = self._fact(scope, fact["id"])
                            if (
                                latest is None
                                or int(latest["revision"]) != int(fact["revision"])
                                or latest["status"] != fact["status"]
                                or (
                                    latest["status"] == "active"
                                    and is_interval_current(latest["valid_from"], latest["valid_until"], now)
                                )
                            ):
                                raise RuntimeError("candidate_close_deferred")
                        res = self.store.transition_status(
                            bound["id"],
                            target_status,
                            ctx=fu_ctx,
                            actor="m5_policy",
                            respect_active_lease=True,
                            expected_bound_fact_id=bound["bound_fact_id"],
                            expected_bound_revision=int(bound["bound_revision"]),
                            expected_status=bound["status"],
                            expected_state_version=int(bound["state_version"]),
                            event_type="CANDIDATE_HELD_RECHECK" if not_yet_valid else "CANDIDATE_STALE_EXPIRED",
                            reason="outside_fact_validity",
                            _candidate_transaction=conn,
                            now=now,
                        )
                        self._handle_tx_result(res, bound, scope, grant=fu_ctx.candidate_grant)
                        if (not_yet_valid and scope.include_unscoped
                                and not self.config.automatic.include_unscoped):
                            retry_at = utc_now(vf_dt)
                            previous = state.get("sweep_retry_at")
                            if not previous or retry_at < previous:
                                state["sweep_retry_at"] = retry_at
        self._save_state(conn, case, "stale", "outside_fact_validity", now, clear=True)

    def _is_race_induced_needs_recheck(self, conn, scope, state, case, bound):
        if (case is None or bound is None or bound["status"] != "needs_recheck"
                or case["policy_epoch"] != state["epoch"]
                or case["decision"] not in {"accepted", "enrolled"}
                or case["reason"] == "ambiguous_lineage"
                or json.loads(bound["condition_json"] or "{}").get("bridge_m5_grant") != scope.grant):
            return False
        fu_ctx = replace(scope.ctx, review_dependency_ids=frozenset({bound["id"]}))
        if not can_access_followup(fu_ctx, dict(bound))[0]:
            return False
        if self.store.has_pending_restore_divergence(bound["id"], ctx=fu_ctx):
            return False
        open_att = conn.execute(
            "SELECT 1 FROM delivery_attempts WHERE followup_id = ? AND status IN ('claimed', 'uncertain') LIMIT 1",
            (bound["id"],),
        ).fetchone()
        if open_att is not None:
            return False
        return _is_race_induced_needs_recheck_tx(conn, bound["id"])

    def _verified_prior_schedule_fact(self, conn, scope, case, bound, fact):
        """Return the nearest verified superseded pre-rebind ancestor of fact, distinct from fact itself."""
        if bound is None or fact is None:
            return None
        candidate_ids = set()
        for raw_id in (
            bound["bound_fact_id"],
            case["source_fact_id"] if case is not None else None,
            bound["last_sent_fact_id"],
        ):
            cid = str(raw_id or "").strip()
            if cid and cid != fact["id"]:
                candidate_ids.add(cid)
        for lr in conn.execute(
            """SELECT fact_id FROM followup_fact_links
               WHERE followup_id = ? AND role = 'previous_version' AND fact_id != ?
               ORDER BY fact_revision DESC, linked_at_utc DESC, fact_id DESC LIMIT 10""",
            (bound["id"], fact["id"]),
        ).fetchall():
            cid = str(lr["fact_id"] or "").strip()
            if cid and cid != fact["id"]:
                candidate_ids.add(cid)
        if not candidate_ids:
            return None
        child = fact
        seen = {fact["id"]}
        for _ in range(50):
            if len(child["parents"]) != 1:
                return None
            parent_id = child["parents"][0]
            if not isinstance(parent_id, str) or not SAFE_ID.fullmatch(parent_id) or parent_id in seen:
                return None
            seen.add(parent_id)
            parent = self._fact(scope, parent_id, allow_unscoped_lineage=True)
            if (parent is None or parent["status"] != "superseded"
                    or parent["children"] != [child["id"]]
                    or int(parent["revision"]) >= int(child["revision"])
                    or parent["verification_state"] != "user_confirmed"
                    or parent.get("source_veto")):
                return None
            if parent_id in candidate_ids:
                return parent
            child = parent
        return None

    def _resolve_carried_forward_decision(self, conn, scope, case, bound, fact, decision, now):
        """When an update changes start_at/due_at/deadline while carrying forward an unchanged stale check_at, reclassify without check_at."""
        if (bound is None or fact is None
                or not decision.binding
                or decision.binding.get("field_path") not in {"followup_v1.check_at", "followup_v1.recheck_at"}):
            return decision
        old_fact = self._verified_prior_schedule_fact(conn, scope, case, bound, fact)
        if old_fact is None:
            return decision
        old_groups = candidate_groups(old_fact.get("structured") or {})
        new_groups = candidate_groups(fact.get("structured") or {})
        if len(old_groups) != 1 or len(new_groups) != 1:
            return decision
        old_data, new_data = old_groups[0][1], new_groups[0][1]
        old_checks = [_instant(old_data.get(k)) for k in ("check_at", "recheck_at") if old_data.get(k) is not None]
        new_checks = [_instant(new_data.get(k)) for k in ("check_at", "recheck_at") if new_data.get(k) is not None]
        if len(old_checks) != 1 or len(new_checks) != 1 or old_checks[0] is None or new_checks[0] is None:
            return decision
        if old_checks[0] != new_checks[0]:
            return decision
        last_sent_dt = _instant(bound["last_sent_at_utc"])
        stale_check = new_checks[0] <= now or (last_sent_dt is not None and last_sent_dt >= new_checks[0])
        if not stale_check:
            return decision
        old_sig = self._extract_schedule_anchors(old_fact)
        new_sig = self._extract_schedule_anchors(fact)
        if (old_sig is None or new_sig is None or old_sig[0] != new_sig[0]
                or (old_sig[1] and new_sig[1] and old_sig[1] != new_sig[1])
                or not new_sig[2] or new_sig[2] == old_sig[2]):
            return decision
        stripped_sv = json.loads(json.dumps(fact.get("structured") or {}))
        env = stripped_sv.get("followup_v1")
        if isinstance(env, dict):
            env.pop("check_at", None)
            env.pop("recheck_at", None)
        stripped_fact = {**fact, "structured": stripped_sv}
        alt = classify(
            stripped_fact,
            self.config.automatic.recheck_hours,
            now,
            event_recheck_cutoff=self.config.automatic.event_recheck_cutoff,
            gate_policy=self.gate_policy,
            adaptive_outcome_checkin=bool(getattr(self.config, "automatic_adaptive_outcome_checkin", False)),
        )
        return alt if alt.status == "eligible" and alt.next_at else decision

    def _rearm_requested_check(self, conn, scope, case, bound, fact, decision, now, *, recovering_recheck=False):
        """One new send allowance for a fresh, owner-confirmed explicit check or verified future reschedule.

        A policy recheck, text edit, ETA, grant rotation or repeated tick cannot
        reopen an exhausted item. Verify the sent source and reciprocal lineage.
        """
        status_ok = bound["status"] == "active" or (recovering_recheck and bound["status"] == "needs_recheck")
        if (case is None or not status_ok
                or int(bound["sends_count"]) != int(bound["max_sends"])
                or int(bound["max_sends"]) >= LIFETIME_MAX_SENDS
                or not bound["last_sent_fact_id"] or not bound["last_sent_revision"]
                or not bound["last_sent_at_utc"] or not bound["last_sent_msg_id"]
                or int(fact["revision"]) <= int(bound["last_sent_revision"])):
            return False
        is_explicit_check = bool(
            decision.binding
            and decision.binding.get("field_path") in {"followup_v1.check_at", "followup_v1.recheck_at"}
        )
        is_reschedule = self._has_changed_future_schedule(conn, scope, case, bound, fact, decision, now)
        if not (is_explicit_check or is_reschedule):
            return False
        if not decision.episode:
            return False
        try:
            raw_cond = json.loads(bound["condition_json"] or "{}")
            cond_ok = isinstance(raw_cond, dict)
            pred_id = str(raw_cond.get("predecessor_followup_id") or "").strip() if cond_ok else None
        except (ValueError, TypeError):
            return False
        if not cond_ok:
            return False
        acct = self.store._lifetime_delivery_account_tx(
            conn,
            profile_id=scope.ctx.profile_id,
            owner_user_id=scope.ctx.owner_user_id,
            delivery_channel=scope.ctx.verified_channel,
            dedup_key=str(bound["dedup_key"]),
            predecessor_followup_id=pred_id or None,
            followup_id=str(bound["id"]),
        )
        if acct.exhausted:
            return False
        expected_recipient = f"{scope.ctx.verified_channel}:{self.config.recipient}"
        if not scope.verified_recipient or scope.verified_recipient != expected_recipient:
            return False
        # The receipt must still be a proven successful delivery, not a
        # claim/uncertain attempt or a stale receipt from another recipient.
        attempt_started_at = successful_attempt_started_at(conn, bound, expected_recipient)
        if attempt_started_at is None:
            return False
        if is_explicit_check and confirmed_recheck_anchor(
            fact, bound, now, lambda fid: self._fact(scope, fid, allow_unscoped_lineage=True),
            attempt_started_at=attempt_started_at,
        ) is not None:
            return True
        if is_reschedule and confirmed_reschedule_anchor(
            fact, bound, now, lambda fid: self._fact(scope, fid, allow_unscoped_lineage=True),
            attempt_started_at=attempt_started_at,
        ) is not None:
            return True
        return False

    def _extract_schedule_anchors(self, fact):
        groups = candidate_groups((fact or {}).get("structured") or {})
        if len(groups) != 1:
            return None
        cat, data, _ = groups[0]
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
        return (cat, str(data.get("episode_key") or "").strip(), anchors)

    def _has_changed_future_schedule(self, conn, scope, case, bound, fact, decision, now):
        """Return True iff fact changes an episode's primary schedule anchor to a newer eligible future date/time."""
        if decision.status != "eligible" or not decision.next_at:
            return False
        old_fact = self._verified_prior_schedule_fact(conn, scope, case, bound, fact)
        bound_fact = None
        if fact["id"] != bound["bound_fact_id"]:
            bound_fact = self._fact(scope, str(bound["bound_fact_id"]), allow_unscoped_lineage=True)
        if old_fact is None:
            old_fact = bound_fact
        old_sig = self._extract_schedule_anchors(old_fact)
        new_sig = self._extract_schedule_anchors(fact)
        if old_sig is None or new_sig is None:
            return False
        if old_sig[0] != new_sig[0] or (old_sig[1] and new_sig[1] and old_sig[1] != new_sig[1]):
            return False
        old_anchors, new_anchors = old_sig[2], new_sig[2]
        if not new_anchors or new_anchors == old_anchors:
            return False
        # For an expired bound follow-up, ensure an intermediate undated revision cannot
        # disguise an unchanged original date as a new reschedule.
        if bound["status"] == "expired" and bound_fact is not None and bound_fact is not old_fact:
            bound_sig = self._extract_schedule_anchors(bound_fact)
            if bound_sig is not None and bound_sig[2] and new_anchors == bound_sig[2]:
                return False
        next_dt = _instant(decision.next_at)
        if next_dt is None or next_dt < now:
            return False
        old_exp = _instant(json.loads(bound["condition_json"] or "{}").get("event_policy_expiry"))
        new_exp = _instant(decision.event_policy_expiry)
        if new_exp is not None and (old_exp is None or new_exp > old_exp):
            return True
        for key in ("start_at", "event.start_at", "due_at", "deadline"):
            if key in new_anchors and new_anchors[key] != old_anchors.get(key):
                return True
        return False

    def _has_changed_explicit_recheck(self, conn, scope, case, bound, fact, decision, now):
        """Return True iff fact introduces or changes an eligible future explicit check_at/recheck_at."""
        if (decision.status != "eligible"
                or not decision.next_at
                or not decision.binding
                or decision.binding.get("field_path") not in {"followup_v1.check_at", "followup_v1.recheck_at"}):
            return False
        next_dt = _instant(decision.next_at)
        if next_dt is None or next_dt < now:
            return False
        new_groups = candidate_groups((fact or {}).get("structured") or {})
        if len(new_groups) != 1:
            return False
        new_checks = [_instant(new_groups[0][1].get(k)) for k in ("check_at", "recheck_at") if new_groups[0][1].get(k) is not None]
        if len(new_checks) != 1 or new_checks[0] is None:
            return False
        old_fact = self._verified_prior_schedule_fact(conn, scope, case, bound, fact)
        if old_fact is None and fact["id"] != bound["bound_fact_id"]:
            old_fact = self._fact(scope, str(bound["bound_fact_id"]), allow_unscoped_lineage=True)
        if old_fact is None:
            return False
        old_groups = candidate_groups(old_fact.get("structured") or {})
        if len(old_groups) != 1:
            return False
        old_checks = [_instant(old_groups[0][1].get(k)) for k in ("check_at", "recheck_at") if old_groups[0][1].get(k) is not None]
        if not old_checks:
            return True
        if len(old_checks) == 1 and old_checks[0] is not None:
            return new_checks[0] != old_checks[0]
        return False

    def _verify_reschedule_lineage(self, scope, fact, bound, now, *, attempt_started_at):
        """Verify reciprocal single-parent lineage from a post-expiry reschedule back to last_sent_fact_id."""
        sent_id = bound["last_sent_fact_id"]
        started_at = _instant(attempt_started_at)
        if not sent_id or started_at is None:
            return False
        new_sig = self._extract_schedule_anchors(fact)
        if new_sig is None:
            return False
        origin = child = fact
        same_segment = True
        seen = {fact["id"]}
        for _ in range(50):
            if len(child["parents"]) != 1:
                return False
            parent_id = child["parents"][0]
            if not isinstance(parent_id, str) or not SAFE_ID.fullmatch(parent_id) or parent_id in seen:
                return False
            seen.add(parent_id)
            parent = self._fact(scope, parent_id, allow_unscoped_lineage=True)
            if (parent is None or parent["status"] != "superseded"
                    or parent["children"] != [child["id"]]
                    or int(parent["revision"]) >= int(child["revision"])
                    or parent["verification_state"] != "user_confirmed"
                    or parent.get("source_veto")):
                return False
            if parent_id == sent_id:
                parent_sig = self._extract_schedule_anchors(parent)
                if parent_sig is None or parent_sig[0] != new_sig[0]:
                    return False
                if parent_sig[1] and new_sig[1] and parent_sig[1] != new_sig[1]:
                    return False
                if parent_sig[2] == new_sig[2]:
                    return False
                recorded_at = _instant(origin.get("created_at"))
                return recorded_at is not None and started_at <= recorded_at <= now
            if same_segment and self._extract_schedule_anchors(parent) == new_sig:
                origin = parent
            else:
                same_segment = False
            child = parent
        return False

    def _can_recreate_after_expired(self, conn, scope, state, case, bound, fact, decision, now):
        """Allow a fresh bounded follow-up after an expired item on an explicit recheck or future reschedule.

        Never reopens owner-cancelled or completed items, never drops lifetime delivery history,
        and enforces the cumulative lifetime send ceiling (<= 10) across all generations.
        """
        if (case is None or bound is None or bound["status"] != "expired"
                or state["level"] < LEVELS["create"]):
            return False, "followup_terminal", 0, decision
        fu_ctx = _managed_fu_ctx(scope, bound, scheduled_fact_ids=frozenset({fact["id"]}))
        if not can_access_followup(fu_ctx, dict(bound))[0]:
            return False, "followup_terminal", 0, decision
        if self.store.has_pending_restore_divergence(bound["id"], ctx=fu_ctx):
            return False, "restore_hold", 0, decision
        eff_decision = self._resolve_carried_forward_decision(conn, scope, case, bound, fact, decision, now)
        is_explicit_recheck = bool(
            eff_decision.binding
            and eff_decision.binding.get("field_path") in {"followup_v1.check_at", "followup_v1.recheck_at"}
        )
        is_future_reschedule = bool(
            str(bound["close_reason"] or "") in _AUTO_EXPIRED_CLOSE_REASONS
            and self._has_changed_future_schedule(conn, scope, case, bound, fact, eff_decision, now)
        )
        if (eff_decision.status != "eligible"
                or not (is_explicit_recheck or is_future_reschedule)
                or not eff_decision.episode
                or fact.get("verification_state") != "user_confirmed"
                or fact["id"] == bound["bound_fact_id"]
                or int(fact["revision"]) <= int(bound["bound_revision"])
                or int(fact["revision"]) <= int(bound["last_sent_revision"] or 0)):
            return False, "followup_terminal", 0, eff_decision
        open_attempt = conn.execute(
            "SELECT 1 FROM delivery_attempts WHERE followup_id = ? AND status IN ('claimed', 'uncertain') LIMIT 1",
            (bound["id"],),
        ).fetchone()
        if open_attempt is not None:
            return False, "manual_review_required", 0, eff_decision
        if not (int(bound["sends_count"] or 0) > 0 or bound["last_sent_msg_id"]) and is_explicit_recheck and not is_future_reschedule:
            old_fact = self._fact(scope, str(bound["bound_fact_id"]), allow_unscoped_lineage=True)
            old_groups = candidate_groups((old_fact or {}).get("structured") or {})
            new_groups = candidate_groups(fact.get("structured") or {})
            if len(old_groups) == 1 and len(new_groups) == 1:
                old_c = [_instant(old_groups[0][1].get(k)) for k in ("check_at", "recheck_at") if old_groups[0][1].get(k) is not None]
                new_c = [_instant(new_groups[0][1].get(k)) for k in ("check_at", "recheck_at") if new_groups[0][1].get(k) is not None]
                if len(old_c) == 1 and len(new_c) == 1 and old_c[0] == new_c[0]:
                    return False, "followup_terminal", 0, eff_decision
        expected_recipient = f"{scope.ctx.verified_channel}:{self.config.recipient}"
        if int(bound["sends_count"] or 0) > 0 or bound["last_sent_msg_id"]:
            if not scope.verified_recipient or scope.verified_recipient != expected_recipient:
                return False, "followup_terminal", 0, eff_decision
            attempt_started_at = successful_attempt_started_at(conn, bound, expected_recipient)
            if attempt_started_at is None:
                return False, "followup_terminal", 0, eff_decision
            recheck_ok = bool(
                is_explicit_recheck
                and confirmed_recheck_anchor(
                    fact, bound, now, lambda fid: self._fact(scope, fid, allow_unscoped_lineage=True),
                    attempt_started_at=attempt_started_at,
                ) is not None
            )
            reschedule_ok = bool(
                is_future_reschedule
                and confirmed_reschedule_anchor(
                    fact, bound, now, lambda fid: self._fact(scope, fid, allow_unscoped_lineage=True),
                    attempt_started_at=attempt_started_at,
                ) is not None
            )
            if not (recheck_ok or reschedule_ok):
                return False, "followup_terminal", 0, eff_decision
            is_explicit_recheck = recheck_ok
        dedup_key = fingerprint(["m5", self.scope_id, eff_decision.episode or fact["id"]])
        acct = self.store._lifetime_delivery_account_tx(
            conn,
            profile_id=scope.ctx.profile_id,
            owner_user_id=scope.ctx.owner_user_id,
            delivery_channel=scope.ctx.verified_channel,
            dedup_key=dedup_key,
            predecessor_followup_id=str(bound["id"]),
            followup_id=str(bound["id"]),
        )
        if acct.exhausted:
            return False, "lifetime_send_limit_reached", acct.total_used, eff_decision
        reason_tag = "explicit_recheck_after_expired" if is_explicit_recheck else "rescheduled_after_expired"
        return True, reason_tag, acct.total_used, eff_decision

    def _reconcile_bound(self, conn, scope, state, case, bound, fact, decision, now):
        fu_ctx = _managed_fu_ctx(scope, bound, scheduled_fact_ids=frozenset({fact["id"]}))
        if not can_access_followup(fu_ctx, dict(bound))[0]:
            return None
        if self.store.has_pending_restore_divergence(bound["id"], ctx=fu_ctx):
            keep_decision = (
                case["decision"]
                if case is not None
                else ("enrolled" if json.loads(bound["condition_json"]).get("bridge_m4_review") is True else "accepted")
            )
            return keep_decision, "restore_hold"
        if bound["status"] in {"uncertain_sent", "needs_rebind_review"}:
            return ("proposed", "manual_review_required") if decision.status == "eligible" else (
                decision.status, decision.reason
            )

        existing_cond = json.loads(bound["condition_json"])
        updated_cond = dict(existing_cond)
        if decision.category:
            updated_cond["category"] = decision.category
        if state["level"] >= LEVELS["create"] and updated_cond.get("bridge_m5_grant"):
            if updated_cond["bridge_m5_grant"] != scope.grant and state["level"] < LEVELS["enroll"]:
                updated_cond.pop("bridge_m4_review", None)
            updated_cond["bridge_m5_grant"] = scope.grant

        decision = self._resolve_carried_forward_decision(conn, scope, case, bound, fact, decision, now)
        if decision.status == "eligible":
            if decision.binding:
                updated_cond["binding"] = decision.binding
            else:
                updated_cond.pop("binding", None)
            if decision.event_policy_expiry:
                updated_cond["event_policy_expiry"] = decision.event_policy_expiry
            else:
                updated_cond.pop("event_policy_expiry", None)
            if decision.event_delivery_expiry:
                updated_cond["event_delivery_expiry"] = decision.event_delivery_expiry
            else:
                updated_cond.pop("event_delivery_expiry", None)
            has_verified_schedule_change = bool(
                self._has_changed_future_schedule(conn, scope, case, bound, fact, decision, now)
                or self._has_changed_explicit_recheck(conn, scope, case, bound, fact, decision, now)
            )
            recovering_recheck = bool(
                bound["status"] == "needs_recheck"
                and fact.get("verification_state") == "user_confirmed"
                and has_verified_schedule_change
                and self._is_race_induced_needs_recheck(conn, scope, state, case, bound)
            )
            target_status = (
                "active"
                if recovering_recheck
                else (bound["status"] if bound["status"] in NON_AUTO_ACTIVATE_STATUSES else "active")
            )
            # Only refresh generated appointment labels, never custom titles.
            title = bound["title"]
            if decision.category == "appointment" and title in {
                *CATEGORIES["appointment"][:2], "Appointment preparation", "Προετοιμασία ραντεβού",
            }:
                title = self._candidate_title(fact, decision)
            unchanged = (
                bound["bound_fact_id"] == fact["id"]
                and int(bound["bound_revision"]) == int(fact["revision"])
                and bound["bound_structured_sha256"] == fact["structured_sha256"]
                and bound["status"] == target_status
                and bound["next_eval_at_utc"] == decision.next_at
                and bound["deadline_utc"] == decision.deadline
                and bound["title"] == title
                and existing_cond == updated_cond
            )
            rearm = self._rearm_requested_check(
                conn, scope, case, bound, fact, decision, now,
                recovering_recheck=recovering_recheck,
            )
            if not unchanged or rearm:
                rearm_scope = (
                    replace(
                        scope,
                        ctx=replace(scope.ctx, candidate_grant=fu_ctx.candidate_grant),
                        grant=fu_ctx.candidate_grant,
                    )
                    if rearm and fu_ctx.candidate_grant != scope.grant
                    else scope
                )
                res = self.store.rebind_followup(
                    bound["id"],
                    fact["id"],
                    ctx=fu_ctx,
                    actor="m5_policy",
                    event_type="CANDIDATE_RECONCILED",
                    new_status=target_status,
                    reason=decision.reason,
                    next_eval_at_utc=decision.next_at,
                    deadline_utc=decision.deadline,
                    clear_deadline=(decision.deadline is None),
                    condition=updated_cond,
                    title=title if title != bound["title"] else None,
                    extend_send_budget=rearm,
                    _rearm_scope=rearm_scope,
                    _rearm_recipient=scope.verified_recipient,
                    expected_bound_fact_id=bound["bound_fact_id"],
                    expected_bound_revision=int(bound["bound_revision"]),
                    expected_status=bound["status"],
                    expected_state_version=int(bound["state_version"]),
                    expected_target_revision=int(fact["revision"]),
                    expected_target_structured_sha256=fact["structured_sha256"],
                    respect_active_lease=True,
                    astakos_client=self.memory,
                    _candidate_transaction=conn,
                    now=now,
                )
                self._handle_tx_result(res, bound, scope, grant=fu_ctx.candidate_grant)
            enrolled = updated_cond.get("bridge_m4_review") is True
            return ("enrolled" if enrolled else "accepted"), "bound_reconcile"

        if decision.status == "stale":
            latest = self._fact(scope, fact["id"])
            if (
                latest is None
                or int(latest["revision"]) != int(fact["revision"])
                or latest["status"] != "active"
                or not is_interval_current(latest["valid_from"], latest["valid_until"], now)
                or classify(
                    latest,
                    self.config.automatic.recheck_hours,
                    now,
                    event_recheck_cutoff=self.config.automatic.event_recheck_cutoff,
                    gate_policy=self.gate_policy,
                    post_event_outcome_checkin=bool(getattr(self.config, "automatic_post_event_outcome_checkin", False)),
                    adaptive_outcome_checkin=bool(getattr(self.config, "automatic_adaptive_outcome_checkin", False)),
                ).status != "stale"
            ):
                raise RuntimeError("candidate_close_deferred")
            res = self.store.transition_status(
                bound["id"],
                "expired",
                ctx=fu_ctx,
                actor="m5_policy",
                respect_active_lease=True,
                expected_bound_fact_id=bound["bound_fact_id"],
                expected_bound_revision=int(bound["bound_revision"]),
                expected_status=bound["status"],
                expected_state_version=int(bound["state_version"]),
                event_type="CANDIDATE_STALE_EXPIRED",
                reason=decision.reason,
                _candidate_transaction=conn,
                now=now,
            )
            self._handle_tx_result(res, bound, scope, grant=fu_ctx.candidate_grant)
            return "stale", decision.reason

        # Preserve an already-delivered active item through its event day even after the
        # pre-event delivery cutoff has passed (do not downgrade to needs_recheck or rearm).
        if (
            decision.status == "proposed"
            and decision.reason == "no_pre_event_window"
            and bound["status"] == "active"
            and int(bound["sends_count"] or 0) >= 1
            and decision.event_policy_expiry
            and _instant(decision.event_policy_expiry) is not None
            and _instant(decision.event_policy_expiry) > now
        ):
            updated_cond["event_policy_expiry"] = decision.event_policy_expiry
            if decision.event_delivery_expiry:
                updated_cond["event_delivery_expiry"] = decision.event_delivery_expiry
            else:
                updated_cond.pop("event_delivery_expiry", None)
            unchanged = (
                bound["bound_fact_id"] == fact["id"]
                and int(bound["bound_revision"]) == int(fact["revision"])
                and bound["bound_structured_sha256"] == fact["structured_sha256"]
                and existing_cond == updated_cond
            )
            if not unchanged:
                res = self.store.rebind_followup(
                    bound["id"],
                    fact["id"],
                    ctx=fu_ctx,
                    actor="m5_policy",
                    event_type="CANDIDATE_RECONCILED",
                    new_status="active",
                    reason="awaiting_outcome_in_event_window",
                    condition=updated_cond,
                    expected_bound_fact_id=bound["bound_fact_id"],
                    expected_bound_revision=int(bound["bound_revision"]),
                    expected_status=bound["status"],
                    expected_state_version=int(bound["state_version"]),
                    expected_target_revision=int(fact["revision"]),
                    expected_target_structured_sha256=fact["structured_sha256"],
                    respect_active_lease=True,
                    astakos_client=self.memory,
                    _candidate_transaction=conn,
                    now=now,
                )
                self._handle_tx_result(res, bound, scope, grant=fu_ctx.candidate_grant)
            enrolled = updated_cond.get("bridge_m4_review") is True
            return ("enrolled" if enrolled else "accepted"), "bound_reconcile"

        updated_cond.pop("binding", None)
        updated_cond.pop("event_policy_expiry", None)
        updated_cond.pop("event_delivery_expiry", None)
        if fact["verification_state"] == "user_confirmed" and is_interval_current(
            fact["valid_from"], fact["valid_until"], now,
        ):
            rebound_needed = (
                bound["bound_fact_id"] != fact["id"]
                or int(bound["bound_revision"]) != int(fact["revision"])
                or bound["bound_structured_sha256"] != fact["structured_sha256"]
                or bound["status"] != "needs_recheck"
                or bound["deadline_utc"] is not None
                or existing_cond != updated_cond
            )
            if rebound_needed:
                res = self.store.rebind_followup(
                    bound["id"],
                    fact["id"],
                    ctx=fu_ctx,
                    actor="m5_policy",
                    event_type="CANDIDATE_HELD_RECHECK",
                    new_status="needs_recheck",
                    clear_deadline=True,
                    reason=decision.reason,
                    condition=updated_cond,
                    expected_bound_fact_id=bound["bound_fact_id"],
                    expected_bound_revision=int(bound["bound_revision"]),
                    expected_status=bound["status"],
                    expected_state_version=int(bound["state_version"]),
                    expected_target_revision=int(fact["revision"]),
                    expected_target_structured_sha256=fact["structured_sha256"],
                    respect_active_lease=True,
                    astakos_client=self.memory,
                    _candidate_transaction=conn,
                    now=now,
                )
                self._handle_tx_result(res, bound, scope, grant=fu_ctx.candidate_grant)
        else:
            res = self.store.transition_status(
                bound["id"],
                "needs_recheck",
                ctx=fu_ctx,
                actor="m5_policy",
                respect_active_lease=True,
                expected_bound_fact_id=bound["bound_fact_id"],
                expected_bound_revision=int(bound["bound_revision"]),
                expected_status=bound["status"],
                expected_state_version=int(bound["state_version"]),
                clear_deadline=True,
                event_type="CANDIDATE_HELD_RECHECK",
                reason=decision.reason,
                condition=updated_cond,
                _candidate_transaction=conn,
                now=now,
            )
            self._handle_tx_result(res, bound, scope, grant=fu_ctx.candidate_grant)
        return decision.status, decision.reason

    def _handle_superseded(self, conn, scope, case, fact, now):
        children = {_tracked_id(value) for value in fact["children"]} - {""}
        if len(children) > 1 and case and case["source_fact_id"] == fact["id"]:
            if case["decision"] not in {"suppressed", "revoked"}:
                self._save_state(conn, case, "proposed", "ambiguous_lineage", now)
            for child in sorted(children)[:PAGE_SIZE]:
                child_fact = self._fact(scope, child)
                if child_fact is not None:
                    self._link(conn, case["id"], child)

    def _revoke_case_and_managed_followup(self, conn, scope, state, case, now, *, reason="source_revoked"):
        if case is None:
            return
        if case["followup_id"]:
            bound = conn.execute("SELECT * FROM followups WHERE id=?", (case["followup_id"],)).fetchone()
            if bound is not None and bound["status"] in OPEN_STATUSES:
                managed = (
                    _is_scope_m5_managed(bound, scope)
                    if state["level"] >= LEVELS["create"]
                    else json.loads(bound["condition_json"] or "{}").get("bridge_m5_grant") == scope.grant
                )
                if managed and bound["status"] != "uncertain_sent":
                    fu_ctx = _managed_fu_ctx(scope, bound)
                    if (
                        fu_ctx is not None
                        and can_access_followup(fu_ctx, dict(bound))[0]
                        and not self.store.has_pending_restore_divergence(bound["id"], ctx=fu_ctx)
                    ):
                        res = self.store.transition_status(
                            bound["id"],
                            "cancelled",
                            ctx=fu_ctx,
                            actor="m5_policy",
                            respect_active_lease=True,
                            expected_bound_fact_id=bound["bound_fact_id"],
                            expected_bound_revision=int(bound["bound_revision"]),
                            expected_status=bound["status"],
                            expected_state_version=int(bound["state_version"]),
                            event_type="CANDIDATE_SOURCE_REVOKED",
                            reason="bound_fact_revoked",
                            _candidate_transaction=conn,
                            now=now,
                        )
                        self._handle_tx_result(res, bound, scope, grant=fu_ctx.candidate_grant)
        if case["decision"] != "suppressed":
            self._save_state(conn, case, "revoked", reason, now, clear=True)

    def _lineage_block_state(self, conn, case, bound, fact, decision):
        """Enforce suppression, uncertain-delivery quarantine, and lifetime send budget across dedup lineage."""
        lineage_suppressed_reason = None
        lineage_uncertain = False
        other_lineage_sends = 0
        raw_env = (fact.get("structured") or {}).get("followup_v1")
        lineage_eps = raw_env.get("dedup_lineage_episode_keys") if isinstance(raw_env, dict) else None
        if isinstance(lineage_eps, list):
            cats = tuple(
                dict.fromkeys(
                    c for c in (decision.category, "appointment", "task", "commitment", "outcome_checkin") if c
                )
            )
            lineage_keys = list(
                dict.fromkeys(
                    fingerprint([cat, ep])
                    for ep in lineage_eps[:8]
                    if isinstance(ep, str) and SAFE_ID.fullmatch(ep)
                    for cat in cats
                )
            )
            if lineage_keys:
                lph = ",".join("?" for _ in lineage_keys)
                lcases = conn.execute(
                    f"SELECT id, decision, reason, followup_id FROM candidate_cases WHERE scope=? AND case_key IN ({lph})",
                    (self.scope_id, *lineage_keys),
                ).fetchall()
                for lc in lcases:
                    if case is not None and lc["id"] == case["id"]:
                        continue
                    if (
                        lineage_suppressed_reason is None
                        and lc["decision"] == "suppressed"
                        and lc["reason"] in {"owner_cancelled", "owner_dismissed", "owner_suppressed"}
                    ):
                        lineage_suppressed_reason = lc["reason"]
                    if lc["followup_id"]:
                        if bound is not None and lc["followup_id"] == bound["id"]:
                            continue
                        lfu = conn.execute(
                            "SELECT id, status, sends_count FROM followups WHERE id=?", (lc["followup_id"],)
                        ).fetchone()
                        if lfu is not None:
                            if lfu["status"] == "cancelled" and lineage_suppressed_reason is None:
                                lineage_suppressed_reason = "owner_cancelled"
                            if lfu["status"] == "uncertain_sent":
                                lineage_uncertain = True
                            else:
                                att_unc = conn.execute(
                                    "SELECT 1 FROM delivery_attempts WHERE followup_id=? AND status IN ('claimed','uncertain') LIMIT 1",
                                    (lfu["id"],),
                                ).fetchone()
                                if att_unc is not None:
                                    lineage_uncertain = True
                            other_lineage_sends += int(lfu["sends_count"] or 0)

        lineage_block_reason = lineage_suppressed_reason or (
            "lineage_uncertain_delivery"
            if lineage_uncertain
            else ("lineage_budget_exhausted" if other_lineage_sends >= 1 else None)
        )
        return lineage_suppressed_reason, lineage_uncertain, other_lineage_sends, lineage_block_reason

    def _reconcile_renewed_grants(self, conn, scope, state, now):
        """Deterministically reconcile eligible active M5 follow-ups after valid consent epoch renewal.

        Preserves follow-up ID, schedule, lifetime send budget, suppression, and quarantine state.
        Makes zero LLM calls and never requires a new Memory revision.
        """
        if state["level"] < LEVELS["create"] or not scope.grant:
            return
        cursor = str(state.get("grant_reconcile_cursor") or "")
        rows = conn.execute(
            """SELECT c.* FROM candidate_cases c
               JOIN followups f ON f.id = c.followup_id
               WHERE c.scope = ?
                 AND c.id > ?
                 AND c.decision IN ('accepted', 'enrolled')
                 AND f.status IN ('active', 'snoozed', 'needs_recheck')
                 AND (c.policy_epoch < ? OR COALESCE(json_extract(f.condition_json, '$.bridge_m5_grant'), '') != ?)
               ORDER BY c.id LIMIT ?""",
            (self.scope_id, cursor, state["epoch"], scope.grant, SWEEP_SIZE),
        ).fetchall()
        policy = self.config.automatic
        ts = utc_now(now)
        had_deferred = False

        for case in rows:
            bound = conn.execute("SELECT * FROM followups WHERE id=?", (case["followup_id"],)).fetchone()
            if (
                bound is None
                or bound["status"] not in {"active", "snoozed", "needs_recheck"}
                or not _is_scope_m5_managed(bound, scope)
            ):
                continue
            fu_ctx = _managed_fu_ctx(scope, bound)
            if fu_ctx is None or not can_access_followup(fu_ctx, dict(bound))[0]:
                continue
            if self.store.has_pending_restore_divergence(bound["id"], ctx=fu_ctx):
                had_deferred = True
                continue
            fact = self._fact(scope, case["source_fact_id"])
            if fact is None:
                unscoped_probe = (
                    self._fact(scope, case["source_fact_id"], allow_unscoped_lineage=True)
                    if not scope.include_unscoped
                    else None
                )
                if unscoped_probe is None or unscoped_probe["status"] in {"forgotten", "archived"}:
                    self._save_state(conn, case, "revoked", "source_unavailable", now, clear=True)
                continue
            if fact["status"] == "revoked":
                self._revoke_case_and_managed_followup(conn, scope, state, case, now, reason="source_revoked")
                continue
            if fact["status"] == "superseded":
                state["sweep_pending"] = True
                continue
            if fact["status"] != "active" or not is_interval_current(fact["valid_from"], fact["valid_until"], now):
                self._expire_or_hold_invalid(conn, scope, state, case, fact, now)
                continue
            if (
                bound["bound_fact_id"] != fact["id"]
                or int(bound["bound_revision"]) != int(fact["revision"])
            ):
                continue

            decision = classify(
                fact,
                policy.recheck_hours,
                now,
                event_recheck_cutoff=policy.event_recheck_cutoff,
                gate_policy=self.gate_policy,
                post_event_outcome_checkin=bool(getattr(self.config, "automatic_post_event_outcome_checkin", False)),
                adaptive_outcome_checkin=bool(getattr(self.config, "automatic_adaptive_outcome_checkin", False)),
            )
            _, _, _, lineage_block_reason = self._lineage_block_state(conn, case, bound, fact, decision)
            if lineage_block_reason is not None:
                res = self.store.transition_status(
                    bound["id"],
                    "expired",
                    ctx=fu_ctx,
                    actor="m5_policy",
                    respect_active_lease=True,
                    expected_bound_fact_id=bound["bound_fact_id"],
                    expected_bound_revision=int(bound["bound_revision"]),
                    expected_status=bound["status"],
                    expected_state_version=int(bound["state_version"]),
                    event_type="CANDIDATE_STALE_EXPIRED",
                    reason=lineage_block_reason,
                    _candidate_transaction=conn,
                    now=now,
                )
                if res.get("reason") == "orphaned_attempt_marked_uncertain":
                    self._handle_tx_result(res, bound, scope, grant=fu_ctx.candidate_grant)
                if res.get("status") == "rejected":
                    had_deferred = True
                    continue
                self._save_state(conn, case, "suppressed", lineage_block_reason, now)
                continue

            if decision.status == "resolved":
                close = "completed" if decision.reason in {"confirmed_completion", "response_acknowledged"} else "cancelled"
                if self._close(conn, scope, bound, close, fact["id"], fact["revision"], now):
                    self._save_state(conn, case, "suppressed", decision.reason, now)
                else:
                    had_deferred = True
                continue
            if decision.status == "stale":
                res = self.store.transition_status(
                    bound["id"],
                    "expired",
                    ctx=fu_ctx,
                    actor="m5_policy",
                    respect_active_lease=True,
                    expected_bound_fact_id=bound["bound_fact_id"],
                    expected_bound_revision=int(bound["bound_revision"]),
                    expected_status=bound["status"],
                    expected_state_version=int(bound["state_version"]),
                    event_type="CANDIDATE_STALE_EXPIRED",
                    reason=decision.reason,
                    _candidate_transaction=conn,
                    now=now,
                )
                if res.get("reason") == "orphaned_attempt_marked_uncertain":
                    self._handle_tx_result(res, bound, scope, grant=fu_ctx.candidate_grant)
                if res.get("status") == "rejected":
                    had_deferred = True
                    continue
                self._save_state(conn, case, "stale", decision.reason, now)
                continue
            if decision.status == "suppressed":
                res = self.store.transition_status(
                    bound["id"],
                    "expired",
                    ctx=fu_ctx,
                    actor="m5_policy",
                    respect_active_lease=True,
                    expected_bound_fact_id=bound["bound_fact_id"],
                    expected_bound_revision=int(bound["bound_revision"]),
                    expected_status=bound["status"],
                    expected_state_version=int(bound["state_version"]),
                    event_type="CANDIDATE_STALE_EXPIRED",
                    reason=decision.reason,
                    _candidate_transaction=conn,
                    now=now,
                )
                if res.get("reason") == "orphaned_attempt_marked_uncertain":
                    self._handle_tx_result(res, bound, scope, grant=fu_ctx.candidate_grant)
                if res.get("status") == "rejected":
                    had_deferred = True
                    continue
                self._save_state(conn, case, "suppressed", decision.reason, now)
                continue
            if decision.status != "eligible":
                # Fail closed on proposed/non-eligible classifications after policy change.
                continue

            try:
                existing_cond = json.loads(bound["condition_json"] or "{}")
            except (ValueError, TypeError):
                continue
            if not isinstance(existing_cond, dict):
                continue
            updated_cond = dict(existing_cond)
            updated_cond["bridge_m5_grant"] = scope.grant
            if state["level"] < LEVELS["enroll"]:
                updated_cond.pop("bridge_m4_review", None)
            elif existing_cond.get("bridge_m4_review") is True or case["decision"] == "enrolled":
                updated_cond["bridge_m4_review"] = True

            res = self.store.transition_status(
                bound["id"],
                bound["status"],
                ctx=fu_ctx,
                actor="m5_policy",
                respect_active_lease=True,
                expected_bound_fact_id=bound["bound_fact_id"],
                expected_bound_revision=int(bound["bound_revision"]),
                expected_status=bound["status"],
                expected_state_version=int(bound["state_version"]),
                event_type="CANDIDATE_GRANT_RECONCILED",
                reason="consent_epoch_renewed",
                condition=updated_cond,
                _candidate_transaction=conn,
                now=now,
            )
            if res.get("reason") == "orphaned_attempt_marked_uncertain":
                self._handle_tx_result(res, bound, scope, grant=fu_ctx.candidate_grant)
            if res.get("status") == "rejected":
                had_deferred = True
                continue
            new_decision = "enrolled" if updated_cond.get("bridge_m4_review") is True else "accepted"
            conn.execute(
                """UPDATE candidate_cases
                   SET policy_epoch = ?, decision = ?, reason = 'grant_reconciled',
                       updated_at = ?, state_version = state_version + 1
                   WHERE id = ?""",
                (state["epoch"], new_decision, ts, case["id"]),
            )

        if len(rows) == SWEEP_SIZE:
            state["grant_reconcile_cursor"] = rows[-1]["id"]
            if had_deferred:
                state["grant_reconcile_retry"] = True
        elif had_deferred or state.pop("grant_reconcile_retry", False):
            state["grant_reconcile_cursor"] = ""
        else:
            state.pop("grant_reconcile_cursor", None)
            state["grant_reconcile_epoch"] = state["epoch"]

    def _consume(self, conn, scope, state, action, fact_id, now, *, event_ts="", fresh_active_in_tick=None):
        existing = self._case(conn, fact_id)
        fact = self._fact(scope, fact_id)
        if action == "REVOKE":
            target_case = existing if (existing is not None and existing["source_fact_id"] == fact_id) else None
            if target_case is None and fact is not None:
                parents, ambiguous = self._resolve_parents(conn, scope, fact, now)
                if not ambiguous:
                    target_case = next(iter(parents.values()), None)
            if target_case is not None:
                # If the current snapshot is already active (REVOKE -> RESTORE within one poll window),
                # preserve any candidate/follow-up created against the restored fact instead of cancelling it.
                if fact is not None and fact["status"] == "active":
                    if fresh_active_in_tick is not None and fact_id in fresh_active_in_tick:
                        return
                    revoke_dt = _instant(event_ts) if event_ts else None
                    if revoke_dt is not None:
                        bound_row = (
                            conn.execute("SELECT created_at_utc FROM followups WHERE id=?", (target_case["followup_id"],)).fetchone()
                            if target_case["followup_id"] else None
                        )
                        ref_dt = _instant(bound_row["created_at_utc"]) if bound_row is not None else _instant(target_case["created_at"])
                        if ref_dt is not None and ref_dt > revoke_dt:
                            return
                self._revoke_case_and_managed_followup(conn, scope, state, target_case, now, reason="source_revoked")
                return
            if fact is None or fact["status"] == "revoked":
                return
        if fact is None or fact["status"] in {"forgotten", "archived"}:
            if existing and existing["source_fact_id"] == fact_id:
                self._save_state(conn, existing, "revoked", "source_unavailable", now, clear=True)
            return
        if fact["status"] == "revoked":
            target_case = existing if (existing is not None and existing["source_fact_id"] == fact_id) else None
            if target_case is None:
                parents, ambiguous = self._resolve_parents(conn, scope, fact, now)
                if ambiguous:
                    return
                target_case = next(iter(parents.values()), None)
            self._revoke_case_and_managed_followup(conn, scope, state, target_case, now, reason="source_revoked")
            return
        if fact["status"] == "superseded":
            self._handle_superseded(conn, scope, existing, fact, now)
            return  # The committed UPDATE/MERGE event supplies a new target.
        if fact["status"] != "active" or not is_interval_current(fact["valid_from"], fact["valid_until"], now):
            case = existing
            if case is None:
                parents, ambiguous = self._resolve_parents(conn, scope, fact, now)
                if ambiguous:
                    return
                case = next(iter(parents.values()), None)
            self._expire_or_hold_invalid(conn, scope, state, case, fact, now)
            return
        if fresh_active_in_tick is not None:
            fresh_active_in_tick.add(fact_id)
        self._consider(conn, scope, state, existing, fact, now)

    def _consider(self, conn, scope, state, existing, fact, now, *, allow_reclassify=False, allow_clock_reclassify=False):
        fact_id = fact["id"]
        policy = self.config.automatic
        decision = classify(
            fact, policy.recheck_hours, now,
            event_recheck_cutoff=policy.event_recheck_cutoff,
            gate_policy=self.gate_policy,
            post_event_outcome_checkin=bool(getattr(self.config, "automatic_post_event_outcome_checkin", False)),
            adaptive_outcome_checkin=bool(getattr(self.config, "automatic_adaptive_outcome_checkin", False)),
        )
        parents, ambiguous = self._resolve_parents(conn, scope, fact, now)
        if ambiguous:
            return

        case = existing if existing is not None else next(iter(parents.values()), None)
        if case is None and decision.episode:
            case = conn.execute(
                "SELECT * FROM candidate_cases WHERE scope=? AND case_key=?", (self.scope_id, decision.episode),
            ).fetchone()
        clock_reclassifying = bool(
            allow_clock_reclassify
            and case is not None
            and case["policy_epoch"] == state["epoch"]
            and case["decision"] == "proposed"
            and not case["followup_id"]
            and decision.status == "eligible"
            and decision.category == "outcome_checkin"
        )
        upgrading = bool(
            (
                allow_reclassify
                and case is not None
                and case["policy_epoch"] == state["epoch"]
                and (case["classifier"] != CLASSIFIER_VERSION or case["reason"] == "restore_hold")
            )
            or clock_reclassifying
        )
        if case is not None:
            self._link(conn, case["id"], fact_id)
            if case["decision"] in {"suppressed", "revoked"} or case["reason"] == "ambiguous_lineage":
                return
            if not upgrading and case["source_fact_id"] == fact_id and case["source_revision"] >= fact["revision"]:
                return
            if case["source_fact_id"] != fact_id and case["id"] not in parents:
                return  # Same explicit episode with an independent fact is a dedup hit.
            if case["policy_epoch"] != state["epoch"]:
                # Never silently re-enroll unchanged or unbound old-epoch cases.
                # Allow verified new Memory revisions continuing an M5-managed follow-up in this scope.
                old_bound = (
                    conn.execute("SELECT * FROM followups WHERE id=?", (case["followup_id"],)).fetchone()
                    if case["followup_id"] else None
                )
                if (state["level"] < LEVELS["create"]
                        or case["id"] not in parents
                        or fact_id == case["source_fact_id"]
                        or int(fact["revision"]) <= int(case["source_revision"])
                        or not _is_scope_m5_managed(old_bound, scope)):
                    return

        bound = None
        if case is not None and case["followup_id"]:
            bound = conn.execute("SELECT * FROM followups WHERE id=?", (case["followup_id"],)).fetchone()
        if bound is None and decision.status in {"eligible", "resolved"}:
            bound = conn.execute(
                """SELECT * FROM followups WHERE profile_id=? AND owner_user_id=? AND delivery_channel=?
                   AND (root_fact_id=? OR bound_fact_id=?) ORDER BY created_at_utc DESC LIMIT 1""",
                (scope.ctx.profile_id, scope.ctx.owner_user_id, scope.ctx.verified_channel, fact_id, fact_id),
            ).fetchone()

        # Enforce suppression, uncertain-delivery quarantine, and lifetime send budget across
        # dedup_lineage_episode_keys (including cross-category dedup pairs), explicitly excluding
        # this case and its own bound follow-up so a winner never self-suppresses.
        (
            lineage_suppressed_reason,
            lineage_uncertain,
            other_lineage_sends,
            lineage_block_reason,
        ) = self._lineage_block_state(conn, case, bound, fact, decision)

        status, reason = decision.status, decision.reason
        followup_id = bound["id"] if bound is not None else None
        managed = (
            _is_scope_m5_managed(bound, scope)
            if state["level"] >= LEVELS["create"]
            else bool(bound and json.loads(bound["condition_json"] or "{}").get("bridge_m5_grant") == scope.grant)
        )
        if bound is not None and bound["status"] == "cancelled":
            status, reason = "suppressed", "owner_cancelled"
        elif bound is not None and bound["status"] not in OPEN_STATUSES:
            if lineage_block_reason is not None:
                status, reason = "suppressed", lineage_block_reason
            else:
                recreate_ok, recreate_reason, lifetime_sends, eff_decision = (
                    self._can_recreate_after_expired(conn, scope, state, case, bound, fact, decision, now)
                    if managed else (False, "followup_terminal", 0, decision)
                )
                if recreate_ok:
                    decision = eff_decision
                    status, reason, followup_id = self._create(
                        conn, scope, state, fact, decision, now,
                        predecessor_followup_id=bound["id"],
                        prior_lifetime_sends=lifetime_sends,
                        success_reason=recreate_reason,
                    )
                elif bound["status"] == "expired" and recreate_reason == "followup_terminal":
                    status, reason = "stale", "followup_expired"
                elif bound["status"] == "expired" and recreate_reason == "restore_hold":
                    status, reason = "stale", "restore_hold"
                else:
                    status, reason = "suppressed", recreate_reason
        elif decision.status == "resolved":
            fu_ctx = _managed_fu_ctx(scope, bound) if bound is not None else None
            if (
                managed
                and bound["status"] not in {"uncertain_sent", "needs_rebind_review"}
                and can_access_followup(fu_ctx, dict(bound))[0]
            ):
                if self.store.has_pending_restore_divergence(bound["id"], ctx=fu_ctx):
                    status, reason = "suppressed", "restore_hold"
                else:
                    close = "completed" if decision.reason in {"confirmed_completion", "response_acknowledged"} else "cancelled"
                    if not self._close(conn, scope, bound, close, fact_id, fact["revision"], now):
                        status, reason = "suppressed", "restore_hold"
                    else:
                        status = "suppressed"
            else:
                status = "suppressed"
        elif bound is not None:
            # Apply lineage suppression, uncertain-delivery fence, and shared budget even when
            # the winning episode ALREADY has a bound follow-up (e.g. both enrolled prior to dedup).
            if lineage_block_reason is not None and bound["status"] in OPEN_STATUSES:
                if managed and bound["status"] not in {"uncertain_sent", "needs_rebind_review"}:
                    fu_ctx = _managed_fu_ctx(scope, bound)
                    if fu_ctx is not None and can_access_followup(fu_ctx, dict(bound))[0]:
                        res = self.store.transition_status(
                            bound["id"],
                            "expired",
                            ctx=fu_ctx,
                            actor="m5_policy",
                            respect_active_lease=True,
                            expected_bound_fact_id=bound["bound_fact_id"],
                            expected_bound_revision=int(bound["bound_revision"]),
                            expected_status=bound["status"],
                            expected_state_version=int(bound["state_version"]),
                            event_type="CANDIDATE_STALE_EXPIRED",
                            reason=lineage_block_reason,
                            _candidate_transaction=conn,
                            now=now,
                        )
                        if res.get("status") == "rejected":
                            # Active lease (or concurrent mutation/quarantine): do not overwrite
                            # candidate_cases to suppressed yet so the next tick retries cleanly.
                            return
                status, reason = "suppressed", lineage_block_reason
            elif managed:
                reconciled = self._reconcile_bound(conn, scope, state, case, bound, fact, decision, now)
                if reconciled is not None:
                    status, reason = reconciled
            elif decision.status == "eligible":
                status, reason = "accepted", "existing_followup"
        elif lineage_suppressed_reason is not None:
            status, reason = "suppressed", lineage_suppressed_reason
        elif decision.status == "eligible":
            if lineage_uncertain:
                status, reason = "suppressed", "lineage_uncertain_delivery"
            elif other_lineage_sends >= 1:
                status, reason = "suppressed", "lineage_budget_exhausted"
            elif state["level"] < LEVELS["create"]:
                status, reason = "proposed", "detection_only"
            else:
                status, reason, followup_id = self._create(conn, scope, state, fact, decision, now)

        case_id = case["id"] if case is not None else uuid4().hex
        ts = utc_now(now)
        conn.execute(
            """INSERT INTO candidate_cases
               (id,scope,case_key,source_fact_id,source_revision,semantic,category,trigger_kind,decision,reason,
                classifier,schedule_policy,next_eval_at,deadline,policy_epoch,followup_id,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(id) DO UPDATE SET source_fact_id=excluded.source_fact_id,
               source_revision=excluded.source_revision, semantic=excluded.semantic, category=excluded.category,
               trigger_kind=excluded.trigger_kind, decision=excluded.decision, reason=excluded.reason,
               classifier=excluded.classifier, schedule_policy=excluded.schedule_policy,
               next_eval_at=excluded.next_eval_at, deadline=excluded.deadline,
               policy_epoch=excluded.policy_epoch,
               followup_id=excluded.followup_id, updated_at=excluded.updated_at, state_version=state_version+1""",
            (case_id, self.scope_id, case["case_key"] if case is not None else decision.episode or fingerprint([fact_id]),
             fact_id, fact["revision"], decision.semantic, decision.category, decision.trigger, status, reason,
             CLASSIFIER_VERSION, decision.schedule_policy, decision.next_at, decision.deadline, state["epoch"],
             followup_id, ts, ts),
        )
        self._link(conn, case_id, fact_id)

    def _reclassify_upgraded(self, conn, scope, state, now):
        upgrade_rows = conn.execute(
            """SELECT * FROM candidate_cases
               WHERE scope=? AND policy_epoch=? AND classifier!=? AND reason!='ambiguous_lineage'
                 AND (decision='proposed' OR (decision IN ('accepted','enrolled') AND schedule_policy IN ('event_policy_recheck','explicit')))
               ORDER BY id LIMIT ?""",
            (self.scope_id, state["epoch"], CLASSIFIER_VERSION, SWEEP_SIZE),
        ).fetchall()
        hold_rows = conn.execute(
            """SELECT * FROM candidate_cases
               WHERE scope=? AND policy_epoch=? AND reason='restore_hold'
                 AND decision NOT IN ('revoked','suppressed')
               ORDER BY id LIMIT ?""",
            (self.scope_id, state["epoch"], SWEEP_SIZE),
        ).fetchall()
        seen_ids = set()
        rows = []
        for row in (*upgrade_rows, *hold_rows):
            if row["id"] not in seen_ids:
                seen_ids.add(row["id"])
                rows.append(row)
        for case in rows:
            if case["reason"] == "restore_hold" and case["followup_id"]:
                fu_ctx = replace(scope.ctx, review_dependency_ids=frozenset({case["followup_id"]}))
                if self.store.has_pending_restore_divergence(case["followup_id"], ctx=fu_ctx):
                    continue
            fact = self._fact(scope, case["source_fact_id"])
            if fact is None or fact["status"] in {"forgotten", "archived"}:
                self._save_state(conn, case, "revoked", "source_unavailable", now, clear=True)
                continue
            if fact["status"] == "revoked":
                self._revoke_case_and_managed_followup(conn, scope, state, case, now, reason="source_revoked")
                continue
            if fact["status"] == "superseded":
                self._handle_superseded(conn, scope, case, fact, now)
                continue
            if fact["status"] != "active" or not is_interval_current(fact["valid_from"], fact["valid_until"], now):
                self._expire_or_hold_invalid(conn, scope, state, case, fact, now)
                continue
            self._consider(conn, scope, state, case, fact, now, allow_reclassify=True)

    def _candidate_title(self, fact, decision):
        is_greek = self.config.language.split("-", 1)[0] == "el"
        title = CATEGORIES[decision.category][1 if is_greek else 0]
        groups = candidate_groups(fact.get("structured", {}))
        if (decision.category == "appointment" and len(groups) == 1
                and groups[0][1].get("requires_preparation") is True):
            title = "Προετοιμασία ραντεβού" if is_greek else "Appointment preparation"
        return title

    def _create(
        self, conn, scope, state, fact, decision, now,
        *, predecessor_followup_id=None, prior_lifetime_sends=0, success_reason=None,
    ):
        enrolled = state["level"] == LEVELS["enroll"]
        condition = {"category": decision.category, "bridge_m5_grant": scope.grant}
        if enrolled:
            condition["bridge_m4_review"] = True
        if decision.binding:
            condition["binding"] = decision.binding
        if decision.event_policy_expiry:
            condition["event_policy_expiry"] = decision.event_policy_expiry
        if decision.event_delivery_expiry:
            condition["event_delivery_expiry"] = decision.event_delivery_expiry
        if predecessor_followup_id:
            condition["predecessor_followup_id"] = predecessor_followup_id
            condition["prior_lifetime_sends"] = int(prior_lifetime_sends)
        title = self._candidate_title(fact, decision)
        ctx = replace(scope.ctx, scheduled_fact_ids=frozenset({fact["id"]}))
        result = self.store.create_followup(
            ctx=ctx, fact={"id": fact["id"], "revision": fact["revision"], "owner_user_id": ctx.owner_user_id,
                           "applicable_channel": fact["applicable_channel"],
                           "structured_sha256": fact["structured_sha256"]},
            title=title, trigger_kind=decision.trigger, next_eval_at=decision.next_at, deadline=decision.deadline,
            delivery_channel=ctx.verified_channel, condition=condition, max_sends=1, actor="m5_policy",
            dedup_key=fingerprint(["m5", self.scope_id, decision.episode or fact["id"]]),
            _candidate_transaction=conn, now=now,
        )
        if result["status"] == "created":
            eff_reason = success_reason or ("explicit_recheck_after_expired" if predecessor_followup_id else decision.reason)
            return ("enrolled" if enrolled else "accepted"), eff_reason, result["id"]
        if result.get("reason") == "duplicate_open_followup":
            return "accepted", "existing_followup", result.get("existing_id")
        if result.get("reason") == "lifetime_send_limit_reached":
            return "suppressed", "lifetime_send_limit_reached", None
        return "stale", "binding_rejected", None

    def _repair_terminal_binding(self, conn, scope, state, case, bound, now):
        """Recover a previously held managed item (or reconciler-rebound active item), never create or re-enroll."""
        if (case["decision"] not in {"accepted", "enrolled"}
                or case["reason"] == "ambiguous_lineage"
                or bound["status"] not in {"needs_recheck", "active"}
                or bound["bound_fact_id"] == case["source_fact_id"]
                or not (case["policy_epoch"] == state["epoch"] or state["level"] >= LEVELS["create"])
                or not _is_scope_m5_managed(bound, scope)):
            return
        fu_ctx = _managed_fu_ctx(scope, bound)
        if (not can_access_followup(fu_ctx, dict(bound))[0]
                or self.store.has_pending_restore_divergence(bound["id"], ctx=fu_ctx)):
            return
        target = self._fact(scope, bound["bound_fact_id"])
        if (target is None or target["status"] != "active"
                or int(target["revision"]) != int(bound["bound_revision"])
                or target["structured_sha256"] != bound["bound_structured_sha256"]
                or not is_interval_current(target["valid_from"], target["valid_until"], now)):
            return
        decision = classify(
            target, self.config.automatic.recheck_hours, now,
            event_recheck_cutoff=self.config.automatic.event_recheck_cutoff,
            gate_policy=self.gate_policy,
            post_event_outcome_checkin=bool(getattr(self.config, "automatic_post_event_outcome_checkin", False)),
            adaptive_outcome_checkin=bool(getattr(self.config, "automatic_adaptive_outcome_checkin", False)),
        )
        if decision.status != "resolved" and not (
            case["policy_epoch"] == state["epoch"]
            and decision.status == "eligible"
            and (bound["status"] == "active" or self._is_race_induced_needs_recheck(conn, scope, state, case, bound))
        ):
            return
        parents, ambiguous = self._resolve_parents(conn, scope, target, now)
        if not ambiguous and set(parents) == {case["id"]}:
            self._consider(conn, scope, state, case, target, now)

    def _reconcile_superseded_bound_unscoped(self, conn, scope, state, case, fact, bound, now):
        """Follow a verified reciprocal lineage chain for an already-bound follow-up when scope becomes unscoped."""
        held_managed = (
            bound["status"] == "needs_recheck"
            and json.loads(bound["condition_json"]).get("bridge_m5_grant") == scope.grant
        )
        if (scope.include_unscoped
                or case["policy_epoch"] != state["epoch"]
                or (case["decision"] not in {"accepted", "enrolled"} and not held_managed)
                or case["reason"] == "ambiguous_lineage"
                or case["source_fact_id"] != fact["id"]
                or bound["status"] not in OPEN_STATUSES
                or bound["owner_user_id"] != scope.ctx.owner_user_id):
            return
        cur = fact
        seen = {fact["id"]}
        leaf = None
        for _ in range(PAGE_SIZE):
            children = [_tracked_id(c) for c in (cur.get("children") or []) if _tracked_id(c)]
            if len(children) != 1 or cur["status"] != "superseded":
                break
            cid = children[0]
            if cid in seen:
                break
            seen.add(cid)
            nxt = self._fact(scope, cid, allow_unscoped_lineage=True)
            if (nxt is None or nxt.get("parents") != [cur["id"]]
                    or int(nxt["revision"]) <= int(cur["revision"])
                    or nxt["verification_state"] != "user_confirmed"
                    or nxt.get("source_veto")):
                break
            cur = nxt
            if cur["status"] != "superseded":
                leaf = cur
                break
        if leaf is None or leaf.get("applicable_channel") not in {None, scope.ctx.verified_channel}:
            return
        lineage_scope = replace(scope, include_unscoped=True)
        if leaf["status"] in {"forgotten", "archived"}:
            self._save_state(conn, case, "revoked", "source_unavailable", now, clear=True)
            return
        if leaf["status"] == "revoked":
            self._revoke_case_and_managed_followup(conn, lineage_scope, state, case, now, reason="source_revoked")
            return
        if leaf["status"] != "active" or not is_interval_current(leaf["valid_from"], leaf["valid_until"], now):
            self._expire_or_hold_invalid(conn, lineage_scope, state, case, leaf, now)
            return
        self._consider(conn, lineage_scope, state, case, leaf, now)

    def _sweep(self, conn, scope, state, now):
        rows = conn.execute(
            """SELECT * FROM candidate_cases WHERE scope=? AND id>? AND decision NOT IN ('revoked','suppressed')
               ORDER BY id LIMIT ?""", (self.scope_id, state.get("sweep", ""), SWEEP_SIZE),
        ).fetchall()
        for case in rows:
            bound = (conn.execute("SELECT * FROM followups WHERE id=?", (case["followup_id"],)).fetchone()
                     if case["followup_id"] else None)
            allow_bound_unscoped = bool(
                not scope.include_unscoped
                and bound is not None
                and bound["status"] in (OPEN_STATUSES | {"expired"})
                and bound["owner_user_id"] == scope.ctx.owner_user_id
            )
            fact = self._fact(scope, case["source_fact_id"], allow_unscoped_lineage=allow_bound_unscoped)
            if fact is None or fact["status"] in {"forgotten", "archived"}:
                self._save_state(conn, case, "revoked", "source_unavailable", now, clear=True)
                continue
            if fact["status"] == "revoked":
                self._revoke_case_and_managed_followup(conn, scope, state, case, now, reason="source_revoked")
                continue
            if bound and bound["status"] == "cancelled":
                self._save_state(conn, case, "suppressed", "owner_cancelled", now)
            elif bound and bound["status"] == "completed":
                self._save_state(conn, case, "suppressed", bound["close_reason"] or "followup_completed", now)
            elif bound and bound["status"] == "expired":
                if case["decision"] in {"accepted", "enrolled"}:
                    self._save_state(conn, case, "stale", bound["close_reason"] or "followup_expired", now)
                if (fact["status"] == "superseded"
                        and str(bound["close_reason"] or "") in _AUTO_EXPIRED_CLOSE_REASONS
                        and (case["policy_epoch"] == state["epoch"] or state["level"] >= LEVELS["create"])
                        and _is_scope_m5_managed(bound, scope)):
                    cur = fact
                    seen = {fact["id"]}
                    leaf = None
                    for _ in range(PAGE_SIZE):
                        children = [_tracked_id(c) for c in (cur.get("children") or []) if _tracked_id(c)]
                        if len(children) != 1 or cur["status"] != "superseded":
                            break
                        cid = children[0]
                        if cid in seen:
                            break
                        seen.add(cid)
                        nxt = self._fact(scope, cid, allow_unscoped_lineage=True)
                        if (nxt is None or nxt.get("parents") != [cur["id"]]
                                or int(nxt["revision"]) <= int(cur["revision"])
                                or nxt["verification_state"] != "user_confirmed"
                                or nxt.get("source_veto")):
                            break
                        cur = nxt
                        if cur["status"] != "superseded":
                            leaf = cur
                            break
                    if leaf is not None and leaf["status"] == "active" and is_interval_current(leaf["valid_from"], leaf["valid_until"], now):
                        case = conn.execute("SELECT * FROM candidate_cases WHERE id=?", (case["id"],)).fetchone()
                        self._consider(conn, scope, state, case, leaf, now)
            elif bound and fact["status"] == "superseded":
                if not scope.include_unscoped:
                    self._reconcile_superseded_bound_unscoped(conn, scope, state, case, fact, bound, now)
                self._repair_terminal_binding(conn, scope, state, case, bound, now)
        state["sweep_pending"] = len(rows) == SWEEP_SIZE
        state["sweep"] = rows[-1]["id"] if state["sweep_pending"] else ""

    def _sweep_proposed_staleness(self, conn, scope, state, now):
        """Bounded, clock-driven staleness re-evaluation for proposed cases (0 LLM calls)."""
        from datetime import timedelta

        cursor = str(state.get("proposed_sweep_cursor") or "")
        rows = conn.execute(
            """SELECT * FROM candidate_cases
               WHERE scope=? AND id>? AND decision='proposed' AND reason!='ambiguous_lineage'
               ORDER BY id LIMIT ?""",
            (self.scope_id, cursor, SWEEP_SIZE),
        ).fetchall()
        policy = self.config.automatic
        for case in rows:
            fact = self._fact(scope, case["source_fact_id"])
            if fact is None or fact["status"] in {"forgotten", "archived"}:
                self._save_state(conn, case, "revoked", "source_unavailable", now, clear=True)
                continue
            if fact["status"] == "revoked":
                self._revoke_case_and_managed_followup(conn, scope, state, case, now, reason="source_revoked")
                continue
            if fact["status"] != "active":
                continue
            decision = classify(
                fact, policy.recheck_hours, now,
                event_recheck_cutoff=policy.event_recheck_cutoff,
                gate_policy=self.gate_policy,
                post_event_outcome_checkin=bool(getattr(self.config, "automatic_post_event_outcome_checkin", False)),
                adaptive_outcome_checkin=bool(getattr(self.config, "automatic_adaptive_outcome_checkin", False)),
            )
            if decision.status == "stale":
                self._save_state(conn, case, "stale", decision.reason, now, clear=True)
            elif (
                decision.status == "eligible"
                and decision.category == "outcome_checkin"
                and getattr(self.config, "automatic_post_event_outcome_checkin", False)
                and not case["followup_id"]
            ):
                self._consider(conn, scope, state, case, fact, now, allow_clock_reclassify=True)
        if len(rows) == SWEEP_SIZE:
            state["proposed_sweep_cursor"] = rows[-1]["id"]
            state["proposed_reval_at"] = utc_now(now)
        else:
            state.pop("proposed_sweep_cursor", None)
            state["proposed_reval_at"] = utc_now(now + timedelta(seconds=PROPOSED_REVAL_INTERVAL_SECONDS))


def reviewable_candidate_ids(config, store):
    with store._lock:
        rows = store._conn.execute(
            "SELECT followup_id FROM candidate_cases WHERE scope=? AND decision='enrolled'",
            (scope_key(config),),
        ).fetchall()
    return {row["followup_id"] for row in rows}
