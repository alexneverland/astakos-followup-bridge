"""Durable shadow reviews on top of the deterministic Bridge delivery barriers."""

from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Any

from .candidates import current_grant, reviewable_candidate_ids
from .companion import public_item
from .delivery import PreSendVerifier
from .gate import SendGate
from .secrets import contains_secret

BACKOFF_SECONDS = (300, 900, 3600)
REVIEW_LEASE_SECONDS = 120
ACTIONS = {"send", "snooze", "skip", "suggest_close", "propose_resolution"}
PROPOSALS = {"confirm_outcome", "check_schedule", "review_dependency"}
HELD_REASONS = {
    "held_night": "night", "held_cooldown": "cooling", "held_muted": "muted",
    "held_dependency": "dependency", "held_restore_divergence": "restore_divergence",
    "held_uncertain": "uncertain",
}


class ProviderInitError(RuntimeError):
    """Host provider/runtime initialization exited or failed before inference."""


class ReviewText(str):
    """The host result text, with optional measured aggregate usage."""

    def __new__(cls, text, total_tokens):
        result = super().__new__(cls, text)
        result.total_tokens = total_tokens
        return result


def canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)


def hold_code(reason: str) -> str:
    fields = reason.split(":", 2)[:2]
    return ":".join(field for field in fields if re.fullmatch(r"[a-z_]{1,65}", field)) or "held"


def item_versions(row: dict) -> tuple[str, int]:
    fields = ("bound_fact_id", "bound_revision", "bound_content_sha256", "bound_structured_sha256",
              "previous_bound_fact_id", "next_eval_at_utc", "deadline_utc", "status", "sends_count")
    revision = [row.get(field) for field in fields]
    revision.append(row["condition"].get("bridge_m4_enrollment"))
    revision.append(row["condition"].get("event_policy_expiry"))
    semantic = hashlib.sha256(canonical(revision).encode()).hexdigest()
    return semantic, row["state_version"]


def parse_decisions(raw: str, expected_ids: set[str]) -> dict[str, dict]:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate_key")
            result[key] = value
        return result

    if not isinstance(raw, str) or len(raw) > 4000:
        raise ValueError("malformed_decision")
    payload = json.loads(raw, object_pairs_hook=unique)
    if type(payload) is not dict or set(payload) != expected_ids:
        raise ValueError("malformed_decision")
    for decision in payload.values():
        if type(decision) is not dict or type(decision.get("action")) is not str:
            raise ValueError("malformed_decision")
        action = decision["action"]
        keys = {"action"} | {"snooze": {"minutes"}, "propose_resolution": {"proposal"}}.get(action, set())
        if action not in ACTIONS or set(decision) != keys:
            raise ValueError("malformed_decision")
        if action == "snooze" and (
            type(decision["minutes"]) is not int or not 15 <= decision["minutes"] <= 1440
        ):
            raise ValueError("malformed_decision")
        if action == "propose_resolution" and (
            type(decision["proposal"]) is not str or decision["proposal"] not in PROPOSALS
        ):
            raise ValueError("malformed_decision")
    return payload


class ReviewQueue:
    """One fenced review batch per configured profile/owner/channel, stored in Bridge SQLite."""

    def __init__(self, config, ctx, store, reconciler, runner, clock=None, *, policy_loader=None):
        self.config = config
        self.policy_loader = policy_loader
        self.suspend_automatic = False
        self.ctx = ctx
        self.store = store
        self.reconciler = reconciler
        self.runner = runner
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        identity = canonical([ctx.profile_id, ctx.owner_user_id, ctx.verified_channel])
        self.key = "m4_review:" + hashlib.sha256(identity.encode()).hexdigest()

    def read(self):
        raw = self.store.get_kv(self.key)
        if raw is None:
            return None, {"generation": 0, "wakeups": 0, "evaluations": 0, "batch": None, "items": {}}
        return raw, json.loads(raw)

    def commit(self, raw, state, versions=None):
        encoded = canonical(state)
        expected = {fid: version[1] for fid, version in versions.items()} if versions else None
        return encoded == raw or self.store.compare_and_set_kv(
            self.key, raw, encoded, expected_followup_versions=expected,
        )

    def current_context(self):
        config = self.policy_loader() if self.policy_loader and self.config.automatic.ceiling else self.config
        if (config.profile_id, config.owner, config.channel, config.recipient) != (
            self.config.profile_id, self.config.owner, self.config.channel, self.config.recipient,
        ):
            raise PermissionError("review_policy_changed")
        grant = '' if self.suspend_automatic else current_grant(config, self.store)
        return replace(self.ctx, candidate_grant=grant)

    def rows(self):
        rows = {}
        after = ""
        ctx = self.current_context()
        while page := self.store.list_open_followups_page(ctx=ctx, after_id=after):
            rows.update((row["id"], row) for row in page)
            after = page[-1]["id"]
        return rows

    def scoped_context(self, rows):
        # Only follow explicit dependency edges. Their rows are never candidates or model inputs.
        seen = set()
        pending = [row["dependency_followup_id"] for row in rows.values() if row["dependency_followup_id"]]
        base = replace(self.ctx, scheduled_review_only=False)
        while pending:
            fid = pending.pop()
            if fid in seen:
                continue
            row = self.store.get_followup(fid, ctx=base, channel=self.ctx.verified_channel)
            if row is not None and row["delivery_channel"] == self.ctx.verified_channel:
                seen.add(fid)
                if row["dependency_followup_id"]:
                    pending.append(row["dependency_followup_id"])
        fact_ids = frozenset(
            row[key] for row in rows.values()
            for key in ("bound_fact_id", "dependency_fact_id") if row.get(key)
        )
        return replace(self.current_context(), review_dependency_ids=frozenset(seen), scheduled_fact_ids=fact_ids)

    def shadow(self, now, ids=None):
        rows = self.rows()
        requested = set(rows) if ids is None else set(ids) & rows.keys()
        if any(rows[fid]["condition"].get("bridge_m5_grant") for fid in requested):
            allowed = reviewable_candidate_ids(self.config, self.store)
            requested = {fid for fid in requested if
                         not rows[fid]["condition"].get("bridge_m5_grant") or fid in allowed}
        return self.runner.run_shadow(ctx=self.scoped_context(rows), now=now, language=self.config.language,
                                      candidate_ids=frozenset(requested))

    def fail(self, state, now, code):
        batch = state["batch"]
        for fid, (semantic, _) in batch["versions"].items():
            item = state["items"].get(fid, {})
            count = min(item.get("failures", 0) + 1, len(BACKOFF_SECONDS))
            base = batch.get("started_at", now)
            state["items"][fid] = {
                "version": semantic, "failures": count, "ready": base + BACKOFF_SECONDS[count - 1],
                "outcome": code,
            }
        state["batch"] = None

    def candidates(self, state, rows, timestamp):
        return {
            fid for fid in rows
            if (item := state["items"].get(fid)) is None
            or (item["ready"] is not None and item["ready"] <= timestamp)
        }

    def pending_legacy_dispatch(self):
        reservation = self.store.get_owner_delivery_reservation(
            profile_id=self.ctx.profile_id, owner_user_id=self.ctx.owner_user_id,
        )
        return bool(reservation and reservation["status"] == "dispatched")

    def wake(self, *, record_comparison=False) -> str:
        """Reconcile and materialize pending work before publishing its stable generation."""
        now = self.clock()
        timestamp = int(now.timestamp())
        report = self.reconciler.reconcile(ctx=self.scoped_context(self.rows()), now=now)
        if report.errors:
            return "held recheck"
        if self.pending_legacy_dispatch():
            return "held uncertain"
        for _ in range(8):
            raw, state = self.read()
            batch = state["batch"]
            if batch and "started_at" in batch:
                if timestamp < batch["started_at"] + REVIEW_LEASE_SECONDS:
                    return self.signal(batch)
                self.fail(state, timestamp, "interrupted")
                batch = None
            rows = self.rows()
            versions = {fid: item_versions(row) for fid, row in rows.items()}
            state["items"] = {
                fid: item for fid, item in state["items"].items()
                if fid in versions and versions[fid][0] == item["version"]
            }
            if batch and self.valid_batch(batch, versions, now):
                return self.signal(batch)
            state["batch"] = None
            results = self.shadow(now, self.candidates(state, rows, timestamp))
            bucket = timestamp // 300
            if (record_comparison and state.get("autonomous_hold_bucket") != bucket
                    and "held_cooldown:cooldown_active:autonomous" in results.held_followup_ids.values()):
                observed = self.autonomous_hold_counts(now, rows, results, state)
                state["autonomous_hold_bucket"] = bucket
                state["autonomous_held_item_ticks"] = state.get("autonomous_held_item_ticks", 0) + observed["held_due"]
                state["autonomous_otherwise_eligible_item_ticks"] = (
                    state.get("autonomous_otherwise_eligible_item_ticks", 0) + observed["otherwise_eligible"]
                )
            ids = sorted(results.would_send_followup_ids)
            if ids:
                state["generation"] += 1
                state["wakeups"] += 1
                batch = {
                    "generation": state["generation"],
                    "retry": any(state["items"].get(fid, {}).get("failures", 0) for fid in ids),
                    "versions": {fid: list(versions[fid]) for fid in ids},
                }
                state["batch"] = batch
                if self.commit(raw, state, batch["versions"]):
                    return self.signal(batch)
                continue
            if self.commit(raw, state):
                return self.hold_signal(rows, results, state)
        return "held recheck"

    def hold_signal(self, rows, results, state):
        manual = sum(
            row["status"] in {"needs_rebind_review", "uncertain_sent"}
            or self.store.has_pending_restore_divergence(fid, ctx=self.ctx)
            for fid, row in rows.items()
        )
        if manual:
            return f"needs-review {manual}"
        for fid in sorted(results.due_followup_ids):
            reason = results.held_followup_ids.get(fid)
            if reason:
                return "held " + HELD_REASONS.get(reason.split(":", 1)[0], "recheck")
        if any(item["ready"] is not None for item in state["items"].values()):
            return "held recheck"
        return "quiet"

    @staticmethod
    def signal(batch):
        ids = ",".join(sorted(batch["versions"]))
        kind = "retry" if batch["retry"] else "review"
        return f"{kind} ids {ids} generation {batch['generation']}"

    def valid_batch(self, batch, versions, now):
        if self.pending_legacy_dispatch():
            return False
        for fid, expected in batch["versions"].items():
            if fid not in versions or list(versions[fid]) != expected:
                return False
        return set(self.shadow(now, batch["versions"]).would_send_followup_ids) == set(batch["versions"])

    def autonomous_hold_counts(self, now, rows, report, state):
        gate, runner = self.runner.gate, self.runner
        eligible = self.candidates(state, rows, int(now.timestamp()))
        held = [fid for fid in report.due_followup_ids if fid in eligible and
                report.held_followup_ids.get(fid) == "held_cooldown:cooldown_active:autonomous"]
        audit_gate = SendGate(self.store, policy=replace(gate.policy, respect_autonomous_cooldown=False))
        verifier = PreSendVerifier(self.store, runner.astakos_client, audit_gate, runner.recipient_authorizer)
        ctx = self.scoped_context(rows)
        inspected = sorted(held)[:50]
        return {
            "held_due": len(held), "checked": len(inspected),
            "otherwise_eligible": sum(verifier.verify(fid, ctx=ctx, now=now, require_lease=False).ok for fid in inspected),
        }

    def digest(self, batch=None):
        """Return the local shadow digest. Only eligible items are included in the model projection."""
        include_comparison = batch is None
        now = self.clock()
        rows = self.rows()
        if batch is None:
            _, state = self.read()
            batch = state["batch"]
        ids = batch["versions"] if batch else {}
        legacy_dispatch = self.pending_legacy_dispatch()
        report = self.shadow(now)
        selected = self.shadow(now, () if legacy_dispatch else ids) if batch or legacy_dispatch else report
        _, state = self.read()
        return {
            "evaluated_at_utc": now.isoformat(),
            "language": self.config.language,
            "authorized_followups": [
                {
                    **public_item(rows[fid]),
                    "retry_count": state["items"].get(fid, {}).get("failures", 0),
                    "gate_decision": "eligible",
                    "pre_send_status": "verified",
                    "topic_overlap": bool(selected.topic_overlaps.get(fid)),
                }
                for fid in selected.would_send_followup_ids if fid in rows
            ],
            "rendered_preview": None if legacy_dispatch else selected.rendered_message or report.rendered_message,
            "legacy_dispatch_pending": legacy_dispatch,
            "due_count": len(report.due_followup_ids),
            "held": {
                fid: hold_code(report.held_followup_ids[fid])
                for fid in report.due_followup_ids if fid in report.held_followup_ids
            },
            "rebind_reviews": sorted(fid for fid, row in rows.items() if row["status"] == "needs_rebind_review"),
            "restore_divergences": sorted(
                fid for fid in rows if self.store.has_pending_restore_divergence(fid, ctx=self.ctx)
            ),
            "uncertain": sorted(fid for fid, row in rows.items() if row["status"] == "uncertain_sent"),
            "autonomous_snapshot": {
                "status": report.autonomous_snapshot.status,
                "last_send_ts": report.autonomous_snapshot.last_send_ts,
                "overlap_ids": sorted(fid for fid, hints in report.topic_overlaps.items() if hints),
                "held_item_ticks": state.get("autonomous_held_item_ticks", 0),
                "otherwise_eligible_item_ticks": state.get("autonomous_otherwise_eligible_item_ticks", 0),
                **({"cooldown_comparison": self.autonomous_hold_counts(now, rows, report, state)}
                   if include_comparison and not legacy_dispatch else {}),
            },
            "wakeups": state["wakeups"],
            "review_claims": state.get("review_claims", 0),
            "evaluations": state["evaluations"],
            "usage": {"measured_calls": state.get("measured_calls", 0), "total_tokens": state.get("total_tokens", 0)},
            "outcomes": {fid: item["outcome"] for fid, item in state["items"].items()},
            "proposals": {fid: item["proposal"] for fid, item in state["items"].items() if "proposal" in item},
        }

    def review(self, signal, model):
        """Claim a specific generation, ask Hermes once, then settle only a reverified batch."""
        raw, state = self.read()
        batch = state["batch"]
        if not batch or "started_at" in batch or self.signal(batch) != signal:
            return "idle"
        now = self.clock()
        versions = {fid: item_versions(row) for fid, row in self.rows().items()}
        if not self.valid_batch(batch, versions, now):
            return "stale"
        batch["started_at"] = int(now.timestamp())
        state["review_claims"] = state.get("review_claims", 0) + 1
        if not self.commit(raw, state, batch["versions"]):
            return "busy"
        claimed = canonical(state)
        result = "tool_failure"
        try:
            digest = self.digest(batch)
            selection = digest["authorized_followups"]
            if {item["id"] for item in selection} != set(batch["versions"]):
                raise ValueError("stale")
            payload = [
                {key: item[key] for key in ("id", "trigger_kind", "status", "topic_overlap")}
                for item in selection
            ]
            data = canonical({"followups": payload, "preview": digest["rendered_preview"],
                              "language": digest["language"]})
            if contains_secret(data):
                raise ValueError("secret_detected")
            now = self.clock()
            if now.timestamp() >= batch["started_at"] + REVIEW_LEASE_SECONDS:
                return "expired"
            # The runner holds a snapshot of owner links. Re-read the current
            # profile policy before accounting for inference and again after the
            # durable claim, immediately before private data leaves the process.
            # A revocation or unreadable policy must fail closed.
            self.config.links()
            state["evaluations"] += 1
            if not self.commit(claimed, state, batch["versions"]):
                return "fenced"
            claimed = canonical(state)
            self.config.links()
            latest = {fid: item_versions(row) for fid, row in self.rows().items()}
            if not self.valid_batch(batch, latest, self.clock()):
                self.fail(state, int(self.clock().timestamp()), "stale")
                return "stale" if self.commit(claimed, state) else "fenced"
            try:
                raw_decisions = model(data)
            except TimeoutError:
                result = "provider_timeout"
            except ProviderInitError:
                result = "provider_init_failure"
            except Exception:
                result = "provider_failure"
            else:
                tokens = getattr(raw_decisions, "total_tokens", None)
                if type(tokens) is int and tokens > 0:
                    state["measured_calls"] = state.get("measured_calls", 0) + 1
                    state["total_tokens"] = state.get("total_tokens", 0) + tokens
                try:
                    decisions = parse_decisions(raw_decisions, set(batch["versions"]))
                except (TypeError, ValueError, RecursionError):
                    result = "malformed"
                else:
                    self.config.links()
                    now = self.clock()
                    versions = {fid: item_versions(row) for fid, row in self.rows().items()}
                    if self.valid_batch(batch, versions, now):
                        result = "reviewed"
                        for fid, decision in decisions.items():
                            action = decision["action"]
                            item = {
                                "version": batch["versions"][fid][0], "failures": 0,
                                "ready": int(now.timestamp()) + 60 * decision["minutes"]
                                if action == "snooze" else None,
                                "outcome": "would_send" if action == "send" else action,
                            }
                            if action == "propose_resolution":
                                item["proposal"] = decision["proposal"]
                            state["items"][fid] = item
                        state["batch"] = None
                    else:
                        result = "stale"
        except Exception:
            pass  # Failure state contains a fixed code only. Provider/DB text can contain secrets.
        now_ts = int(self.clock().timestamp())
        if now_ts >= batch["started_at"] + REVIEW_LEASE_SECONDS:
            return "expired"
        if result != "reviewed":
            self.fail(state, now_ts, result)
        expected = batch["versions"] if result == "reviewed" else None
        return result if self.commit(claimed, state, expected) else "fenced"
