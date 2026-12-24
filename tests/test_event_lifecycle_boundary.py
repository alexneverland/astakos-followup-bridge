"""Deterministic tests for separating event delivery cutoff from follow-up lifecycle expiry."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest

from astakos_followup_bridge.authz_bridge import BridgeAccessContext
from astakos_followup_bridge.bridge_store import BridgeStore, utc_now
from astakos_followup_bridge.candidate_rules import (
    CLASSIFIER_VERSION,
    classify,
    project_structure,
)
from astakos_followup_bridge.candidates import (
    AutomaticPolicy,
    CandidateProcessor,
    _consent_key,
    _signature,
    _state_grant,
    scope_key,
)
from astakos_followup_bridge.delivery import PreSendVerifier, RecipientAuthorizer
from astakos_followup_bridge.gate import SendGate, SendGatePolicy, event_policy_expired
from astakos_followup_bridge.reconciler import LifecycleCleanupPolicy, Reconciler
from astakos_followup_bridge import AstakosReadOnlyClient

try:
    from astakos_memory.authz import AccessContext, canonical_profile_id
    from astakos_memory.embedder import HashEmbedder
    from astakos_memory.store import AstakosStore
except ImportError as exc:  # pragma: no cover
    raise RuntimeError(
        "Paired Astakos Memory worktree must be on PYTHONPATH for event lifecycle boundary tests."
    ) from exc


class EventLifecycleBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name).resolve()
        self.profile_id = canonical_profile_id(self.home)
        self.owner = "owner-main"
        self.recipient = "555000999"

        self.mem_dir = self.home / "astakos_memory"
        self.mem_dir.mkdir(parents=True)
        (self.mem_dir / "owner-links.json").write_text(
            '{"telegram": {"555000999": "owner-main"}}',
            encoding="utf-8",
        )
        self.mem_db = self.mem_dir / "astakos_memory.db"
        self.mem_store = AstakosStore(self.mem_db, HashEmbedder(), profile_id=self.profile_id)
        self.addCleanup(self.mem_store.close)
        self.mem_ctx = AccessContext(
            profile_id=self.profile_id,
            user_id=self.owner,
            session_id="sess-1",
            gateway_session_key=f"agent:main:telegram:dm:{self.recipient}",
            origin_channel="telegram",
            verified_channel="telegram",
        )

        self.bridge_db = self.home / "plugin-data" / "astakos-followup-bridge" / "bridge.db"
        self.bridge_db.parent.mkdir(parents=True)
        self.astakos_client = AstakosReadOnlyClient(self.mem_db)
        self.addCleanup(self.astakos_client.close)
        self.bridge_store = BridgeStore(self.bridge_db, astakos_client=self.astakos_client)
        self.addCleanup(self.bridge_store.close)
        self.gate_policy = SendGatePolicy(
            timezone="Europe/Athens",
            quiet_start_hour=23,
            quiet_end_hour=8,
            cooldown_minutes=0,
            respect_autonomous_cooldown=False,
        )
        self.gate = SendGate(self.bridge_store, policy=self.gate_policy)
        self.recipient_authorizer = RecipientAuthorizer({(self.owner, "telegram"): f"telegram:{self.recipient}"})
        self.verifier = PreSendVerifier(self.bridge_store, self.astakos_client, self.gate, self.recipient_authorizer)
        self.reconciler = Reconciler(
            self.bridge_store,
            self.astakos_client,
            cleanup_policy=LifecycleCleanupPolicy(
                enabled=True,
                temporary_inactivity_days=7,
                commitment_inactivity_days=30,
            ),
        )
        self.ctx = BridgeAccessContext(
            profile_id=self.profile_id,
            owner_user_id=self.owner,
            origin_channel="telegram",
            verified_channel="telegram",
            gateway_session_key=f"agent:main:telegram:dm:{self.recipient}",
        )

        self.now_holder = [datetime.fromisoformat("2026-12-23T09:00:00+02:00").astimezone(timezone.utc)]
        self.auto = AutomaticPolicy(
            ceiling=3,
            include_unscoped=True,
            recheck_hours={"task": 24, "appointment": 24, "commitment": 24, "reply": 48},
            event_recheck_cutoff="20:00",
        )

        class _Config:
            pass

        cfg = _Config()
        cfg.home = self.home
        cfg.profile_id = self.profile_id
        cfg.owner = self.owner
        cfg.channel = "telegram"
        cfg.recipient = self.recipient
        cfg.language = "el"
        cfg.automatic = self.auto
        cfg.gate_policy = self.gate_policy
        cfg.cron_enabled = True
        cfg.links = lambda: {self.recipient: self.owner}
        self.config = cfg

        self.processor = CandidateProcessor(
            self.config,
            self.ctx,
            self.bridge_store,
            self.astakos_client,
            clock=lambda: self.now_holder[0],
            gate_policy=self.gate_policy,
        )
        self.processor.set_policy(3)

    def _add_task(self, content: str, envelope: dict, *, now: datetime, observed: datetime | None = None) -> dict:
        res = self.mem_store.add_fact(
            content,
            ctx=self.mem_ctx,
            visibility="user_private",
            verification_state="user_confirmed",
            memory_type="fact",
            structured_value={"followup_v1": envelope},
            now=observed or now,
        )
        self.assertEqual(res["status"], "added", res)
        return self.mem_store._active_fact_by_id(res["id"], self.mem_ctx, now=now)

    def _classify_fact(self, envelope: dict, *, now_iso: str, observed_iso: str = "2026-12-22T12:00:00+02:00",
                       valid_until: str | None = None, timezone_name: str | None = "Europe/Athens"):
        raw_sv = {"followup_v1": dict(envelope)}
        if timezone_name is not None:
            raw_sv["timezone"] = timezone_name
        fact = {
            "structured": project_structure(raw_sv),
            "markers": [],
            "verification_state": "user_confirmed",
            "observed_at": observed_iso,
            "valid_until": valid_until,
        }
        return classify(
            fact,
            {"task": 24, "appointment": 24, "commitment": 24, "reply": 48},
            datetime.fromisoformat(now_iso),
            event_recheck_cutoff="20:00",
            gate_policy=self.gate_policy,
        )

    def _record_sent_delivery(self, fid: str, fact_id: str, rev: int, sent_at: datetime, msg_id: str) -> None:
        sent_iso = utc_now(sent_at)
        fu = self.bridge_store.get_followup(fid, ctx=self.ctx, channel="telegram")
        self.assertIsNotNone(fu)
        with self.bridge_store._lock, self.bridge_store._conn:
            self.bridge_store._conn.execute(
                """INSERT INTO delivery_attempts
                   (attempt_id, followup_id, idempotency_key, bound_fact_id, bound_revision,
                    target_channel, status, message_id, error_code, created_at_utc, finished_at_utc,
                    worker_id, lease_generation, target_recipient)
                   VALUES (?, ?, ?, ?, ?, 'telegram', 'sent', ?, NULL, ?, ?, 'w1', 1, ?)""",
                (f"att-{fid}-{msg_id}", fid, f"idem-{fid}-{msg_id}", fact_id, rev,
                 msg_id, sent_iso, sent_iso, f"telegram:{self.recipient}"),
            )
            self.bridge_store._conn.execute(
                """UPDATE followups
                   SET sends_count=1, last_sent_at_utc=?, last_sent_msg_id=?,
                       last_sent_fact_id=?, last_sent_revision=?, last_sent_summary='Astakos · check'
                   WHERE id=?""",
                (sent_iso, msg_id, fact_id, rev, fid),
            )

    def test_dec24_date_only_delivered_items_stay_active_through_event_day_then_expire(self) -> None:
        """Exact Dec 24 production reproduction: two date-only 1/1 tasks must NOT expire at 00:00:24 Athens."""
        t_create = datetime.fromisoformat("2026-12-22T12:00:00+02:00").astimezone(timezone.utc)
        self.now_holder[0] = t_create
        f1 = self._add_task(
            "Kitchen stools pickup is scheduled for the morning of 2026-12-24.",
            {"category": "task", "status": "scheduled", "responsibility": "owner",
             "episode_key": "kitchen-stools-pickup", "start_at": "2026-12-24"},
            now=t_create,
        )
        f2 = self._add_task(
            "Football boots purchase is scheduled for 2026-12-24.",
            {"category": "task", "status": "scheduled", "responsibility": "owner",
             "episode_key": "football-boots-purchase", "start_at": "2026-12-24"},
            now=t_create,
        )
        self.processor.tick()
        followups = self.bridge_store.list_followups(ctx=self.ctx, channel="telegram", limit=10)
        self.assertEqual(len(followups), 2)
        by_fact = {r["bound_fact_id"]: r for r in followups}
        for fid_mem in (f1["id"], f2["id"]):
            row = by_fact[fid_mem]
            self.assertEqual(row["condition"].get("event_delivery_expiry"), "2026-12-23T22:00:00+00:00")
            self.assertEqual(row["condition"].get("event_policy_expiry"), "2026-12-24T22:00:00+00:00")
            self._record_sent_delivery(
                row["id"], fid_mem, 1,
                datetime.fromisoformat("2026-12-23T18:00:00+02:00").astimezone(timezone.utc),
                f"msg-{fid_mem[:6]}",
            )

        # At 2026-12-24 00:00:24 Athens (2026-12-23T22:00:24Z) BOTH must remain active & exhausted!
        t_midnight = datetime.fromisoformat("2026-12-24T00:00:24+02:00").astimezone(timezone.utc)
        self.now_holder[0] = t_midnight
        self.reconciler.reconcile(ctx=self.ctx, now=t_midnight)
        for fid_mem in (f1["id"], f2["id"]):
            row = self.bridge_store.get_followup(by_fact[fid_mem]["id"], ctx=self.ctx, channel="telegram")
            self.assertEqual(row["status"], "active", row)
            self.assertFalse(event_policy_expired(row["condition"], t_midnight))
            gate_dec = self.gate.evaluate_followup(row, ctx=self.ctx, now=t_midnight)
            self.assertEqual(gate_dec.decision, "max_sends_reached")
            self.assertEqual(gate_dec.reason, "max_sends_reached")

        # Still active at 2026-12-24 23:59:00 Athens!
        t_late_day = datetime.fromisoformat("2026-12-24T23:59:00+02:00").astimezone(timezone.utc)
        self.now_holder[0] = t_late_day
        self.reconciler.reconcile(ctx=self.ctx, now=t_late_day)
        for fid_mem in (f1["id"], f2["id"]):
            row = self.bridge_store.get_followup(by_fact[fid_mem]["id"], ctx=self.ctx, channel="telegram")
            self.assertEqual(row["status"], "active", row)

        # At 2026-12-25 00:00:24 Athens (end of event day passed) BOTH transition to expired,
        # while the underlying Memory facts remain active!
        t_after = datetime.fromisoformat("2026-12-25T00:00:24+02:00").astimezone(timezone.utc)
        self.now_holder[0] = t_after
        self.reconciler.reconcile(ctx=self.ctx, now=t_after)
        for fid_mem in (f1["id"], f2["id"]):
            row = self.bridge_store.get_followup(by_fact[fid_mem]["id"], ctx=self.ctx, channel="telegram")
            self.assertEqual(row["status"], "expired", row)
            self.assertEqual(row["close_reason"], "event_policy_boundary_passed")
            mem_fact = self.mem_store._active_fact_by_id(fid_mem, self.mem_ctx, now=t_after)
            self.assertIsNotNone(mem_fact)
            self.assertEqual(mem_fact["status"], "active")

    def test_unsent_date_only_event_blocks_late_send_while_staying_active_until_day_end(self) -> None:
        """0/1 unsent item: SendGate/PreSendVerifier block late delivery on Dec 24, Reconciler keeps active until Dec 25."""
        t_create = datetime.fromisoformat("2026-12-22T12:00:00+02:00").astimezone(timezone.utc)
        self.now_holder[0] = t_create
        f = self._add_task(
            "Hardware pickup scheduled for 2026-12-24.",
            {"category": "task", "status": "scheduled", "responsibility": "owner",
             "episode_key": "hardware-pickup", "start_at": "2026-12-24"},
            now=t_create,
        )
        self.processor.tick()
        row = self.bridge_store.list_followups(ctx=self.ctx, bound_fact_id=f["id"], channel="telegram")[0]

        t_morning = datetime.fromisoformat("2026-12-24T09:00:00+02:00").astimezone(timezone.utc)
        self.reconciler.reconcile(ctx=self.ctx, now=t_morning)
        row_after = self.bridge_store.get_followup(row["id"], ctx=self.ctx, channel="telegram")
        self.assertEqual(row_after["status"], "active")
        gate_dec = self.gate.evaluate_followup(row_after, ctx=self.ctx, now=t_morning)
        self.assertEqual((gate_dec.decision, gate_dec.reason), ("expired", "event_delivery_boundary_passed"))
        ver = self.verifier.verify(row_after["id"], ctx=self.ctx, require_lease=False, now=t_morning)
        self.assertEqual((ver.ok, ver.reason), (False, "event_delivery_boundary_passed"))

        t_next_day = datetime.fromisoformat("2026-12-25T00:00:24+02:00").astimezone(timezone.utc)
        self.reconciler.reconcile(ctx=self.ctx, now=t_next_day)
        row_end = self.bridge_store.get_followup(row["id"], ctx=self.ctx, channel="telegram")
        self.assertEqual((row_end["status"], row_end["close_reason"]), ("expired", "event_policy_boundary_passed"))

    def test_explicit_same_day_recheck_allowed_and_after_day_rejected(self) -> None:
        """Explicit owner check_at during a date-only event day must succeed; after event day must fail."""
        same_day = self._classify_fact(
            {"category": "task", "status": "scheduled", "responsibility": "owner",
             "start_at": "2026-12-24", "check_at": "2026-12-24T17:00:00+02:00"},
            now_iso="2026-12-24T10:00:00+02:00",
            observed_iso="2026-12-22T12:00:00+02:00",
        )
        self.assertEqual(same_day.status, "eligible", same_day)
        self.assertEqual(same_day.next_at, "2026-12-24T15:00:00+00:00")
        self.assertEqual(same_day.event_policy_expiry, "2026-12-24T22:00:00+00:00")
        self.assertEqual(same_day.event_delivery_expiry, "2026-12-24T22:00:00+00:00")

        after_day = self._classify_fact(
            {"category": "task", "status": "scheduled", "responsibility": "owner",
             "start_at": "2026-12-24", "check_at": "2026-12-25T09:00:00+02:00"},
            now_iso="2026-12-24T10:00:00+02:00",
            observed_iso="2026-12-22T12:00:00+02:00",
        )
        self.assertEqual((after_day.status, after_day.reason), ("proposed", "no_pre_event_window"))

        # Date-only appointment still keeps pre-event delivery cutoff before start_at day.
        appt = self._classify_fact(
            {"category": "appointment", "status": "scheduled", "responsibility": "owner",
             "start_at": "2026-12-24", "check_at": "2026-12-24T10:00:00+02:00"},
            now_iso="2026-12-23T12:00:00+02:00",
            observed_iso="2026-12-22T12:00:00+02:00",
        )
        self.assertEqual((appt.status, appt.reason), ("proposed", "no_pre_event_window"))

    def test_multiday_events_date_only_and_timed_and_invalid_end(self) -> None:
        """Multi-day events cut pre-event delivery at start and expire lifecycle at end_at."""
        d_multi = self._classify_fact(
            {"category": "task", "status": "scheduled", "responsibility": "owner",
             "start_at": "2026-12-24", "end_at": "2026-12-26"},
            now_iso="2026-12-22T12:00:00+02:00",
            observed_iso="2026-12-22T12:00:00+02:00",
        )
        self.assertEqual(d_multi.status, "eligible", d_multi)
        self.assertEqual(d_multi.event_delivery_expiry, "2026-12-23T22:00:00+00:00")
        self.assertEqual(d_multi.event_policy_expiry, "2026-12-26T22:00:00+00:00")

        t_multi = self._classify_fact(
            {"category": "appointment", "status": "scheduled", "responsibility": "owner",
             "start_at": "2026-12-24T09:00:00+02:00", "end_at": "2026-12-26T18:00:00+02:00"},
            now_iso="2026-12-22T12:00:00+02:00",
            observed_iso="2026-12-22T12:00:00+02:00",
        )
        self.assertEqual(t_multi.status, "eligible", t_multi)
        self.assertEqual(t_multi.event_delivery_expiry, "2026-12-24T07:00:00+00:00")
        self.assertEqual(t_multi.event_policy_expiry, "2026-12-26T16:00:00+00:00")

        bad_date = self._classify_fact(
            {"category": "task", "status": "scheduled", "responsibility": "owner",
             "start_at": "2026-12-26", "end_at": "2026-12-24"},
            now_iso="2026-12-22T12:00:00+02:00",
        )
        self.assertEqual((bad_date.status, bad_date.reason), ("proposed", "clarify_time"))

        bad_timed = self._classify_fact(
            {"category": "appointment", "status": "scheduled", "responsibility": "owner",
             "start_at": "2026-12-24T12:00:00+02:00", "end_at": "2026-12-24T10:00:00+02:00"},
            now_iso="2026-12-22T12:00:00+02:00",
        )
        self.assertEqual((bad_timed.status, bad_timed.reason), ("proposed", "clarify_time"))

    def test_timed_single_point_appointment_and_explicit_deadline_unchanged(self) -> None:
        """Timed appointments without end_at expire at start_at; hard deadlines remain deadline_utc."""
        appt = self._classify_fact(
            {"category": "appointment", "status": "scheduled", "responsibility": "owner",
             "start_at": "2026-12-19T09:30:00+02:00"},
            now_iso="2026-12-18T12:00:00+02:00",
            observed_iso="2026-12-18T12:00:00+02:00",
        )
        self.assertEqual(appt.status, "eligible")
        self.assertEqual(appt.event_delivery_expiry, "2026-12-19T07:30:00+00:00")
        self.assertEqual(appt.event_policy_expiry, "2026-12-19T07:30:00+00:00")

        dl = self._classify_fact(
            {"category": "deadline", "status": "pending", "responsibility": "owner",
             "due_at": "2026-12-28T17:00:00+02:00"},
            now_iso="2026-12-22T12:00:00+02:00",
            observed_iso="2026-12-22T12:00:00+02:00",
        )
        self.assertEqual(dl.status, "eligible")
        self.assertEqual(dl.deadline, "2026-12-28T15:00:00+00:00")
        self.assertIsNone(dl.event_policy_expiry)
        self.assertIsNone(dl.event_delivery_expiry)

    def test_europe_athens_dst_spring_forward_fall_back_and_skipped_midnight(self) -> None:
        """Verify 23-hour spring-forward day, 25-hour fall-back day, and skipped local midnight."""
        # Spring forward: 2026-03-29 starts at 2026-03-28T22:00Z (EET +02), ends at 2026-03-29T21:00Z (EEST +03)
        spring = self._classify_fact(
            {"category": "task", "status": "scheduled", "responsibility": "owner",
             "start_at": "2026-03-29"},
            now_iso="2026-03-27T12:00:00+02:00",
            observed_iso="2026-03-27T12:00:00+02:00",
        )
        self.assertEqual(spring.status, "eligible")
        self.assertEqual(spring.event_delivery_expiry, "2026-03-28T22:00:00+00:00")
        self.assertEqual(spring.event_policy_expiry, "2026-03-29T21:00:00+00:00")

        # Fall back: 2026-10-25 starts at 2026-10-24T21:00Z (EEST +03), ends at 2026-10-25T22:00Z (EET +02)
        autumn = self._classify_fact(
            {"category": "task", "status": "scheduled", "responsibility": "owner",
             "start_at": "2026-10-25"},
            now_iso="2026-10-23T12:00:00+03:00",
            observed_iso="2026-10-23T12:00:00+03:00",
        )
        self.assertEqual(autumn.status, "eligible")
        self.assertEqual(autumn.event_delivery_expiry, "2026-10-24T21:00:00+00:00")
        self.assertEqual(autumn.event_policy_expiry, "2026-10-25T22:00:00+00:00")

        # Skipped midnight: America/Havana 2026-03-08
        havana = self._classify_fact(
            {"category": "task", "status": "scheduled", "responsibility": "owner",
             "start_at": "2026-03-08"},
            now_iso="2026-03-06T12:00:00-05:00",
            observed_iso="2026-03-06T12:00:00-05:00",
            timezone_name="America/Havana",
        )
        self.assertEqual(havana.status, "eligible")
        self.assertEqual(havana.event_delivery_expiry, "2026-03-08T05:00:00+00:00")
        self.assertEqual(havana.event_policy_expiry, "2026-03-09T04:00:00+00:00")

    def test_inactivity_cleanup_respects_event_window_and_closes_stale_items(self) -> None:
        """7d temporary / 30d commitment inactivity cleanup skips active future events and closes stale ones."""
        t0 = datetime.fromisoformat("2026-12-01T10:00:00+00:00")
        self.now_holder[0] = t0
        f_temp = self._add_task(
            "Unresolved temporary task with no event date.",
            {"category": "task", "status": "pending", "responsibility": "owner", "episode_key": "stale-temp"},
            now=t0,
        )
        f_comm = self._add_task(
            "Long-term unresolved commitment with no event date.",
            {"category": "commitment", "status": "committed", "responsibility": "owner", "episode_key": "stale-comm"},
            now=t0,
        )
        f_future = self._add_task(
            "Future date-only task far ahead.",
            {"category": "task", "status": "scheduled", "responsibility": "owner",
             "episode_key": "future-task", "start_at": "2026-12-24"},
            now=t0,
        )
        self.processor.tick()
        by_fact = {r["bound_fact_id"]: r for r in self.bridge_store.list_followups(ctx=self.ctx, channel="telegram", limit=10)}
        # At day 10: temp task expired (7d), commitment active (<30d), future event active
        t_day10 = t0 + timedelta(days=10)
        self.reconciler.reconcile(ctx=self.ctx, now=t_day10)
        self.assertEqual(self.bridge_store.get_followup(by_fact[f_temp["id"]]["id"], ctx=self.ctx)["close_reason"], "stale_temporary_inactive")
        self.assertEqual(self.bridge_store.get_followup(by_fact[f_comm["id"]]["id"], ctx=self.ctx)["status"], "active")
        self.assertEqual(self.bridge_store.get_followup(by_fact[f_future["id"]]["id"], ctx=self.ctx)["status"], "active")
        # At day 35: commitment expired (30d), future event expired (end of Dec 24 passed)
        t_day35 = t0 + timedelta(days=35)
        self.reconciler.reconcile(ctx=self.ctx, now=t_day35)
        self.assertEqual(self.bridge_store.get_followup(by_fact[f_comm["id"]]["id"], ctx=self.ctx)["close_reason"], "stale_commitment_inactive")
        self.assertEqual(self.bridge_store.get_followup(by_fact[f_future["id"]]["id"], ctx=self.ctx)["close_reason"], "event_policy_boundary_passed")

    def test_upgrade_reclassification_preserves_delivered_item_during_event_day(self) -> None:
        """Upgrading deterministic_v3 -> v4 on Dec 24 preserves a 1/1 active date-only item without downgrading."""
        t_create = datetime.fromisoformat("2026-12-22T12:00:00+02:00").astimezone(timezone.utc)
        self.now_holder[0] = t_create
        f = self._add_task(
            "Kitchen stools pickup 2026-12-24.",
            {"category": "task", "status": "scheduled", "responsibility": "owner",
             "episode_key": "upgrade-stools", "start_at": "2026-12-24"},
            now=t_create,
        )
        self.processor.tick()
        row = self.bridge_store.list_followups(ctx=self.ctx, bound_fact_id=f["id"], channel="telegram")[0]
        self._record_sent_delivery(
            row["id"], f["id"], 1,
            datetime.fromisoformat("2026-12-23T18:00:00+02:00").astimezone(timezone.utc),
            "msg-upg-1",
        )
        # Simulate pre-upgrade deterministic_v3 state with overloaded start-of-day event_policy_expiry
        with self.bridge_store._lock, self.bridge_store._conn:
            cond_v3 = dict(row["condition"])
            cond_v3["event_policy_expiry"] = "2026-12-23T22:00:00+00:00"
            cond_v3.pop("event_delivery_expiry", None)
            import json as _json
            self.bridge_store._conn.execute(
                "UPDATE followups SET condition_json=? WHERE id=?",
                (_json.dumps(cond_v3), row["id"]),
            )
            self.bridge_store._conn.execute(
                "UPDATE candidate_cases SET classifier='deterministic_v3' WHERE followup_id=?",
                (row["id"],),
            )
        # Upgrade tick runs ON Dec 24 at 09:00 Athens
        t_day = datetime.fromisoformat("2026-12-24T09:00:00+02:00").astimezone(timezone.utc)
        self.now_holder[0] = t_day
        self.processor.tick()
        after = self.bridge_store.get_followup(row["id"], ctx=self.ctx, channel="telegram")
        self.assertEqual(after["status"], "active")
        self.assertEqual((after["sends_count"], after["max_sends"]), (1, 1))
        self.assertEqual(after["condition"].get("event_delivery_expiry"), "2026-12-23T22:00:00+00:00")
        self.assertEqual(after["condition"].get("event_policy_expiry"), "2026-12-24T22:00:00+00:00")
        # Also confirm explicit same-day recheck rearms cleanly (1/1 -> 1/2)
        t_upd = datetime.fromisoformat("2026-12-24T10:00:00+02:00").astimezone(timezone.utc)
        self.now_holder[0] = t_upd
        upd_res = self.mem_store.update_fact(
            "Kitchen stools pickup 2026-12-24 — recheck at 17:00.",
            ctx=self.mem_ctx, replaces_id=f["id"], expected_revision=1,
            memory_type="fact", verification_state="user_confirmed",
            structured_value={"followup_v1": {
                "category": "task", "status": "scheduled", "responsibility": "owner",
                "episode_key": "upgrade-stools", "start_at": "2026-12-24",
                "check_at": "2026-12-24T17:00:00+02:00",
            }},
            now=t_upd,
        )
        self.assertEqual(upd_res["status"], "updated", upd_res)
        self.processor.tick()
        rearmed = self.bridge_store.get_followup(row["id"], ctx=self.ctx, channel="telegram")
        self.assertEqual(rearmed["status"], "active")
        self.assertEqual((rearmed["sends_count"], rearmed["max_sends"]), (1, 2))
        self.assertEqual(rearmed["next_eval_at_utc"], "2026-12-24T15:00:00+00:00")

    def test_explorer_bucket_for_dec24_delivered_date_only_item(self) -> None:
        """Explorer classifies active 1/1 date-only item on Dec 24 as awaiting_outcome_exhausted."""
        import sys
        explorer_dir = Path(r"C:\Users\PC\Documents\Codex\Astakos-Release-20261223\astakos-memory-explorer")
        if not explorer_dir.is_dir():
            self.skipTest("Explorer checkout unavailable")
        if str(explorer_dir) not in sys.path:
            sys.path.insert(0, str(explorer_dir))
        import bridge_reader

        bucket = bridge_reader._classify_operational_bucket(
            status="active",
            sends_count=1,
            max_sends=1,
            has_restore_hold=False,
            has_uncertain_attempt=False,
            validity_expired=False,
            deadline_expired=False,
            policy_expired=False,
            budget_exhausted=True,
        )
        self.assertEqual(bucket, "awaiting_outcome_exhausted")

    def test_upgrade_reclassification_updates_explicit_date_only_schedules(self) -> None:
        """Upgrading deterministic_v3 -> v4 also updates tracked explicit date-only schedules."""
        import json as _json

        t_create = datetime.fromisoformat("2026-12-22T12:00:00+02:00").astimezone(timezone.utc)
        self.now_holder[0] = t_create
        f_task = self._add_task(
            "Explicit task check scheduled for 2026-12-24.",
            {"category": "task", "status": "scheduled", "responsibility": "owner",
             "episode_key": "upgrade-explicit-task", "start_at": "2026-12-24",
             "check_at": "2026-12-23T18:00:00+02:00"},
            now=t_create,
        )
        f_appt = self._add_task(
            "Explicit appointment check scheduled for 2026-12-24.",
            {"category": "appointment", "status": "scheduled", "responsibility": "owner",
             "episode_key": "upgrade-explicit-appt", "start_at": "2026-12-24",
             "check_at": "2026-12-23T18:00:00+02:00"},
            now=t_create,
        )
        self.processor.tick()
        by_fact = {
            r["bound_fact_id"]: r
            for r in self.bridge_store.list_followups(ctx=self.ctx, channel="telegram", limit=10)
        }
        self.assertIn(f_task["id"], by_fact)
        self.assertIn(f_appt["id"], by_fact)
        with self.bridge_store._lock, self.bridge_store._conn:
            for fid_mem in (f_task["id"], f_appt["id"]):
                row = by_fact[fid_mem]
                case_row = self.bridge_store._conn.execute(
                    "SELECT schedule_policy FROM candidate_cases WHERE followup_id=?",
                    (row["id"],),
                ).fetchone()
                self.assertEqual(case_row["schedule_policy"], "explicit")
                self._record_sent_delivery(
                    row["id"], fid_mem, 1,
                    datetime.fromisoformat("2026-12-23T18:00:00+02:00").astimezone(timezone.utc),
                    f"msg-exp-{fid_mem[:6]}",
                )
                cond_v3 = dict(row["condition"])
                cond_v3["event_policy_expiry"] = "2026-12-23T22:00:00+00:00"
                cond_v3.pop("event_delivery_expiry", None)
                self.bridge_store._conn.execute(
                    "UPDATE followups SET condition_json=? WHERE id=?",
                    (_json.dumps(cond_v3), row["id"]),
                )
                self.bridge_store._conn.execute(
                    "UPDATE candidate_cases SET classifier='deterministic_v3' WHERE followup_id=?",
                    (row["id"],),
                )

        # Upgrade tick runs ON Dec 24 at 09:00 Athens.
        t_day = datetime.fromisoformat("2026-12-24T09:00:00+02:00").astimezone(timezone.utc)
        self.now_holder[0] = t_day
        self.processor.tick()
        self.reconciler.reconcile(ctx=self.ctx, now=t_day)
        for fid_mem in (f_task["id"], f_appt["id"]):
            row = self.bridge_store.get_followup(by_fact[fid_mem]["id"], ctx=self.ctx, channel="telegram")
            self.assertEqual(row["status"], "active", row)
            self.assertEqual((row["sends_count"], row["max_sends"]), (1, 1))
            self.assertEqual(row["condition"].get("event_policy_expiry"), "2026-12-24T22:00:00+00:00")
            with self.bridge_store._lock:
                case_row = self.bridge_store._conn.execute(
                    "SELECT classifier FROM candidate_cases WHERE followup_id=?",
                    (row["id"],),
                ).fetchone()
            self.assertEqual(case_row["classifier"], CLASSIFIER_VERSION)

        # After event day ends, both expire at event_policy_boundary_passed.
        t_after = datetime.fromisoformat("2026-12-25T00:00:24+02:00").astimezone(timezone.utc)
        self.now_holder[0] = t_after
        self.reconciler.reconcile(ctx=self.ctx, now=t_after)
        for fid_mem in (f_task["id"], f_appt["id"]):
            row = self.bridge_store.get_followup(by_fact[fid_mem]["id"], ctx=self.ctx, channel="telegram")
            self.assertEqual((row["status"], row["close_reason"]), ("expired", "event_policy_boundary_passed"))

    def test_ongoing_timed_multiday_event_revision_preserves_active_delivered_item(self) -> None:
        """Content-only revision between start_at and end_at preserves active 1/1 timed multi-day event."""
        t_create = datetime.fromisoformat("2026-12-22T12:00:00+02:00").astimezone(timezone.utc)
        self.now_holder[0] = t_create
        f = self._add_task(
            "Multi-day conference from 2026-12-24 09:00 to 2026-12-26 18:00.",
            {"category": "appointment", "status": "scheduled", "responsibility": "owner",
             "episode_key": "timed-multiday-conf",
             "start_at": "2026-12-24T09:00:00+02:00",
             "end_at": "2026-12-26T18:00:00+02:00"},
            now=t_create,
        )
        self.processor.tick()
        row = self.bridge_store.list_followups(ctx=self.ctx, bound_fact_id=f["id"], channel="telegram")[0]
        self._record_sent_delivery(
            row["id"], f["id"], 1,
            datetime.fromisoformat("2026-12-23T18:00:00+02:00").astimezone(timezone.utc),
            "msg-conf-1",
        )

        # Content-only update on Dec 25 (ongoing event between start_at and end_at).
        t_mid = datetime.fromisoformat("2026-12-25T12:00:00+02:00").astimezone(timezone.utc)
        self.now_holder[0] = t_mid
        upd = self.mem_store.update_fact(
            "Multi-day conference from 2026-12-24 09:00 to 2026-12-26 18:00 — hall B.",
            ctx=self.mem_ctx, replaces_id=f["id"], expected_revision=1,
            memory_type="fact", verification_state="user_confirmed",
            structured_value={"followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "timed-multiday-conf",
                "start_at": "2026-12-24T09:00:00+02:00",
                "end_at": "2026-12-26T18:00:00+02:00",
            }},
            now=t_mid,
        )
        self.assertEqual(upd["status"], "updated", upd)
        self.processor.tick()
        after = self.bridge_store.get_followup(row["id"], ctx=self.ctx, channel="telegram")
        self.assertEqual(after["bound_fact_id"], upd["id"])
        self.assertEqual(after["bound_revision"], 2)
        self.assertEqual(after["status"], "active", after)
        self.assertEqual((after["sends_count"], after["max_sends"]), (1, 1))
        self.assertEqual(after["condition"].get("event_delivery_expiry"), "2026-12-24T07:00:00+00:00")
        self.assertEqual(after["condition"].get("event_policy_expiry"), "2026-12-26T16:00:00+00:00")

        self.reconciler.reconcile(ctx=self.ctx, now=t_mid)
        self.assertEqual(self.bridge_store.get_followup(row["id"], ctx=self.ctx, channel="telegram")["status"], "active")

        t_after = datetime.fromisoformat("2026-12-26T18:01:00+02:00").astimezone(timezone.utc)
        self.reconciler.reconcile(ctx=self.ctx, now=t_after)
        ended = self.bridge_store.get_followup(row["id"], ctx=self.ctx, channel="telegram")
        self.assertEqual((ended["status"], ended["close_reason"]), ("expired", "event_policy_boundary_passed"))

    def test_invalid_calendar_end_date_on_timed_event_returns_clarify_time_without_stalling_cursor(self) -> None:
        """Invalid or overflow date-shaped end_at returns clarify_time instead of stalling candidate tick."""
        for env in (
            {"category": "appointment", "status": "scheduled", "responsibility": "owner",
             "start_at": "2026-12-24T09:00:00+02:00", "end_at": "2026-13-26"},
            {"category": "appointment", "status": "scheduled", "responsibility": "owner",
             "start_at": "2026-12-24T09:00:00+02:00", "end_at": "9999-12-31"},
            {"category": "task", "status": "scheduled", "responsibility": "owner",
             "start_at": "2026-12-24", "end_at": "9999-12-31"},
        ):
            dec = self._classify_fact(env, now_iso="2026-12-22T12:00:00+02:00")
            self.assertEqual((dec.status, dec.reason), ("proposed", "clarify_time"), env)

        t_create = datetime.fromisoformat("2026-12-22T12:00:00+02:00").astimezone(timezone.utc)
        self.now_holder[0] = t_create
        f_bad = self._add_task(
            "Invalid end date event 2026-12-24.",
            {"category": "appointment", "status": "scheduled", "responsibility": "owner",
             "episode_key": "bad-end-date",
             "start_at": "2026-12-24T09:00:00+02:00", "end_at": "2026-13-26"},
            now=t_create,
        )
        f_good = self._add_task(
            "Valid task after invalid end date event.",
            {"category": "task", "status": "scheduled", "responsibility": "owner",
             "episode_key": "after-bad-end", "start_at": "2026-12-24"},
            now=t_create,
        )
        self.processor.tick()
        with self.bridge_store._lock:
            bad_case = self.bridge_store._conn.execute(
                "SELECT decision, reason FROM candidate_cases WHERE source_fact_id=?",
                (f_bad["id"],),
            ).fetchone()
            good_case = self.bridge_store._conn.execute(
                "SELECT decision, followup_id FROM candidate_cases WHERE source_fact_id=?",
                (f_good["id"],),
            ).fetchone()
        self.assertIsNotNone(bad_case)
        self.assertEqual((bad_case["decision"], bad_case["reason"]), ("proposed", "clarify_time"))
        self.assertIsNotNone(good_case)
        self.assertEqual(good_case["decision"], "enrolled")
        self.assertIsNotNone(good_case["followup_id"])


if __name__ == "__main__":
    unittest.main()
