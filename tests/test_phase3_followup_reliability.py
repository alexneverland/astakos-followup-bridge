"""End-to-end synthetic regression tests for Phase 3 real-world follow-up reliability."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from astakos_followup_bridge import AstakosReadOnlyClient
from astakos_followup_bridge.authz_bridge import BridgeAccessContext
from astakos_followup_bridge.bridge_store import BridgeStore, LIFETIME_MAX_SENDS, utc_now
from astakos_followup_bridge.candidate_rules import (
    CLASSIFIER_VERSION,
    OUTCOME_CHECKIN,
    classify,
    project_structure,
)
from astakos_followup_bridge.candidates import AutomaticPolicy, CandidateProcessor
from astakos_followup_bridge.delivery import DeliveryRunner, ParsedTransportResult, RecipientAuthorizer
from astakos_followup_bridge.gate import SendGate, SendGatePolicy
from astakos_followup_bridge.reconciler import LifecycleCleanupPolicy, Reconciler
from astakos_followup_bridge.renderer import NotificationRenderer, verified_notification_details
from astakos_followup_bridge.review import ReviewQueue, canonical

try:
    from astakos_memory.authz import AccessContext, canonical_profile_id
    from astakos_memory.embedder import HashEmbedder
    from astakos_memory.followup import canonical_category
    from astakos_memory.store import AstakosStore
    HAS_PAIRED_MEMORY = canonical_category("outcome_checkin") == "outcome_checkin"
except ImportError:
    HAS_PAIRED_MEMORY = False


def _has_ack_support() -> bool:
    if not HAS_PAIRED_MEMORY:
        return False
    from astakos_memory.followup import sanitize_followup_v1
    cleaned = sanitize_followup_v1({
        "category": "commitment",
        "status": "in_progress",
        "responsibility": "owner",
        "episode_key": "probe-ack",
        "acknowledged": True,
    })
    return bool(cleaned and cleaned.get("acknowledged") is True)


class _Cfg:
    pass


class Phase3FollowupReliabilityTests(unittest.TestCase):
    def setUp(self) -> None:
        if not HAS_PAIRED_MEMORY or not _has_ack_support():
            if os.environ.get("ASTAKOS_REQUIRE_PAIRED_MEMORY") == "1":
                self.fail("Paired Memory with outcome_checkin + acknowledged support is required")
            self.skipTest("Legacy Memory fixture lacks Phase 3 followup reliability support")

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name).resolve()
        self.profile_id = canonical_profile_id(self.home)
        self.owner = "owner-synth"
        self.recipient = "111222333"

        self.mem_dir = self.home / "astakos_memory"
        self.mem_dir.mkdir(parents=True)
        (self.mem_dir / "owner-links.json").write_text(
            json.dumps({"telegram": {self.recipient: self.owner}, "desktop": {"local": self.owner}}),
            encoding="utf-8",
        )
        self.mem_db = self.mem_dir / "astakos_memory.db"
        self.mem_store = AstakosStore(self.mem_db, HashEmbedder(), profile_id=self.profile_id)
        self.addCleanup(self.mem_store.close)
        self.mem_desk_ctx = AccessContext(
            profile_id=self.profile_id,
            user_id=self.owner,
            session_id="desk-s1",
            gateway_session_key="agent:main:local:dm:desk-s1",
            origin_channel="desktop",
            verified_channel="desktop",
        )
        self.mem_tg_ctx = AccessContext(
            profile_id=self.profile_id,
            user_id=self.owner,
            session_id="tg-s1",
            gateway_session_key=f"agent:main:telegram:dm:{self.recipient}",
            origin_channel="telegram",
            verified_channel="telegram",
        )

        self.bridge_db = self.home / "plugin-data" / "astakos-followup-bridge" / "bridge.db"
        self.bridge_db.parent.mkdir(parents=True)
        self.astakos = AstakosReadOnlyClient(self.mem_db)
        self.addCleanup(self.astakos.close)
        self.bstore = BridgeStore(self.bridge_db, astakos_client=self.astakos)
        self.addCleanup(self.bstore.close)

        self.gate_policy = SendGatePolicy(
            timezone="Europe/Athens",
            quiet_start_hour=0,
            quiet_end_hour=8,
            cooldown_minutes=0,
            respect_autonomous_cooldown=False,
        )
        self.gate = SendGate(self.bstore, policy=self.gate_policy)
        self.reconciler = Reconciler(
            self.bstore,
            self.astakos,
            cleanup_policy=LifecycleCleanupPolicy(enabled=True, temporary_inactivity_days=7, commitment_inactivity_days=30),
        )
        self.ctx = BridgeAccessContext(
            profile_id=self.profile_id,
            owner_user_id=self.owner,
            origin_channel="telegram",
            verified_channel="telegram",
            gateway_session_key=f"agent:main:telegram:dm:{self.recipient}",
        )
        self.now_holder = [datetime.fromisoformat("2026-12-25T15:40:00+00:00")]
        self.auto = AutomaticPolicy(
            ceiling=3,
            include_unscoped=True,
            recheck_hours={
                "reply": 48, "job_application": 120, "confirmation": 48,
                "delivery": 48, "repair": 72, "commitment": 24, "task": 24,
                "dependency": 72, "administrative": 72, "recheck": 24,
                "outcome_checkin": 24,
            },
            event_recheck_cutoff="20:00",
        )
        cfg = _Cfg()
        cfg.home = self.home
        cfg.profile_id = self.profile_id
        cfg.owner = self.owner
        cfg.channel = "telegram"
        cfg.recipient = self.recipient
        cfg.language = "el"
        cfg.automatic = self.auto
        cfg.gate_policy = self.gate_policy
        cfg.cron_enabled = True
        cfg.show_notification_details = True
        cfg.show_notification_questions = True
        cfg.links = lambda: {self.recipient: self.owner}
        self.config = cfg

        self.processor = CandidateProcessor(
            self.config, self.ctx, self.bstore, self.astakos,
            clock=lambda: self.now_holder[0], gate_policy=self.gate_policy,
        )
        self.processor.set_policy(3)

    def _add(self, content: str, envelope: dict, *, entity: str = "Synth", attr: str = "item", ctx=None) -> dict:
        res = self.mem_store.add_fact(
            content,
            ctx=ctx or self.mem_desk_ctx,
            entity=entity,
            attribute=attr,
            memory_type="fact",
            visibility="user_private",
            verification_state="user_confirmed",
            structured_value={"followup_v1": envelope},
            now=self.now_holder[0],
        )
        self.assertEqual(res["status"], "added", res)
        return res

    def _update(self, old_id: str, content: str, envelope: dict, *, entity: str = "Synth", attr: str = "item", ctx=None) -> dict:
        res = self.mem_store.update_fact(
            content,
            replaces_id=old_id,
            ctx=ctx or self.mem_tg_ctx,
            entity=entity,
            attribute=attr,
            memory_type="fact",
            visibility="user_private",
            verification_state="user_confirmed",
            structured_value={"followup_v1": envelope},
            now=self.now_holder[0],
        )
        self.assertEqual(res["status"], "updated", res)
        return res

    def _simulate_delivery(self, fu_id: str, *, msg_id: str, when: datetime) -> None:
        sent_iso = utc_now(when)
        fu = self.bstore.get_followup(fu_id, ctx=self.ctx, channel="telegram")
        self.assertIsNotNone(fu)
        with self.bstore._lock, self.bstore._conn:
            self.bstore._conn.execute(
                """INSERT INTO delivery_attempts
                   (attempt_id, followup_id, idempotency_key, bound_fact_id, bound_revision,
                    target_channel, status, message_id, error_code, created_at_utc, finished_at_utc,
                    worker_id, lease_generation, target_recipient)
                   VALUES (?, ?, ?, ?, ?, 'telegram', 'sent', ?, NULL, ?, ?, 'w1', 1, ?)""",
                (f"att-{fu_id}-{msg_id}", fu_id, f"idem-{fu_id}-{msg_id}",
                 fu["bound_fact_id"], int(fu["bound_revision"]),
                 msg_id, sent_iso, sent_iso, f"telegram:{self.recipient}"),
            )
            self.bstore._conn.execute(
                """UPDATE followups
                   SET sends_count=1, last_sent_at_utc=?, last_sent_msg_id=?,
                       last_sent_fact_id=?, last_sent_revision=?, last_sent_summary='Astakos · check'
                   WHERE id=?""",
                (sent_iso, msg_id, fu["bound_fact_id"], int(fu["bound_revision"]), fu_id),
            )

    def _rotate_epoch(self) -> None:
        self.processor.set_policy(0)
        self.processor.set_policy(3)

    def _case1_seed_and_send(self):
        env = {
            "category": "commitment",
            "status": "scheduled",
            "responsibility": "owner",
            "episode_key": "maya-shift-2026-12-26",
            "notification_title": "Maya shift",
            "start_at": "2026-12-26T14:00:00+02:00",
        }
        added = self._add("Maya has a shift on 2026-12-26 14:00-22:00.", env, entity="Maya", attr="shift")
        self.processor.tick()
        fu = self.bstore.list_open_followups_page(ctx=self.ctx)[0]
        self.assertEqual(fu["condition"]["category"], "commitment")
        self.assertEqual(fu["condition"]["event_policy_expiry"], "2026-12-26T22:00:00+00:00")

        # Renderer uses upcoming phrasing (not past-tense outcome phrasing) for timed commitments without question.
        snap = self.astakos.get_authorized_fact(added["id"], self.ctx, delivery_channel="telegram", now=self.now_holder[0])
        details = verified_notification_details(fu, snap, timezone_name="Europe/Athens")
        self.assertEqual(details.get("_notification_mode"), "appointment_upcoming")
        rendered = NotificationRenderer(
            default_language="el", prefix="Astakos · ",
            show_notification_details=True, show_notification_questions=True,
        ).render([{**fu, **details}])
        self.assertIn("Υπενθύμιση", rendered.text)
        self.assertNotIn("Τι έγινε τελικά", rendered.text)

        send_at = datetime.fromisoformat("2026-12-26T11:30:30+00:00")
        self.now_holder[0] = send_at
        self._simulate_delivery(fu["id"], msg_id="9001", when=send_at)
        return added["id"], fu["id"]

    def test_case1_acknowledged_underway_commitment_closes_via_candidate_processor_across_epoch(self) -> None:
        fid, fu_id = self._case1_seed_and_send()
        self._rotate_epoch()
        self.now_holder[0] = datetime.fromisoformat("2026-12-26T12:13:30+00:00")
        self._update(
            fid,
            "Maya left for work; shift confirmed 14:00-22:00.",
            {
                "category": "commitment",
                "status": "in_progress",
                "responsibility": "owner",
                "episode_key": "maya-shift-2026-12-26",
                "start_at": "2026-12-26T14:00:00+02:00",
                "end_at": "2026-12-26T22:00:00+02:00",
                "acknowledged": True,
            },
            entity="Maya",
            attr="shift",
        )
        self.processor.tick()
        fu = self.bstore.get_followup(fu_id, ctx=self.ctx)
        self.assertEqual((fu["status"], fu["close_reason"]), ("completed", "response_acknowledged"))

    def test_case1_acknowledged_underway_commitment_closes_via_reconciler_first(self) -> None:
        fid, fu_id = self._case1_seed_and_send()
        self.now_holder[0] = datetime.fromisoformat("2026-12-26T12:13:30+00:00")
        self._update(
            fid,
            "Maya left for work; shift confirmed 14:00-22:00.",
            {
                "category": "commitment",
                "status": "in_progress",
                "responsibility": "owner",
                "episode_key": "maya-shift-2026-12-26",
                "start_at": "2026-12-26T14:00:00+02:00",
                "end_at": "2026-12-26T22:00:00+02:00",
                "acknowledged": True,
            },
            entity="Maya",
            attr="shift",
        )
        self.reconciler.reconcile(ctx=self.ctx, now=self.now_holder[0])
        fu = self.bstore.get_followup(fu_id, ctx=self.ctx)
        self.assertEqual((fu["status"], fu["close_reason"]), ("completed", "response_acknowledged"))

    def test_case1_unanswered_timed_commitment_expires_at_end_of_event_day(self) -> None:
        _, fu_id = self._case1_seed_and_send()
        self.now_holder[0] = datetime.fromisoformat("2026-12-26T22:05:00+00:00")
        self.reconciler.reconcile(ctx=self.ctx, now=self.now_holder[0])
        fu = self.bstore.get_followup(fu_id, ctx=self.ctx)
        self.assertEqual((fu["status"], fu["close_reason"]), ("expired", "event_policy_boundary_passed"))

    def test_case1_timed_commitment_explicit_check_after_start_remains_eligible(self) -> None:
        now = datetime.fromisoformat("2026-12-26T10:00:00+00:00")
        fact = {
            "structured": project_structure({"followup_v1": {
                "category": "commitment",
                "status": "scheduled",
                "responsibility": "owner",
                "episode_key": "shift-check-after-start",
                "start_at": "2026-12-26T14:00:00+02:00",
                "end_at": "2026-12-26T22:00:00+02:00",
                "check_at": "2026-12-26T18:00:00+02:00",
            }}),
            "markers": [],
            "verification_state": "user_confirmed",
            "visibility": "user_private",
            "observed_at": now.isoformat(),
            "valid_until": None,
        }
        dec = classify(fact, self.auto.recheck_hours, now, gate_policy=self.gate_policy)
        self.assertEqual((dec.status, dec.reason), ("eligible", "explicit_schedule"))
        self.assertEqual(dec.next_at, "2026-12-26T16:00:00+00:00")
        self.assertEqual(dec.event_delivery_expiry, "2026-12-26T20:00:00+00:00")

        # Explicit check_at after start_at preserves check-in phrasing (not appointment_upcoming).
        env_after = {
            "category": "commitment",
            "status": "scheduled",
            "responsibility": "owner",
            "episode_key": "shift-check-after-start",
            "notification_title": "Shift check",
            "start_at": "2026-12-26T14:00:00+02:00",
            "end_at": "2026-12-26T22:00:00+02:00",
            "check_at": "2026-12-26T18:00:00+02:00",
        }
        added = self._add("Shift with post-start check.", env_after, entity="Synth", attr="shift_after")
        self.now_holder[0] = now
        self.processor.tick()
        fu = [f for f in self.bstore.list_open_followups_page(ctx=self.ctx) if f["bound_fact_id"] == added["id"]][0]
        snap = self.astakos.get_authorized_fact(added["id"], self.ctx, delivery_channel="telegram", now=now)
        details = verified_notification_details(fu, snap, timezone_name="Europe/Athens")
        self.assertNotIn("_notification_mode", details)
        rendered = NotificationRenderer(
            default_language="el", prefix="Astakos · ",
            show_notification_details=True, show_notification_questions=True,
        ).render([{**fu, **details}])
        self.assertNotIn("Υπενθύμιση", rendered.text)

    def test_case2_ongoing_personal_event_single_checkin_and_plain_noise_ignored(self) -> None:
        self.now_holder[0] = datetime.fromisoformat("2026-12-28T19:58:00+00:00")
        # Plain routine event without followup_v1 stays rejected (no noise check-ins).
        self.mem_store.add_fact(
            "Cooked dinner at home.", ctx=self.mem_desk_ctx, entity="Dinner", attribute="meal",
            memory_type="event", visibility="user_private", verification_state="user_confirmed",
            now=self.now_holder[0],
        )
        env = {
            "category": OUTCOME_CHECKIN,
            "status": "pending",
            "responsibility": "owner",
            "episode_key": "relative-health-2026-12-28",
            "notification_title": "Relative update",
            "notification_question": "How is your relative doing today?",
        }
        first = self._add("Relative abroad had a medical event.", env, entity="Relative", attr="health")
        self.processor.tick()
        # Same episode UPDATE keeps exactly 1 follow-up (zero duplicates).
        self._update(first["id"], "Relative received treatment and is speaking normally.", {**env, "status": "in_progress"}, entity="Relative", attr="health")
        self.processor.tick()
        fus = self.bstore.list_open_followups_page(ctx=self.ctx)
        self.assertEqual(len(fus), 1)
        self.assertEqual(fus[0]["condition"]["category"], OUTCOME_CHECKIN)
        self.assertEqual(fus[0]["max_sends"], 1)
        self.assertEqual(fus[0]["next_eval_at_utc"], "2026-12-29T19:58:00+00:00")

    def test_case3_expired_episode_reenrolls_only_on_new_future_date_and_closes_on_implicit_completion(self) -> None:
        self.now_holder[0] = datetime.fromisoformat("2026-12-21T15:21:00+00:00")
        env_base = {
            "category": "task",
            "responsibility": "owner",
            "episode_key": "alex-shoes-2026-12-21",
            "notification_title": "Shoes for Alex",
            "notification_question": "Did you get shoes for Alex?",
        }
        # Rev 1: undated task, sent 1/1.
        r1 = self._add("Plan to buy running shoes for Alex.", {**env_base, "status": "pending"}, entity="Alex", attr="shoes")
        self.processor.tick()
        fu1 = self.bstore.list_open_followups_page(ctx=self.ctx)[0]
        send_at = datetime.fromisoformat("2026-12-22T15:26:00+00:00")
        self.now_holder[0] = send_at
        self._simulate_delivery(fu1["id"], msg_id="9101", when=send_at)

        # Rev 2: scheduled for Dec 24.
        self.now_holder[0] = datetime.fromisoformat("2026-12-22T15:34:00+00:00")
        r2 = self._update(r1["id"], "Will buy shoes on 2026-12-24.", {**env_base, "status": "scheduled", "start_at": "2026-12-24"}, entity="Alex", attr="shoes")
        self.processor.tick()

        # Expire on Dec 24 22:00 UTC (end of Dec 24 Athens) -> expired/event_policy_boundary_passed.
        self.now_holder[0] = datetime.fromisoformat("2026-12-24T22:05:00+00:00")
        self.reconciler.reconcile(ctx=self.ctx, now=self.now_holder[0])
        self.processor.tick()
        fu1_exp = self.bstore.get_followup(fu1["id"], ctx=self.ctx)
        self.assertEqual((fu1_exp["status"], fu1_exp["close_reason"]), ("expired", "event_policy_boundary_passed"))

        # Rotate policy epoch (simulating Dec 27 rc.10/rc.11 upgrade).
        self._rotate_epoch()

        # Rev 3: undated "still not bought" must NOT blindly re-enroll!
        self.now_holder[0] = datetime.fromisoformat("2026-12-28T08:57:00+00:00")
        r3 = self._update(r2["id"], "Still have not bought shoes.", {**env_base, "status": "pending"}, entity="Alex", attr="shoes")
        self.processor.tick()
        self.assertEqual(self.bstore.list_open_followups_page(ctx=self.ctx), [])

        # Repeating the OLD date (2026-12-24) would also be stale / not re-enrolled.
        # Rev 4: genuinely NEW future date (2026-12-29) MUST re-enroll bounded successor linked to fu1!
        self.now_holder[0] = datetime.fromisoformat("2026-12-28T15:33:00+00:00")
        r4 = self._update(r3["id"], "Will shop downtown on 2026-12-29.", {**env_base, "status": "pending", "start_at": "2026-12-29"}, entity="Alex", attr="shoes")
        self.processor.tick()
        open_fus = self.bstore.list_open_followups_page(ctx=self.ctx)
        self.assertEqual(len(open_fus), 1)
        fu2 = open_fus[0]
        self.assertNotEqual(fu2["id"], fu1["id"])
        self.assertEqual(fu2["condition"]["predecessor_followup_id"], fu1["id"])
        self.assertEqual(fu2["condition"]["prior_lifetime_sends"], 1)
        self.assertLess(fu2["condition"]["prior_lifetime_sends"], LIFETIME_MAX_SENDS)

        # Replay tick is idempotent (still 1 open follow-up).
        self.processor.tick()
        self.assertEqual(len(self.bstore.list_open_followups_page(ctx=self.ctx)), 1)

        # Rev 5: implicit completion (already using the new shoes) closes fu2!
        self.now_holder[0] = datetime.fromisoformat("2026-12-29T12:55:00+00:00")
        self._update(r4["id"], "Tried the new shoes at the park on 2026-12-29.", {**env_base, "status": "completed"}, entity="Alex", attr="shoes")
        self.processor.tick()
        fu2_done = self.bstore.get_followup(fu2["id"], ctx=self.ctx)
        self.assertEqual((fu2_done["status"], fu2_done["close_reason"]), ("completed", "confirmed_completion"))

    def test_case3_intermediate_undated_revision_cannot_reenroll_same_date(self) -> None:
        self.now_holder[0] = datetime.fromisoformat("2026-12-21T15:21:00+00:00")
        env_base = {
            "category": "task", "responsibility": "owner", "episode_key": "same-date-guard",
        }
        r1 = self._add("Buy gear.", {**env_base, "status": "pending", "start_at": "2026-12-30"})
        self.processor.tick()
        fu1 = self.bstore.list_open_followups_page(ctx=self.ctx)[0]
        send_at = datetime.fromisoformat("2026-12-22T15:26:00+00:00")
        self.now_holder[0] = send_at
        self._simulate_delivery(fu1["id"], msg_id="9201", when=send_at)
        self.now_holder[0] = datetime.fromisoformat("2026-12-31T00:00:00+00:00")
        self.reconciler.reconcile(ctx=self.ctx, now=self.now_holder[0])
        # Transition expired manually wasn't even needed — fu1 expired at event_policy_boundary_passed.
        self.assertEqual(self.bstore.get_followup(fu1["id"], ctx=self.ctx)["status"], "expired")
        # Undated rev 2 -> re-emit old date rev 3 while still before Dec 30.
        r2 = self._update(r1["id"], "Still pending.", {**env_base, "status": "pending"})
        self._update(r2["id"], "Same date.", {**env_base, "status": "pending", "start_at": "2026-12-30"})
        self.processor.tick()
        self.assertEqual(self.bstore.list_open_followups_page(ctx=self.ctx), [])

    def test_case3_cross_epoch_rearm_updates_grant_without_weakening_authz(self) -> None:
        self.now_holder[0] = datetime.fromisoformat("2026-12-21T15:21:00+00:00")
        env_base = {
            "category": "task",
            "responsibility": "owner",
            "episode_key": "epoch-rearm-task",
            "notification_title": "Synthetic Task",
        }
        r1 = self._add("Initial task.", {**env_base, "status": "pending", "start_at": "2026-12-26"}, entity="Synth", attr="task")
        self.processor.tick()
        fu1 = self.bstore.list_open_followups_page(ctx=self.ctx)[0]
        old_grant = fu1["condition"]["bridge_m5_grant"]
        send_at = datetime.fromisoformat("2026-12-22T15:26:00+00:00")
        self.now_holder[0] = send_at
        self._simulate_delivery(fu1["id"], msg_id="9301", when=send_at)
        self._rotate_epoch()
        self.now_holder[0] = datetime.fromisoformat("2026-12-23T10:00:00+00:00")
        self._update(r1["id"], "Moved task.", {**env_base, "status": "pending", "start_at": "2026-12-29"}, entity="Synth", attr="task")
        self.processor.tick()
        fu_after = self.bstore.get_followup(fu1["id"], ctx=self.ctx)
        self.assertEqual(fu_after["status"], "active")
        self.assertEqual(fu_after["max_sends"], 2)
        self.assertNotEqual(fu_after["condition"]["bridge_m5_grant"], old_grant)

    def test_case3_cross_epoch_downgrade_from_enroll_to_create_clears_review_flag(self) -> None:
        self.now_holder[0] = datetime.fromisoformat("2026-12-21T15:21:00+00:00")
        env_base = {
            "category": "task",
            "responsibility": "owner",
            "episode_key": "epoch-downgrade-task",
            "notification_title": "Synthetic Task",
        }
        r1 = self._add("Initial enrolled task.", {**env_base, "status": "pending", "start_at": "2026-12-26"}, entity="Synth", attr="task")
        self.processor.tick()
        fu1 = self.bstore.list_open_followups_page(ctx=self.ctx)[0]
        old_grant = fu1["condition"]["bridge_m5_grant"]
        self.assertTrue(fu1["condition"].get("bridge_m4_review"))
        # Owner withdraws enroll authority (switches from level=3 to level=2 create-only).
        self.processor.set_policy(2)
        self.now_holder[0] = datetime.fromisoformat("2026-12-22T10:00:00+00:00")
        self._update(r1["id"], "Updated task under create-only grant.", {**env_base, "status": "pending", "start_at": "2026-12-29"}, entity="Synth", attr="task")
        self.processor.tick()
        fu_after = self.bstore.get_followup(fu1["id"], ctx=self.ctx)
        self.assertEqual(fu_after["status"], "active")
        self.assertNotEqual(fu_after["condition"]["bridge_m5_grant"], old_grant)
        self.assertNotIn("bridge_m4_review", fu_after["condition"])
        case = self.bstore._conn.execute(
            "SELECT decision FROM candidate_cases WHERE followup_id=?", (fu1["id"],)
        ).fetchone()
        self.assertEqual(case["decision"], "accepted")

    def test_cross_epoch_orphan_quarantine_preserves_stored_grant_and_unblocks_cursor(self) -> None:
        self.now_holder[0] = datetime.fromisoformat("2026-12-25T15:00:00+00:00")
        env = {
            "category": "commitment",
            "status": "scheduled",
            "responsibility": "owner",
            "episode_key": "epoch-orphan-shift",
            "notification_title": "Synthetic Shift",
            "start_at": "2026-12-26T14:00:00+02:00",
        }
        r1 = self._add("Scheduled shift.", env, entity="Maya", attr="orphan_shift")
        self.processor.tick()
        fu = self.bstore.list_open_followups_page(ctx=self.ctx)[0]
        old_grant = fu["condition"]["bridge_m5_grant"]

        # Rotate policy epoch so scope.grant != old_grant.
        self._rotate_epoch()

        # Insert an expired 'claimed' delivery attempt from before the rotation.
        claimed_at = utc_now(datetime.fromisoformat("2026-12-26T11:25:00+00:00"))
        expired_lease = utc_now(datetime.fromisoformat("2026-12-26T11:27:00+00:00"))
        with self.bstore._lock, self.bstore._conn:
            self.bstore._conn.execute(
                """INSERT INTO delivery_attempts
                   (attempt_id, followup_id, idempotency_key, bound_fact_id, bound_revision,
                    target_channel, status, message_id, error_code, created_at_utc, finished_at_utc,
                    worker_id, lease_generation, target_recipient)
                   VALUES (?, ?, ?, ?, ?, 'telegram', 'claimed', NULL, NULL, ?, NULL, 'w-stale', 1, ?)""",
                ("att-orphan-1", fu["id"], "idem-orphan-1", fu["bound_fact_id"],
                 int(fu["bound_revision"]), claimed_at, f"telegram:{self.recipient}"),
            )
            self.bstore._conn.execute(
                """UPDATE followups
                   SET lease_owner='w-stale', lease_until_utc=?, lease_generation=1
                   WHERE id=?""",
                (expired_lease, fu["id"]),
            )

        # Issue a verified new Memory revision triggering reconciliation/closure.
        self.now_holder[0] = datetime.fromisoformat("2026-12-26T12:13:00+00:00")
        self._update(
            r1["id"],
            "Shift confirmed underway.",
            {**env, "status": "in_progress", "acknowledged": True, "end_at": "2026-12-26T22:00:00+02:00"},
            entity="Maya",
            attr="orphan_shift",
        )
        unrelated = self._add(
            "Unrelated new task.",
            {"category": "task", "status": "pending", "responsibility": "owner", "episode_key": "after-orphan-task"},
            entity="Synth",
            attr="after_orphan",
        )

        # First tick must defer AND durably quarantine the orphan using the stored grant (NOT fail with candidate_grant_revoked).
        with self.assertRaisesRegex(RuntimeError, "candidate_close_deferred"):
            self.processor.tick()

        att = self.bstore._conn.execute(
            "SELECT status FROM delivery_attempts WHERE attempt_id='att-orphan-1'"
        ).fetchone()
        self.assertEqual(att["status"], "uncertain")
        fu_q = self.bstore.get_followup(fu["id"], ctx=self.ctx)
        self.assertEqual(fu_q["status"], "uncertain_sent")
        self.assertEqual(fu_q["condition"]["bridge_m5_grant"], old_grant)

        # Second tick succeeds, advances cursor, and enrolls the unrelated task without blocking.
        self.processor.tick()
        open_by_fact = {f["bound_fact_id"]: f for f in self.bstore.list_open_followups_page(ctx=self.ctx)}
        self.assertIn(unrelated["id"], open_by_fact)
        self.assertEqual(open_by_fact[fu["bound_fact_id"]]["status"], "uncertain_sent")

    def test_case4_date_only_outcome_checkin_vs_strict_appointment_boundary(self) -> None:
        self.now_holder[0] = datetime.fromisoformat("2026-12-29T13:50:00+00:00")
        # Positive: flexible date-only plan emitted as outcome_checkin schedules naturally after end of local day.
        checkin_env = {
            "category": OUTCOME_CHECKIN,
            "status": "pending",
            "responsibility": "owner",
            "episode_key": "alex-football-2026-12-29",
            "notification_title": "Afternoon football",
            "start_at": "2026-12-29",
        }
        added = self._add("Going to football this afternoon.", checkin_env, entity="Alex", attr="football")
        self.processor.tick()
        fus = self.bstore.list_open_followups_page(ctx=self.ctx)
        self.assertEqual(len(fus), 1)
        fu = fus[0]
        self.assertEqual(fu["condition"]["category"], OUTCOME_CHECKIN)
        self.assertNotIn("source_category", fu["condition"])
        # End of Dec 29 Athens (22:00 UTC) + 24h outcome_checkin policy = Dec 30 22:00 UTC (never invented clock time!).
        self.assertEqual(fu["next_eval_at_utc"], "2026-12-30T22:00:00+00:00")

        # Outcome phrasing (NOT upcoming appointment phrasing).
        snap = self.astakos.get_authorized_fact(added["id"], self.ctx, delivery_channel="telegram", now=self.now_holder[0])
        details = verified_notification_details(fu, snap, timezone_name="Europe/Athens")
        self.assertEqual(details.get("_notification_title"), "Afternoon football")
        self.assertNotIn("_notification_mode", details)
        rendered = NotificationRenderer(
            default_language="el", prefix="Astakos · ",
            show_notification_details=True, show_notification_questions=True,
        ).render([{**fu, **details}])
        self.assertNotIn("Υπενθύμιση", rendered.text)

        # Negative: strict date-only appointment stays proposed / missing_schedule (AGENTS.md:L38 invariant).
        appt_env = {
            "category": "appointment",
            "status": "scheduled",
            "responsibility": "owner",
            "episode_key": "strict-appt-2026-12-29",
            "notification_title": "Afternoon appointment",
            "start_at": "2026-12-29",
        }
        appt_fact = {
            "structured": project_structure({"followup_v1": appt_env}),
            "markers": [], "verification_state": "user_confirmed", "visibility": "user_private",
            "observed_at": self.now_holder[0].isoformat(), "valid_until": None,
        }
        appt_dec = classify(appt_fact, self.auto.recheck_hours, self.now_holder[0], gate_policy=self.gate_policy)
        self.assertEqual((appt_dec.status, appt_dec.reason), ("proposed", "missing_schedule"))

        # Negative: requires_preparation=True appointment stays proposed / missing_schedule.
        prep_fact = {
            "structured": project_structure({"followup_v1": {**appt_env, "episode_key": "prep-appt", "requires_preparation": True}}),
            "markers": [], "verification_state": "user_confirmed", "visibility": "user_private",
            "observed_at": self.now_holder[0].isoformat(), "valid_until": None,
        }
        prep_dec = classify(prep_fact, self.auto.recheck_hours, self.now_holder[0], gate_policy=self.gate_policy)
        self.assertEqual((prep_dec.status, prep_dec.reason), ("proposed", "missing_schedule"))

        # Negative: disabled outcome_checkin policy keeps date-only outcome_checkin proposed.
        no_oc_hours = {k: v for k, v in self.auto.recheck_hours.items() if k != OUTCOME_CHECKIN}
        checkin_fact = {
            "structured": project_structure({"followup_v1": checkin_env}),
            "markers": [], "verification_state": "user_confirmed", "visibility": "user_private",
            "observed_at": self.now_holder[0].isoformat(), "valid_until": None,
        }
        no_oc_dec = classify(checkin_fact, no_oc_hours, self.now_holder[0], gate_policy=self.gate_policy)
        self.assertEqual((no_oc_dec.status, no_oc_dec.reason), ("proposed", "outcome_checkin_policy_disabled"))

        # Negative: classifier version bumped to deterministic_v5.
        self.assertEqual(CLASSIFIER_VERSION, "deterministic_v5")

        # Resolving the outcome_checkin closes it cleanly as confirmed_completion.
        self.now_holder[0] = datetime.fromisoformat("2026-12-29T19:00:00+00:00")
        self._update(
            added["id"],
            "Went to football this afternoon and had a great time.",
            {**checkin_env, "status": "completed"},
            entity="Alex",
            attr="football",
        )
        self.processor.tick()
        fu_done = self.bstore.get_followup(fu["id"], ctx=self.ctx)
        self.assertEqual((fu_done["status"], fu_done["close_reason"]), ("completed", "confirmed_completion"))


class _MockTransport:
    def __init__(self, *, outcome: str = "sent") -> None:
        self.outcome = outcome
        self.calls: list[dict] = []

    def send(
        self,
        *,
        channel: str,
        target: str,
        message: str,
        idempotency_key: str = "",
        timeout_seconds: int = 120,
    ) -> ParsedTransportResult:
        self.calls.append({"channel": channel, "target": target, "message": message, "idempotency_key": idempotency_key})
        if self.outcome == "uncertain":
            return ParsedTransportResult(outcome="uncertain", error_code="timeout")
        return ParsedTransportResult(outcome="sent", message_id=f"msg-{len(self.calls)}")


class _LivePolicyCfg:
    def __init__(self, base, *, live_enabled: bool = True, show_questions: bool = True, auto=None, gate_policy=None):
        self.home = base.home
        self.profile_id = base.profile_id
        self.owner = base.owner
        self.channel = base.channel
        self.recipient = base.recipient
        self.language = base.language
        self.automatic = auto or base.automatic
        self.gate_policy = gate_policy or base.gate_policy
        self.cron_enabled = True
        self.show_notification_details = True
        self.show_notification_questions = show_questions
        self.links = base.links
        self.live_enabled = live_enabled
        self._grant = "live-grant-synth" if live_enabled else ""

    def live_grant(self, _store) -> str:
        return self._grant

    def authorize_dispatch(self, _store, grant: str, *, checkpoint=None) -> bool:
        return bool(self.live_enabled and grant == self._grant)


class StandaloneOutcomeCheckinTests(unittest.TestCase):
    def setUp(self) -> None:
        if not HAS_PAIRED_MEMORY or not _has_ack_support():
            if os.environ.get("ASTAKOS_REQUIRE_PAIRED_MEMORY") == "1":
                self.fail("Paired Memory with outcome_checkin + acknowledged support is required")
            self.skipTest("Legacy Memory fixture lacks Phase 3 followup reliability support")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name).resolve()
        self.profile_id = canonical_profile_id(self.home)
        self.owner = "owner-synth"
        self.recipient = "111222333"
        self.mem_dir = self.home / "astakos_memory"
        self.mem_dir.mkdir(parents=True)
        (self.mem_dir / "owner-links.json").write_text(
            json.dumps({"telegram": {self.recipient: self.owner}, "desktop": {"local": self.owner}}),
            encoding="utf-8",
        )
        self.mem_db = self.mem_dir / "astakos_memory.db"
        self.mem_store = AstakosStore(self.mem_db, HashEmbedder(), profile_id=self.profile_id)
        self.addCleanup(self.mem_store.close)
        self.desk_ctx = AccessContext(
            profile_id=self.profile_id, user_id=self.owner, session_id="d1",
            gateway_session_key="agent:main:local:dm:d1", origin_channel="desktop", verified_channel="desktop",
        )
        self.bridge_db = self.home / "plugin-data" / "astakos-followup-bridge" / "bridge.db"
        self.bridge_db.parent.mkdir(parents=True)
        self.astakos = AstakosReadOnlyClient(self.mem_db)
        self.addCleanup(self.astakos.close)
        self.bstore = BridgeStore(self.bridge_db, astakos_client=self.astakos)
        self.addCleanup(self.bstore.close)
        self.gate_policy = SendGatePolicy(
            timezone="Europe/Athens", quiet_start_hour=0, quiet_end_hour=8,
            cooldown_minutes=60, respect_autonomous_cooldown=False, max_batch_size=3,
        )
        self.auto = AutomaticPolicy(
            ceiling=3, include_unscoped=True,
            recheck_hours={"outcome_checkin": 24, "task": 24},
            event_recheck_cutoff="20:00",
        )
        self.bctx = BridgeAccessContext(
            profile_id=self.profile_id, owner_user_id=self.owner, origin_channel="telegram",
            verified_channel="telegram", gateway_session_key=f"agent:main:telegram:dm:{self.recipient}",
        )
        self.now_holder = [datetime.fromisoformat("2026-12-28T10:00:00+00:00")]
        self.cfg = _Cfg()
        self.cfg.home = self.home
        self.cfg.profile_id = self.profile_id
        self.cfg.owner = self.owner
        self.cfg.channel = "telegram"
        self.cfg.recipient = self.recipient
        self.cfg.language = "el"
        self.cfg.automatic = self.auto
        self.cfg.gate_policy = self.gate_policy
        self.cfg.cron_enabled = True
        self.cfg.show_notification_details = True
        self.cfg.show_notification_questions = True
        self.cfg.links = lambda: {self.recipient: self.owner}
        self.processor = CandidateProcessor(
            self.cfg, self.bctx, self.bstore, self.astakos,
            clock=lambda: self.now_holder[0], gate_policy=self.gate_policy,
        )
        self.processor.set_policy(3)

    def _add_checkin(self, ep: str, *, question: str = "How is it going?", applicable_channel=None) -> dict:
        res = self.mem_store.add_fact(
            f"Ongoing situation {ep}.",
            ctx=self.desk_ctx, entity="Family", attribute=ep, memory_type="fact",
            visibility="user_private", applicable_channel=applicable_channel,
            verification_state="user_confirmed",
            structured_value={"followup_v1": {
                "category": OUTCOME_CHECKIN, "status": "pending", "responsibility": "owner",
                "episode_key": ep, "notification_title": f"Update {ep}",
                "notification_question": question,
            }},
            now=self.now_holder[0],
        )
        self.assertEqual(res["status"], "added", res)
        return res

    def _make_queue(self, *, live: bool = True, show_questions: bool = True, transport=None, gate_policy=None):
        gp = gate_policy or self.gate_policy
        lcfg = _LivePolicyCfg(self.cfg, live_enabled=live, show_questions=show_questions, gate_policy=gp)
        reconciler = Reconciler(self.bstore, self.astakos)
        gate = SendGate(self.bstore, policy=gp)
        tp = transport or _MockTransport()
        runner = DeliveryRunner(
            self.bstore, self.astakos, gate,
            NotificationRenderer(default_language="el", show_notification_details=True, show_notification_questions=show_questions),
            RecipientAuthorizer({(self.owner, "telegram"): f"telegram:{self.recipient}"}),
            transport=tp, live_delivery_enabled=live, clock=lambda: self.now_holder[0],
        )
        q = ReviewQueue(
            lcfg, replace(self.bctx, scheduled_review_only=True),
            self.bstore, reconciler, runner,
            clock=lambda: self.now_holder[0], policy_loader=lambda: lcfg,
        )
        return q, lcfg, tp, runner

    def test_standalone_due_outcome_checkin_delivers_with_zero_llm_and_no_replay(self) -> None:
        self._add_checkin("solo-ep", question="Πώς εξελίσσεται η κατάσταση;")
        self.processor.tick()
        self.now_holder[0] = datetime.fromisoformat("2026-12-29T10:05:00+00:00")
        q, _, tp, _ = self._make_queue(live=True)
        signal = q.wake()
        self.assertTrue(signal.startswith("review ids "), signal)
        self.assertTrue(q.read()[1]["batch"].get("deterministic"))

        fail_model = Mock(side_effect=AssertionError("LLM must not be called for standalone outcome_checkin"))
        status = q.review(signal, fail_model)
        self.assertEqual(status, "sent")
        fail_model.assert_not_called()
        self.assertEqual(len(tp.calls), 1)
        self.assertIn("Πώς εξελίσσεται η κατάσταση;", tp.calls[0]["message"])
        self.assertEqual(q.read()[1]["evaluations"], 0)
        self.assertEqual(q.read()[1].get("measured_calls", 0), 0)

        # Replay of the exact same signal returns idle with zero extra sends.
        self.assertEqual(q.review(signal, fail_model), "idle")
        # Restart with a fresh ReviewQueue enforces lifetime budget (max_sends=1).
        q2, _, tp2, _ = self._make_queue(live=True)
        self.now_holder[0] = datetime.fromisoformat("2026-12-29T15:00:00+00:00")
        self.assertEqual(q2.wake(), "quiet")
        self.assertEqual(tp2.calls, [])

    def test_batched_standalone_checkins_respect_max_batch_size_and_reject_mixed_tamper(self) -> None:
        for i in range(4):
            self._add_checkin(f"batch-{i}", question=f"Update number {i}?")
        self.processor.tick()
        self.now_holder[0] = datetime.fromisoformat("2026-12-29T10:05:00+00:00")
        q, _, tp, _ = self._make_queue(live=True)
        signal = q.wake()
        self.assertTrue(q.read()[1]["batch"].get("deterministic"))
        self.assertEqual(len(q.read()[1]["batch"]["versions"]), 3)  # max_batch_size=3
        fail_model = Mock(side_effect=AssertionError("LLM must not be called"))
        self.assertEqual(q.review(signal, fail_model), "sent")
        fail_model.assert_not_called()
        self.assertEqual(len(tp.calls), 1)

        # Cooldown blocks the 4th item right after the first batch send.
        self.assertEqual(q.wake(), "held cooling")

        # Tamper check: marking a batch containing a regular task as deterministic must fail valid_batch().
        self.mem_store.add_fact(
            "Regular task.", ctx=self.desk_ctx, entity="Task", attribute="reg",
            memory_type="fact", visibility="user_private", verification_state="user_confirmed",
            structured_value={"followup_v1": {"category": "task", "status": "pending", "responsibility": "owner", "episode_key": "reg-tamper"}},
            now=datetime.fromisoformat("2026-12-28T10:00:00+00:00"),
        )
        self.processor.tick()
        rows = q.rows()
        reg_row = next(r for r in rows.values() if r["condition"].get("category") == "task")
        chk_row = next(r for r in rows.values() if r["condition"].get("category") == OUTCOME_CHECKIN and r["sends_count"] == 0)
        from astakos_followup_bridge.review import item_versions
        tampered = {
            "generation": 99, "retry": False, "deterministic": True,
            "versions": {reg_row["id"]: list(item_versions(reg_row)), chk_row["id"]: list(item_versions(chk_row))},
        }
        self.assertFalse(q.valid_batch(tampered, rows, self.now_holder[0]))

    def test_disabled_policy_quiet_hours_and_unauthorized_channel_block_standalone_delivery(self) -> None:
        self._add_checkin("guard-ep", question="Should stay gated?")
        self.processor.tick()

        # Quiet hours (02:00 Athens = 00:00 UTC on Dec 30, after 24h due time) hold delivery.
        self.now_holder[0] = datetime.fromisoformat("2026-12-30T00:00:00+00:00")
        q_quiet, _, tp_quiet, _ = self._make_queue(live=True)
        self.assertEqual(q_quiet.wake(), "held night")
        self.assertEqual(tp_quiet.calls, [])

        # show_notification_questions=False disables standalone wakeup.
        self.now_holder[0] = datetime.fromisoformat("2026-12-30T10:05:00+00:00")
        q_off, _, tp_off, _ = self._make_queue(live=True, show_questions=False)
        self.assertEqual(q_off.wake(), "quiet")
        self.assertEqual(tp_off.calls, [])

        # Foreign owner / wrong channel cannot access or review the check-in.
        foreign_ctx = replace(self.bctx, owner_user_id="foreign-owner", scheduled_review_only=True)
        self.assertEqual(self.bstore.list_open_followups_page(ctx=foreign_ctx), [])
        wrong_ch_ctx = replace(self.bctx, verified_channel="whatsapp", scheduled_review_only=True)
        self.assertEqual(self.bstore.list_open_followups_page(ctx=wrong_ch_ctx), [])

        # Disabled outcome_checkin policy keeps new facts proposed (never enrolled).
        disabled_fact = {
            "structured": project_structure({"followup_v1": {
                "category": OUTCOME_CHECKIN, "status": "pending", "responsibility": "owner", "episode_key": "dis-ep",
            }}),
            "markers": [], "verification_state": "user_confirmed", "visibility": "user_private",
            "observed_at": self.now_holder[0].isoformat(), "valid_until": None,
        }
        self.assertEqual(classify(disabled_fact, {"task": 24}, self.now_holder[0]).reason, "outcome_checkin_policy_disabled")

        # Revoked live grant executes shadow mode only (0 transport calls, 0 LLM calls).
        q_shadow, _, tp_shadow, _ = self._make_queue(live=False)
        sig = q_shadow.wake()
        fail_model = Mock(side_effect=AssertionError("LLM must not be called"))
        self.assertEqual(q_shadow.review(sig, fail_model), "reviewed")
        self.assertEqual(tp_shadow.calls, [])

    def test_completion_before_delivery_and_uncertain_sent_never_autoresend(self) -> None:
        # 1) Completed between wake() and review() -> stale, 0 sends.
        f1 = self._add_checkin("race-ep", question="Still open?")
        self.processor.tick()
        self.now_holder[0] = datetime.fromisoformat("2026-12-29T10:05:00+00:00")
        q, _, tp, _ = self._make_queue(live=True)
        sig = q.wake()
        self.assertTrue(sig.startswith("review ids "), sig)
        self.mem_store.update_fact(
            "Already resolved.", replaces_id=f1["id"], ctx=self.desk_ctx, entity="Family", attribute="race-ep",
            memory_type="fact", visibility="user_private", verification_state="user_confirmed",
            structured_value={"followup_v1": {"category": OUTCOME_CHECKIN, "status": "completed", "responsibility": "owner", "episode_key": "race-ep"}},
            now=self.now_holder[0],
        )
        self.processor.tick()
        fail_model = Mock(side_effect=AssertionError("LLM must not be called"))
        self.assertEqual(q.review(sig, fail_model), "stale")
        self.assertEqual(tp.calls, [])

        # 2) Uncertain transport outcome quarantines without auto-resend.
        self._add_checkin("unc-ep", question="Did it resolve?")
        self.processor.tick()
        self.now_holder[0] = datetime.fromisoformat("2026-12-30T12:00:00+00:00")
        q_u, _, tp_u, _ = self._make_queue(live=True, transport=_MockTransport(outcome="uncertain"))
        sig_u = q_u.wake()
        q_u.review(sig_u, fail_model)
        self.assertEqual(len(tp_u.calls), 1)
        unc_rows = [r for r in self.bstore.list_open_followups_page(ctx=self.bctx) if r["status"] == "uncertain_sent"]
        self.assertEqual(len(unc_rows), 1)
        # Subsequent wakes never auto-resend uncertain_sent.
        self.now_holder[0] = datetime.fromisoformat("2026-12-30T16:00:00+00:00")
        self.assertEqual(q_u.wake(), "needs-review 1")
        self.assertEqual(len(tp_u.calls), 1)


if __name__ == "__main__":
    unittest.main()
