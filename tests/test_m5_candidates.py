"""M5 integration coverage with isolated Bridge/Astakos databases and no provider calls."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
import inspect
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from astakos_followup_bridge import BridgeStore
from astakos_followup_bridge.candidate_rules import CLASSIFIER_VERSION, classify, project_structure
from astakos_followup_bridge.candidates import CandidateProcessor, current_grant, reviewable_candidate_ids, scope_key
from astakos_followup_bridge.companion import Companion
from astakos_followup_bridge.delivery import ParsedTransportResult
from astakos_followup_bridge.gate import AutonomousSnapshot, SendGatePolicy
from astakos_followup_bridge.hermes_cron import execute
from astakos_followup_bridge.hermes_plugin import run_command, run_tool, validate_args
from astakos_followup_bridge.review import ReviewQueue, canonical
from tests.test_delivery_m3 import (
    AstakosAccessContext, AstakosStore, _MockTransport, _SyntheticEmbedder,
    _create_synthetic_autonomous_db,
)

SETTINGS = {
    "owner_id": "owner_1", "channel": "telegram", "recipient": "555000111", "cron_enabled": True,
    "automatic_detection": True, "automatic_creation": True, "automatic_enrollment": True,
    "automatic_include_unscoped": True,
    "automatic_recheck_hours": {"reply": 48, "job_application": 120, "confirmation": 48, "delivery": 48,
                                "repair": 72, "commitment": 24, "administrative": 72, "recheck": 24},
}
KEY = "agent:main:telegram:dm:555000111"
NOW = datetime(2026, 12, 11, 8, tzinfo=timezone.utc)
DUE = {"delivery": {"status": "in_transit", "check_at": "2026-12-11T08:03:00+00:00"}}


class DateOnlySchedulingTests(unittest.TestCase):
    def decision(self, event, now, *, cutoff="20:00", valid_until=None, zone="Europe/Athens",
                 observed="2026-03-26T12:00:00+02:00", gate_policy=None):
        fact = {
            "structured": project_structure({"timezone": zone, "followup_v1": {
                "category": "reply", "status": "pending", "start_at": event,
            }}),
            "markers": [], "verification_state": "user_confirmed",
            "observed_at": observed, "valid_until": valid_until,
        }
        return classify(
            fact, {"reply": 48}, datetime.fromisoformat(now),
            event_recheck_cutoff=cutoff, gate_policy=gate_policy,
        )

    def test_earlier_of_category_delay_and_cutoff(self):
        now = "2026-03-26T12:00:00+02:00"
        capped = self.decision("2026-03-27", now, cutoff="19:30")
        self.assertEqual(capped.next_at, "2026-03-26T17:30:00+00:00")
        self.assertEqual(capped.event_delivery_expiry, "2026-03-26T22:00:00+00:00")
        self.assertEqual(capped.event_policy_expiry, "2026-03-27T22:00:00+00:00")
        self.assertEqual(capped.schedule_policy, "event_policy_recheck")
        self.assertIsNone(capped.deadline)
        self.assertIsNone(capped.binding)
        self.assertEqual(self.decision("2026-03-30", now).next_at, "2026-03-28T10:00:00+00:00")

    def test_precise_recheck_with_date_only_event_keeps_event_boundary(self):
        def decision(check, *, field="check_at", start="2026-03-27", zone="Europe/Athens", valid_until=None):
            fact = {
                "structured": project_structure({"timezone": zone, "followup_v1": {
                    "category": "reply", "status": "pending", "start_at": start, field: check,
                }}),
                "markers": [], "verification_state": "user_confirmed",
                "observed_at": "2026-03-26T12:00:00+02:00", "valid_until": valid_until,
            }
            return classify(fact, {"reply": 48}, datetime.fromisoformat("2026-03-26T12:00:00+02:00"))
        for field in ("check_at", "recheck_at", "eta"):
            with self.subTest(field=field):
                result = decision("2026-03-26T19:00:00+02:00", field=field)
                expected_deliv = "2026-03-26T22:00:00+00:00" if field == "eta" else "2026-03-27T22:00:00+00:00"
                self.assertEqual((result.status, result.next_at, result.event_policy_expiry),
                                 ("eligible", "2026-03-26T17:00:00+00:00", "2026-03-27T22:00:00+00:00"))
                self.assertEqual(result.event_delivery_expiry, expected_deliv)
                self.assertIsNone(result.deadline)
                self.assertEqual(result.binding["field_path"], "followup_v1." + field)
        # A partial explicit recheck is not consent to an earlier policy check.
        ambiguous = decision("2026-03-27")
        self.assertEqual((ambiguous.status, ambiguous.reason, ambiguous.next_at),
                         ("proposed", "clarify_time", None))
        # Same-day explicit owner check_at on non-appointment date-only event is allowed during event day;
        # after the event day ends (or for ETA), it is rejected as no_pre_event_window.
        same_day_check = decision("2026-03-27T10:00:00+02:00")
        self.assertEqual((same_day_check.status, same_day_check.reason, same_day_check.next_at),
                         ("eligible", "explicit_schedule", "2026-03-27T08:00:00+00:00"))
        late = decision("2026-03-28T10:00:00+02:00")
        self.assertEqual((late.status, late.reason, late.next_at),
                         ("proposed", "no_pre_event_window", None))
        late_eta = decision("2026-03-27T10:00:00+02:00", field="eta")
        self.assertEqual((late_eta.status, late_eta.reason, late_eta.next_at),
                         ("proposed", "no_pre_event_window", None))
        invalid = decision("2026-03-26T19:00:00+02:00", zone="unknown")
        self.assertEqual((invalid.status, invalid.reason), ("proposed", "clarify_time"))
        expired = decision("2026-03-26T19:00:00+02:00", valid_until="2026-03-26T11:00:00+02:00")
        self.assertEqual((expired.status, expired.reason), ("stale", "time_passed"))
        bounded = decision("2026-03-26T19:00:00+02:00", valid_until="2026-03-26T18:00:00+02:00")
        self.assertEqual((bounded.status, bounded.reason), ("proposed", "outside_fact_validity"))

    def test_date_only_event_with_eta_and_explicit_recheck_prefers_recheck(self):
        def decision(**anchors):
            fact = {
                "structured": project_structure({"timezone": "Europe/Athens", "followup_v1": {
                    "category": "reply", "status": "pending", "start_at": "2026-03-27", **anchors,
                }}),
                "markers": [], "verification_state": "user_confirmed",
                "observed_at": "2026-03-26T12:00:00+02:00", "valid_until": None,
            }
            return classify(fact, {"reply": 48}, datetime.fromisoformat("2026-03-26T12:00:00+02:00"))
        eta = "2026-03-26T16:00:00+02:00"
        check = "2026-03-26T16:30:00+02:00"
        result = decision(eta=eta, check_at=check)
        self.assertEqual((result.status, result.next_at, result.event_policy_expiry),
                         ("eligible", "2026-03-26T14:30:00+00:00", "2026-03-27T22:00:00+00:00"))
        self.assertEqual(result.event_delivery_expiry, "2026-03-27T22:00:00+00:00")
        self.assertEqual(result.binding["field_path"], "followup_v1.check_at")
        for anchors in ({"eta": eta, "check_at": "2026-03-26"},
                        {"eta": "2026-03-26", "check_at": check},
                        {"check_at": check, "recheck_at": eta}):
            ambiguous = decision(**anchors)
            self.assertEqual((ambiguous.status, ambiguous.reason, ambiguous.next_at),
                             ("proposed", "clarify_time", None))
        late = decision(eta=eta, check_at="2026-03-28T10:00:00+02:00")
        self.assertEqual((late.status, late.reason, late.next_at),
                         ("proposed", "no_pre_event_window", None))

    def test_passed_cutoff_uses_remaining_window_or_keeps_proposal(self):
        event = "2026-03-27"
        self.assertEqual(self.decision(event, "2026-03-26T21:15:00+02:00").next_at,
                         "2026-03-26T19:15:00+00:00")
        night = self.decision(event, "2026-03-26T23:15:00+02:00")
        self.assertEqual((night.status, night.reason, night.next_at), ("proposed", "no_pre_event_window", None))
        same_day = self.decision(event, "2026-03-27T08:15:00+02:00")
        self.assertEqual((same_day.status, same_day.reason, same_day.next_at),
                         ("proposed", "no_pre_event_window", None))
        self.assertEqual(self.decision(event, "2026-03-26T03:12:34+02:00", cutoff="00:30",
                                       observed="2026-03-25T18:00:00+02:00").next_at,
                         "2026-03-26T06:00:00+00:00")

    def test_pre_cutoff_quiet_hours_stay_before_cutoff_or_keep_proposal(self):
        early = self.decision("2026-03-27", "2026-03-25T18:00:00+02:00", cutoff="00:30",
                              observed="2026-03-25T18:00:00+02:00")
        self.assertEqual((early.status, early.reason, early.next_at),
                         ("eligible", "event_policy_recheck", "2026-03-25T20:59:00+00:00"))
        late_cap = self.decision("2026-03-27", "2026-03-26T21:00:00+02:00", cutoff="23:30",
                                 observed="2026-03-25T12:00:00+02:00")
        self.assertEqual((late_cap.status, late_cap.reason, late_cap.next_at),
                         ("eligible", "event_policy_recheck", "2026-03-26T20:59:00+00:00"))
        no_slot = self.decision("2026-03-27", "2026-03-26T01:00:00+02:00", cutoff="02:00",
                                observed="2026-03-26T01:00:00+02:00")
        self.assertEqual((no_slot.status, no_slot.reason, no_slot.next_at),
                         ("proposed", "no_pre_event_window", None))

    def test_dst_validity_and_clarification(self):
        # The previous evening is on summer time, even though the fact was observed in winter time.
        self.assertEqual(self.decision("2026-03-30", "2026-03-29T11:00:00+03:00",
                                       cutoff="10:00").next_at, "2026-03-29T08:00:00+00:00")
        self.assertEqual(self.decision("2026-03-30", "2026-03-29T09:00:00+03:00",
                                       cutoff="10:00", observed="2026-03-28T15:00:00+02:00").next_at,
                         "2026-03-29T07:00:00+00:00")
        now = "2026-03-26T21:15:00+02:00"
        expired_valid = self.decision("2026-03-27", now, valid_until="2026-03-26T21:00:00+02:00")
        self.assertEqual((expired_valid.status, expired_valid.reason, expired_valid.next_at),
                         ("stale", "time_passed", None))
        past_day = self.decision("2026-03-25", now)
        self.assertEqual((past_day.status, past_day.reason, past_day.next_at),
                         ("stale", "time_passed", None))
        for date_or_day, zone in (("Friday", "Europe/Athens"), ("2026-02-30", "Europe/Athens"),
                                  ("2026-03-27", "unknown")):
            with self.subTest(value=date_or_day, zone=zone):
                bad = self.decision(date_or_day, now, zone=zone)
                self.assertEqual((bad.status, bad.reason, bad.next_at), ("proposed", "clarify_time", None))

    def test_skipped_local_midnight_and_custom_quiet_hours(self):
        havana = self.decision(
            "2026-03-08", "2026-03-06T12:00:00-05:00", zone="America/Havana",
            observed="2026-03-06T12:00:00-05:00",
            gate_policy=SendGatePolicy(timezone="America/Havana"),
        )
        self.assertEqual((havana.status, havana.reason, havana.next_at, havana.event_policy_expiry),
                         ("eligible", "event_policy_recheck", "2026-03-08T01:00:00+00:00", "2026-03-09T04:00:00+00:00"))
        self.assertEqual(havana.event_delivery_expiry, "2026-03-08T05:00:00+00:00")
        skipped_day = self.decision(
            "2011-12-30", "2011-12-28T12:00:00-10:00", zone="Pacific/Apia",
            observed="2011-12-28T12:00:00-10:00",
        )
        self.assertEqual((skipped_day.status, skipped_day.reason, skipped_day.next_at),
                         ("proposed", "clarify_time", None))

        custom_gate = SendGatePolicy(timezone="Europe/Athens", quiet_start_hour=18, quiet_end_hour=9)
        aligned = self.decision("2026-03-27", "2026-03-26T12:00:00+02:00", gate_policy=custom_gate)
        self.assertEqual((aligned.status, aligned.reason, aligned.next_at),
                         ("eligible", "event_policy_recheck", "2026-03-26T15:59:00+00:00"))
        self.assertFalse(custom_gate.is_quiet_hour(datetime.fromisoformat(aligned.next_at))[0])


class SyntheticProfile:
    def __init__(self, path, *, settings=None):
        self.home = Path(path).resolve()
        self.now = NOW
        memory_dir = self.home / "astakos_memory"
        memory_dir.mkdir()
        (memory_dir / "owner-links.json").write_text(json.dumps({
            "telegram": {"555000111": "owner_1", "999000222": "owner_2"},
        }), encoding="utf-8")
        self.config = Companion.load(self.home, (settings if settings is not None else SETTINGS).get)
        self.owner = self.config.interactive_context("telegram", "dm", "555000111", KEY, "555000111")
        self.memory_scope = AstakosAccessContext(
            profile_id=self.config.profile_id, user_id="owner_1", session_id="synthetic",
            origin_channel="telegram", verified_channel="telegram",
        )
        self.memory = AstakosStore(memory_dir / "astakos_memory.db", _SyntheticEmbedder(), profile_id=self.config.profile_id)

    def advance(self, minutes):
        self.now += timedelta(minutes=minutes)

    def add(self, name, structured=DUE, *, entity=None, **kwargs):
        return self.memory.add_fact(
            f"Synthetic curated fact for {name}.", slot_key=name, entity=entity or name, attribute="status",
            structured_value=structured, now=self.now,
            **{"ctx": self.memory_scope, "visibility": "user_private", **kwargs},
        )["id"]

    def update(self, fact_id, name, structured):
        result = self.memory.update_fact(
            f"Synthetic confirmed change for {name}.", slot_key=name, entity=name, attribute="status",
            ctx=self.memory_scope, replaces_id=fact_id, structured_value=structured,
            replace_structured_value=True, now=self.now,
        )
        if result.get("status") != "updated":
            raise AssertionError(result)
        return result["id"]

    @contextmanager
    def open(self, interactive=False):
        with self.config.open() as (store, reconciler, runner):
            ctx = self.owner if interactive else self.config.cron_context()
            runner.transport = _MockTransport()
            worker = CandidateProcessor(self.config, ctx, store, runner.astakos_client, clock=lambda: self.now)
            yield worker, store, reconciler, runner

    def enable(self, mode="enroll"):
        with self.open(interactive=True) as (_, store, reconciler, runner):
            return run_command(f"auto enable {mode}", self.config, self.owner, store, reconciler, runner)

    def tick(self):
        with self.open() as (worker, _, _, _):
            return worker.tick()

    def cases(self):
        with self.open() as (_, store, _, _):
            return [dict(row) for row in store._conn.execute(
                "SELECT * FROM candidate_cases WHERE scope=? ORDER BY created_at,id", (scope_key(self.config),),
            )]

    def rows(self):
        with self.open() as (_, store, _, _):
            return store.list_followups(ctx=self.owner)


class M5CandidateTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.profile = SyntheticProfile(root.name)
        self.addCleanup(self.profile.memory.close)

    def test_outcome_checkin_reuses_review_and_resolves_after_owner_update(self):
        from astakos_memory.followup import canonical_category

        if canonical_category("outcome_checkin") != "outcome_checkin":
            if os.environ.get("ASTAKOS_REQUIRE_PAIRED_MEMORY") == "1":
                self.fail("Paired Memory must support outcome check-ins")
            self.skipTest("Legacy Memory has no outcome check-in envelope")
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        p = SyntheticProfile(root.name, settings={
            **SETTINGS, "automatic_recheck_hours": {"outcome_checkin": 1},
            "show_notification_details": True, "show_notification_questions": True,
        })
        self.addCleanup(p.memory.close)
        p.enable()
        envelope = {"category": "outcome_checkin", "status": "pending", "responsibility": "owner",
                    "episode_key": "workshop_outcome", "notification_title": "Workshop",
                    "notification_question": "How did the workshop go?"}
        fid = p.add("workshop.outcome", {"followup_v1": envelope})
        p.tick()
        p.advance(1)
        second_id = p.add("drawing.class", {"followup_v1": {
            **envelope, "episode_key": "other_outcome", "notification_title": "Drawing class",
            "notification_question": "How did drawing class go?",
        }})
        p.tick()
        first = next(row for row in p.rows() if row["root_fact_id"] == fid)
        self.assertEqual(first["max_sends"], 1)
        self.assertIsNone(first["deadline_utc"])
        p.advance(60)
        with p.open() as (worker, store, reconciler, runner):
            q = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now)
            self.assertEqual(q.wake(), "quiet")
            model = Mock(side_effect=AssertionError("standalone outcome check-in must not wake inference"))
            self.assertEqual(q.review(q.wake(), model), "idle")
            model.assert_not_called()
            ctx = q.scoped_context(q.rows())
            held = runner.gate.evaluate_followup(
                first, ctx=ctx, now=p.now,
                autonomous_snap=AutonomousSnapshot(status="ok", active_subjects=("Workshop outcome",)),
            )
            self.assertEqual(held.reason, "autonomous_topic_overlap")
            quiet = runner.gate.evaluate_followup(
                first, ctx=ctx, now=p.now + timedelta(hours=12),
                autonomous_snap=AutonomousSnapshot(status="ok"),
            )
            self.assertTrue(quiet.reason.startswith("quiet_hours:"), quiet)
        regular = p.add("ordinary_delivery")
        p.tick()
        with p.open() as (worker, store, reconciler, runner):
            q = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now)
            regular_row = next(row for row in p.rows() if row["root_fact_id"] == regular)
            second = next(row for row in p.rows() if row["root_fact_id"] == second_id)
            overlap = Mock(return_value=AutonomousSnapshot(
                status="ok", last_send_ts=p.now.timestamp(), active_subjects=("Workshop outcome",),
            ))
            with patch.object(runner.gate.autonomous_reader, "read_snapshot", overlap):
                ctx = q.scoped_context(q.rows())
                live_gate = runner.gate.evaluate_batch([regular_row, first], ctx=ctx, now=p.now)
                self.assertEqual(live_gate.eligible_ids, (regular_row["id"],))
                final = runner.verifier.verify(first["id"], ctx=ctx, now=p.now, require_lease=False)
                self.assertFalse(final.ok)
                self.assertIn("autonomous_topic_overlap", final.reason)
                held_signal = q.wake()
            self.assertIn(second["id"], held_signal)
            self.assertNotIn(first["id"], held_signal)
            raw, staged = q.read()
            staged["batch"] = None
            self.assertTrue(q.commit(raw, staged))
            signal = q.wake()
            self.assertTrue(signal.startswith("review ids "), signal)
            self.assertIn(regular_row["id"], signal)
            self.assertIn(first["id"], signal)
            self.assertEqual(len(q.read()[1]["batch"]["versions"]), 2)
            preview = q.shadow(p.now, (regular_row["id"], first["id"])).rendered_message
            self.assertIn(envelope["notification_question"], preview)

            def close_during_review(payload):
                self.assertNotIn(envelope["notification_question"], payload)
                p.update(fid, "workshop.outcome", {"followup_v1": {**envelope, "status": "completed"}})
                p.tick()
                return canonical({row_id: {"action": "send"} for row_id in (regular_row["id"], first["id"])})

            model = Mock(side_effect=close_during_review)
            self.assertEqual(q.review(signal, model), "reviewed")
            model.assert_called_once()
            self.assertEqual(q.read()[1]["items"][regular_row["id"]]["outcome"], "would_send")
            self.assertNotIn(first["id"], q.read()[1]["items"])
        self.assertEqual(next(row for row in p.rows() if row["id"] == first["id"])["status"], "completed")

    def test_outcome_checkin_autonomous_optional_and_fail_safe(self):
        from astakos_memory.followup import canonical_category

        if canonical_category("outcome_checkin") != "outcome_checkin":
            if os.environ.get("ASTAKOS_REQUIRE_PAIRED_MEMORY") == "1":
                self.fail("Paired Memory must support outcome check-ins")
            self.skipTest("Legacy Memory has no outcome check-in envelope")

        base_settings = {
            **SETTINGS,
            "automatic_recheck_hours": {**SETTINGS["automatic_recheck_hours"], "outcome_checkin": 1},
            "show_notification_details": True,
            "show_notification_questions": True,
        }
        envelope = {
            "category": "outcome_checkin",
            "status": "pending",
            "responsibility": "owner",
            "episode_key": "workshop_outcome",
            "notification_title": "Workshop",
            "notification_question": "How did the workshop go?",
        }
        active_job = {
            "id": "1",
            "name": "proactive follow-ups",
            "enabled": True,
            "state": "scheduled",
            "script": "followup-digest.py",
            "monitor_script": "followup-wake.py",
        }

        def make_profile(*, with_db=False, subjects=("Workshop outcome",), corrupt_db=False,
                         config_yaml=None, cron_jobs=None):
            root = tempfile.TemporaryDirectory()
            self.addCleanup(root.cleanup)
            p = SyntheticProfile(root.name, settings=base_settings)
            self.addCleanup(p.memory.close)
            if config_yaml is not None:
                (p.home / "config.yaml").write_text(config_yaml, encoding="utf-8")
            if cron_jobs is not None:
                cron_dir = p.home / "cron"
                cron_dir.mkdir(parents=True, exist_ok=True)
                (cron_dir / "jobs.json").write_text(json.dumps(cron_jobs), encoding="utf-8")
            if with_db:
                auto_db = p.home / "plugin-data" / "hermes-autonomous" / "followups.db"
                auto_db.parent.mkdir(parents=True, exist_ok=True)
                if corrupt_db:
                    auto_db.write_bytes(b"not a valid sqlite database")
                else:
                    _create_synthetic_autonomous_db(auto_db, active_subjects=list(subjects))
            p.enable()
            return p

        # Case 1: Autonomous absent (no DB) -> eligible check-in joins review and passes pre-send verification
        p = make_profile(with_db=False)
        fid = p.add("workshop.outcome", {"followup_v1": envelope})
        reg_id = p.add("ordinary_delivery")
        p.tick()
        p.advance(65)
        with p.open() as (worker, store, reconciler, runner):
            q = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now)
            self.assertEqual(runner.gate.autonomous_reader.read_snapshot().status, "absent")
            signal = q.wake()
            rows = q.rows()
            fu = next(r for r in rows.values() if r["root_fact_id"] == fid)
            reg = next(r for r in rows.values() if r["root_fact_id"] == reg_id)
            self.assertTrue(signal.startswith("review ids "), signal)
            self.assertIn(fu["id"], signal)
            self.assertIn(reg["id"], signal)
            model = Mock(return_value=canonical({fu["id"]: {"action": "send"}, reg["id"]: {"action": "send"}}))
            self.assertEqual(q.review(signal, model), "reviewed")
            model.assert_called_once()
            ctx = q.scoped_context(rows)
            self.assertTrue(runner.verifier.verify(fu["id"], ctx=ctx, now=p.now, require_lease=False).ok)

        # Case 2: Standalone check-in with absent Autonomous -> zero model calls, expires after 48h
        p = make_profile(with_db=False)
        fid = p.add("workshop.outcome", {"followup_v1": envelope})
        p.tick()
        p.advance(65)
        with p.open() as (worker, store, reconciler, runner):
            q = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now)
            self.assertEqual(q.wake(), "quiet")
            model = Mock(side_effect=AssertionError("standalone check-in must not invoke model"))
            self.assertEqual(q.review("quiet", model), "idle")
            model.assert_not_called()
            p.advance(49 * 60)
            ctx = q.scoped_context(q.rows())
            reconciler.reconcile(ctx=ctx, now=p.now)
            fu = next(r for r in p.rows() if r["root_fact_id"] == fid)
            self.assertEqual(fu["status"], "expired")

        # Cases 3a-3f: Stale DB under disabled plugin/cron vs active/corrupt/unreadable states
        matrix = (
            ("disabled_deny_list", True, ("Workshop outcome",), False,
             "plugins:\n  enabled:\n    - astakos-memory\n  disabled:\n    - hermes-autonomous\n",
             None, "disabled", "eligible", "eligible"),
            ("disabled_omitted_from_allow_list", True, ("Workshop outcome",), False,
             "plugins:\n  enabled:\n    - astakos-memory\n",
             None, "disabled", "eligible", "eligible"),
            ("disabled_cron_paused", True, ("Workshop outcome",), False,
             "plugins:\n  enabled:\n    - hermes-autonomous\n",
             {"jobs": [{**active_job, "enabled": False, "state": "paused"}]},
             "disabled", "eligible", "eligible"),
            ("disabled_plugin_but_active_cron", True, ("Workshop outcome",), False,
             "plugins:\n  disabled:\n    - hermes-autonomous\n",
             {"jobs": [active_job]},
             "ok", "held_cooldown", "autonomous_topic_overlap"),
            ("active_corrupt_db", True, (), True,
             "plugins:\n  enabled:\n    - hermes-autonomous\n",
             {"jobs": [active_job]},
             "read_error", "held_cooldown", "autonomous_unreadable"),
            ("active_matching_topic", True, ("Workshop outcome",), False,
             "plugins:\n  enabled:\n    - hermes-autonomous\n",
             {"jobs": [active_job]},
             "ok", "held_cooldown", "autonomous_topic_overlap"),
            ("active_non_matching_topic", True, ("Unrelated dentist visit",), False,
             "plugins:\n  enabled:\n    - hermes-autonomous\n",
             {"jobs": [active_job]},
             "ok", "eligible", "eligible"),
        )
        for label, with_db, subjects, corrupt_db, cfg_yaml, cron_jobs, exp_auto, exp_dec, exp_reason in matrix:
            with self.subTest(case=label):
                p = make_profile(with_db=with_db, subjects=subjects, corrupt_db=corrupt_db,
                                 config_yaml=cfg_yaml, cron_jobs=cron_jobs)
                fid = p.add("workshop.outcome", {"followup_v1": envelope})
                reg_id = p.add("ordinary_delivery")
                p.tick()
                p.advance(65)
                with p.open() as (worker, store, reconciler, runner):
                    q = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now)
                    rows = q.rows()
                    ctx = q.scoped_context(rows)
                    fu = next(r for r in rows.values() if r["root_fact_id"] == fid)
                    reg = next(r for r in rows.values() if r["root_fact_id"] == reg_id)
                    dec_fu = runner.gate.evaluate_followup(fu, ctx=ctx, now=p.now)
                    self.assertEqual(dec_fu.autonomous_status, exp_auto, label)
                    self.assertEqual(dec_fu.decision, exp_dec, label)
                    self.assertEqual(dec_fu.reason, exp_reason, label)
                    dec_reg = runner.gate.evaluate_followup(reg, ctx=ctx, now=p.now)
                    self.assertEqual(dec_reg.decision, "eligible", label)
                    if label in {"disabled_deny_list", "disabled_cron_paused"}:
                        wake = q.wake()
                        self.assertIn(reg["id"], wake, label)
                        self.assertIn(fu["id"], wake, label)
                    elif label == "active_corrupt_db":
                        wake = q.wake()
                        self.assertIn(reg["id"], wake, label)
                        self.assertNotIn(fu["id"], wake, label)

        # Fail-safe on corrupt cron/jobs.json and symlinked config.yaml
        from astakos_followup_bridge.gate import AutonomousCoexistenceReader
        p = make_profile(with_db=True, subjects=("Workshop outcome",),
                         config_yaml="plugins:\n  disabled:\n    - hermes-autonomous\n")
        (p.home / "cron").mkdir(parents=True, exist_ok=True)
        (p.home / "cron" / "jobs.json").write_text("{bad json", encoding="utf-8")
        auto_db = p.home / "plugin-data" / "hermes-autonomous" / "followups.db"
        self.assertEqual(AutonomousCoexistenceReader(auto_db, home=p.home).read_snapshot().status, "ok")

        # Symlinked config.yaml must fail safe when platform permits symlink creation
        p_sym = make_profile(with_db=True, subjects=("Workshop outcome",))
        real_cfg = p_sym.home / "real_config.yaml"
        real_cfg.write_text("plugins:\n  disabled:\n    - hermes-autonomous\n", encoding="utf-8")
        sym_cfg = p_sym.home / "config.yaml"
        try:
            sym_cfg.symlink_to(real_cfg)
        except OSError:
            pass
        else:
            sym_db = p_sym.home / "plugin-data" / "hermes-autonomous" / "followups.db"
            self.assertEqual(AutonomousCoexistenceReader(sym_db, home=p_sym.home).read_snapshot().status, "ok")

    def test_scheduled_owner_appointment_without_preparation_enrolls(self):
        p=self.profile
        p.enable()
        start=p.now+timedelta(days=3)
        env={"category":"appointment","status":"scheduled","episode_key":"tournament",
             "responsibility":"owner","start_at":start.isoformat()}
        fid=p.add("tournament",{"followup_v1":env})
        p.tick()
        case=next(c for c in p.cases() if c["source_fact_id"]==fid)
        self.assertEqual("enrolled",case["decision"],case)
        row=next(r for r in p.rows() if r["root_fact_id"]==fid)
        self.assertEqual("active",row["status"])
        self.assertEqual((start-timedelta(minutes=30)).isoformat(),row["next_eval_at_utc"])
        p.tick()
        self.assertEqual(1,len(p.rows()))

    def test_appointment_attendance_does_not_promote_legacy_or_unconfirmed_events(self):
        base={"category":"appointment","status":"scheduled","responsibility":"owner",
              "start_at":(NOW+timedelta(days=3)).isoformat()}
        for patch in ({"responsibility":"unknown"},{"responsibility":"agent"},
                      {"status":"pending"},{"start_at":"unknown"}):
            fact={"structured":{"followup_v1":{**base,**patch}},"markers":[],
                  "verification_state":"user_confirmed","observed_at":NOW.isoformat(),"valid_until":None}
            self.assertNotEqual("eligible",classify(fact,{},NOW).status,patch)
        for structured,verification in (({"event":{**base,"requires_preparation":False}},"user_confirmed"),
                                        ({"followup_v1":base},"assistant_inferred")):
            fact={"structured":structured,"markers":[],"verification_state":verification,
                  "observed_at":NOW.isoformat(),"valid_until":None}
            self.assertNotEqual("eligible",classify(fact,{},NOW).status)
        fact={"structured":{"followup_v1":{**base,"start_at":(NOW-timedelta(seconds=1)).isoformat()}},
              "markers":[],"verification_state":"user_confirmed","observed_at":NOW.isoformat(),"valid_until":None}
        self.assertEqual("stale",classify(fact,{},NOW).status)

    def test_confirm_schedule_uses_delivery_appointment_boundary_before_next_poll(self):
        p = self.profile
        p.enable()
        start = p.now + timedelta(minutes=40)
        env = {"category": "appointment", "status": "scheduled", "episode_key": "confirmed-appointment",
               "responsibility": "owner", "requires_preparation": True,
               "check_at": (p.now + timedelta(minutes=3)).isoformat(), "start_at": start.isoformat()}
        fact_id = p.add("appointment", {"followup_v1": env})
        p.tick()
        p.config = Companion.load(p.home, {**SETTINGS, "live_delivery_enabled": True}.get)
        with p.open(interactive=True) as (_, store, _, runner):
            p.config.set_live(store, p.owner, enabled=True)
            runner.clock = lambda: p.now
            args = {"fact_id": fact_id, "expected_revision": 1}
            p.now = start - timedelta(seconds=1)
            result = run_tool("confirm_schedule", args, p.config, p.owner, store, runner)
            self.assertEqual(result["status"], "enrolled")
            self.assertTrue(result["live_delivery_authorized"])
            for now in (start, start + timedelta(minutes=10)):
                p.now = now
                result = run_tool("confirm_schedule", args, p.config, p.owner, store, runner)
                self.assertEqual(result, {"status": "not_enrolled", "reason": "event_policy_boundary_passed"})
            self.assertEqual(runner.transport.calls, [])

    def test_confirm_explicit_schedule_reuses_candidate_tick_without_dispatch(self):
        p = self.profile
        p.enable()
        check_at = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        env = {"category": "task", "status": "scheduled", "episode_key": "explicit-synthetic",
               "responsibility": "owner", "check_at": check_at}
        fid = p.add("synthetic_window_check", {"followup_v1": env})
        args = {"fact_id": fid, "expected_revision": 1}
        validate_args("confirm_schedule", args)
        with p.open(interactive=True) as (_, store, _, runner):
            result = run_tool("confirm_schedule", args, p.config, p.owner, store, runner)
            self.assertEqual(result["status"], "enrolled", result)
            self.assertEqual(result["fact_id"], fid)
            self.assertFalse(result["live_delivery_authorized"])
            self.assertEqual(runner.transport.calls, [])
            self.assertEqual(run_tool("confirm_schedule", args, p.config, p.owner, store, runner), result)
            self.assertEqual(run_tool("confirm_schedule", {**args, "expected_revision": 2},
                             p.config, p.owner, store, runner)["status"], "rejected")
        self.assertEqual(len(p.rows()), 1)
        p.tick()
        self.assertEqual(len(p.rows()), 1)

    def test_linked_desktop_owner_confirms_shared_schedule_without_dispatch(self):
        p = self.profile
        path = p.home / "astakos_memory" / "owner-links.json"
        links = json.loads(path.read_text(encoding="utf-8"))
        links["desktop"] = {"local-owner": "owner_1"}
        path.write_text(json.dumps(links), encoding="utf-8")
        access = p.config.interactive_context("local", "dm", "local-owner",
                    "agent:main:local:dm:desktop-chat", "desktop-chat")
        check_at = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        env = {"category": "task", "status": "scheduled", "episode_key": "desktop-synthetic",
               "responsibility": "owner", "check_at": check_at}
        fid = p.add("desktop_window", {"followup_v1": env})
        args = {"fact_id": fid, "expected_revision": 1}
        with p.open(interactive=True) as (_, store, _, runner):
            self.assertEqual(run_tool("confirm_schedule", args, p.config, access, store, runner)["reason"],
                             "automatic_enrollment_not_authorized")
        p.enable()
        fid = p.add("desktop_window_enabled", {"followup_v1": {**env, "episode_key": "desktop-enabled"}})
        args = {"fact_id": fid, "expected_revision": 1}
        with p.open(interactive=True) as (_, store, _, runner):
            result = run_tool("confirm_schedule", args, p.config, access, store, runner)
            self.assertEqual(result["status"], "enrolled", result)
            self.assertEqual(result["delivery_channel"], "telegram")
            self.assertEqual(run_tool("confirm_schedule", args, p.config, access, store, runner), result)
            self.assertEqual(run_tool("confirm_schedule", {**args, "expected_revision": 2},
                             p.config, access, store, runner)["status"], "rejected")
            restricted = p.add("restricted", {"followup_v1": {**env, "episode_key": "restricted"}},
                               applicable_channel="telegram")
            self.assertEqual(run_tool("confirm_schedule", {"fact_id": restricted, "expected_revision": 1},
                             p.config, access, store, runner)["reason"], "schedule_unavailable_or_stale")
            self.assertEqual(runner.transport.calls, [])

    def test_confirm_explicit_schedule_never_bypasses_enrollment_consent(self):
        p = self.profile
        p.enable("detect")
        check_at = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        fid = p.add("synthetic_window_check", {"followup_v1": {
            "category": "task", "status": "scheduled", "episode_key": "explicit-synthetic",
            "responsibility": "owner", "check_at": check_at}})
        args = {"fact_id": fid, "expected_revision": 1}
        with p.open(interactive=True) as (_, store, _, runner):
            result = run_tool("confirm_schedule", args, p.config, p.owner, store, runner)
            self.assertEqual(result["reason"], "automatic_enrollment_not_authorized")
            self.assertEqual(runner.transport.calls, [])
        self.assertEqual(p.rows(), [])
        with self.assertRaises(ValueError):
            validate_args("confirm_schedule", {**args, "expected_revision": True})

    def test_confirm_explicit_schedule_rearms_reconciled_race_and_rejects_exhausted_or_held(self):
        # Case 1: Reconciler runs BEFORE CandidateProcessor.tick(), leaving sends_count == max_sends == 1.
        p = self.profile
        p.enable()
        first_due = "2026-12-11T08:03:00+00:00"
        env = {"category": "delivery", "status": "scheduled", "episode_key": "race-rearm",
               "responsibility": "owner", "check_at": first_due}
        f1 = p.add("race_rearm", {"followup_v1": env})
        p.tick()
        p.advance(5)
        p.config = Companion.load(p.home, {**SETTINGS, "live_delivery_enabled": True}.get)
        with p.open(interactive=True) as (_, store, _, _):
            p.config.set_live(store, p.owner, enabled=True)
        [row] = p.rows()
        fid = row["id"]
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            self.assertEqual(queue.review(queue.wake(), lambda _: canonical({fid: {"action": "send"}})), "sent")
        p.advance(10)
        new_due = (datetime.now(timezone.utc) + timedelta(hours=2)).replace(microsecond=0).isoformat()
        f2 = p.update(f1, "race_rearm", {"followup_v1": {**env, "check_at": new_due}})
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            self.assertEqual(queue.wake(), "quiet")
            pre_tick = store.get_followup(fid, ctx=p.owner)
            self.assertEqual((pre_tick["bound_fact_id"], pre_tick["bound_revision"],
                              pre_tick["sends_count"], pre_tick["max_sends"]), (f2, 2, 1, 1))
        with p.open(interactive=True) as (_, store, _, runner):
            res = run_tool("confirm_schedule", {"fact_id": f2, "expected_revision": 2},
                           p.config, p.owner, store, runner)
            self.assertEqual(res["status"], "enrolled", res)
            self.assertEqual(res["next_eval_at"], new_due)
            after = store.get_followup(fid, ctx=p.owner)
            self.assertEqual((after["sends_count"], after["max_sends"]), (1, 2))
            self.assertEqual(runner.transport.calls, [])

        # Case 2: Lifetime ceiling reached (sends_count == max_sends == 10) must never report enrolled or raise max_sends.
        with p.open() as (_, store, _, _):
            with store._conn:
                store._conn.execute("UPDATE followups SET sends_count=10, max_sends=10 WHERE id=?", (fid,))
        p.advance(10)
        third_due = (datetime.now(timezone.utc) + timedelta(hours=3)).replace(microsecond=0).isoformat()
        f3 = p.update(f2, "race_rearm", {"followup_v1": {**env, "check_at": third_due}})
        with p.open(interactive=True) as (_, store, _, runner):
            exhausted = run_tool("confirm_schedule", {"fact_id": f3, "expected_revision": 3},
                                 p.config, p.owner, store, runner)
            self.assertEqual(exhausted, {"status": "not_enrolled", "reason": "max_sends_reached"})
            row3 = store.get_followup(fid, ctx=p.owner)
            self.assertEqual((row3["sends_count"], row3["max_sends"]), (10, 10))
            self.assertEqual(runner.transport.calls, [])

        # Case 3: Pending restore-divergence hold cannot report enrolled.
        with p.open() as (_, store, _, _):
            with store._conn:
                store._conn.execute(
                    "UPDATE followups SET sends_count=1, max_sends=2 WHERE id=?", (fid,),
                )
            store.transition_status(
                fid, "active", ctx=p.owner, actor="reconciler",
                record_event_if_same_status=True,
                event_type="ASTAKOS_RESTORE_DETECTED", reason="restore_detected", now=p.now,
            )
            self.assertTrue(store.has_pending_restore_divergence(fid, ctx=p.owner))
        with p.open(interactive=True) as (_, store, _, runner):
            held = run_tool("confirm_schedule", {"fact_id": f3, "expected_revision": 3},
                            p.config, p.owner, store, runner)
            self.assertEqual(held, {"status": "not_enrolled", "reason": "restore_divergence_hold"})

    def test_confirm_explicit_shared_schedule_respects_unscoped_opt_in(self):
        require_paired = os.environ.get("ASTAKOS_REQUIRE_PAIRED_MEMORY") == "1"
        try:
            from astakos_memory import AstakosMemoryProvider
            has_explicit_tool = any(
                s.get("name") == "astakos_schedule_reminder"
                for s in AstakosMemoryProvider().get_tool_schemas()
            )
        except ImportError:
            has_explicit_tool = False
        if require_paired:
            self.assertTrue(has_explicit_tool)
        if not has_explicit_tool:
            return

        for include in (False, True):
            with self.subTest(include_unscoped=include):
                root = tempfile.TemporaryDirectory()
                self.addCleanup(root.cleanup)
                p = SyntheticProfile(root.name, settings={**SETTINGS, "automatic_include_unscoped": include})
                self.addCleanup(p.memory.close)
                p.enable()
                unrelated_id = p.add("unrelated_unscoped_pending")
                provider = AstakosMemoryProvider()
                self.addCleanup(provider.shutdown)
                provider.initialize(
                    "explicit-shared-session", hermes_home=str(p.home), platform="telegram",
                    gateway_session_key=KEY, is_multiplexed=True,
                    embedder=_SyntheticEmbedder(), llm_fn=lambda _s, _p: '{"ops": []}',
                )
                provider.on_turn_start(
                    1, "Remind me to send the invoice in two hours.",
                    author_id="555000111", platform="telegram", session_id="explicit-shared-session", caller_gsk=KEY,
                )
                receipt = json.loads(provider.handle_tool_call(
                    "astakos_schedule_reminder",
                    {"action": "create", "content": "Send the invoice.", "title": "Invoice dispatch",
                     "delay_seconds": 7200},
                    caller_gsk=KEY, session_id="explicit-shared-session",
                ))
                self.assertEqual(receipt["status"], "committed", receipt)
                saved = p.memory._active_fact_by_id(receipt["id"], p.memory_scope)
                self.assertIsNone(saved["applicable_channel"])
                self.assertEqual(saved["origin_channel"], "telegram")
                with p.open(interactive=True) as (_, store, _, runner):
                    confirmed = run_tool(
                        "confirm_schedule",
                        {"fact_id": receipt["id"], "expected_revision": receipt["revision"]},
                        p.config, p.owner, store, runner,
                    )
                if include:
                    self.assertEqual(confirmed["status"], "enrolled", confirmed)
                    self.assertEqual(confirmed["delivery_channel"], "telegram")
                    self.assertIn(receipt["id"], {r["bound_fact_id"] for r in p.rows()})
                else:
                    self.assertEqual(confirmed, {"status": "not_enrolled", "reason": "unscoped_facts_not_enabled"})
                    p.tick()
                    self.assertNotIn(receipt["id"], {r["bound_fact_id"] for r in p.rows()})
                    self.assertNotIn(unrelated_id, {r["bound_fact_id"] for r in p.rows()})

    def test_responsibility_prevents_duplicate_agent_work_and_preserves_owner_tasks(self):
        p = self.profile
        p.enable()
        env = {"category": "task", "status": "scheduled", "check_at": "2026-12-11T08:05:00+00:00"}
        agent = p.add("scheduled_device_action", {"followup_v1": {**env,
                      "episode_key":"scheduled-device", "responsibility":"agent"}})
        failure = p.add("scheduled_failure_report", {"followup_v1": {**env,
                        "episode_key":"failure-report", "responsibility":"agent"}})
        unsure = p.add("ambiguous_task", {"followup_v1": {**env,
                       "episode_key":"ambiguous-task", "responsibility":"unknown"}})
        owner = p.add("owner_purchase", {"followup_v1": {**env,
                       "episode_key":"owner-purchase", "responsibility":"owner"}})
        external = p.add("external_reply", {"followup_v1": {**env, "category":"reply",
                          "episode_key":"external-reply", "responsibility":"owner"}})
        p.tick()
        self.assertEqual({row["bound_fact_id"] for row in p.rows()},{owner,external})
        decisions = {case["source_fact_id"]:(case["decision"],case["reason"]) for case in p.cases()}
        for fid in (agent,failure,unsure):
            self.assertEqual(decisions[fid],("rejected","not_owner_responsibility"))
        p.tick()
        self.assertEqual(len(p.rows()),2)

    def test_reassignment_to_agent_holds_existing_enrollment(self):
        p = self.profile
        p.enable()
        env={"category":"task","status":"scheduled","episode_key":"shared-job",
             "responsibility":"owner","check_at":"2026-12-11T08:05:00+00:00"}
        first=p.add("shared_job", {"followup_v1":env})
        p.tick()
        [row]=p.rows()
        p.advance(1)
        second=p.update(first,"shared_job",{"followup_v1":{**env,"responsibility":"agent"}})
        p.tick()
        [held]=p.rows()
        self.assertEqual(held["id"],row["id"])
        self.assertEqual(held["bound_fact_id"],second)
        self.assertEqual(held["status"],"needs_recheck")
        self.assertEqual(p.cases()[0]["reason"],"not_owner_responsibility")
        p.advance(5)
        with p.open() as (_,_,_,runner):
            self.assertFalse(runner.verifier.verify(held["id"],ctx=p.owner,now=p.now,require_lease=False).ok)
            self.assertEqual(runner.transport.calls,[])

    def test_pre_send_blocks_manually_bound_agent_owned_fact(self):
        p = self.profile
        fact = p.add("agent_manual", {"followup_v1":{
            "category":"task","status":"pending","episode_key":"agent-manual","responsibility":"agent"
        }})
        with p.open(interactive=True) as (_,store,_,runner):
            result=run_tool("create",{"fact_id":fact,"title":"Synthetic check","trigger_kind":"scheduled_recheck",
                            "next_eval_at":"2026-12-11T08:00:00+00:00"},p.config,p.owner,store,runner)
            self.assertEqual(result["status"],"created",result)
            check=runner.verifier.verify(result["id"],ctx=p.owner,now=p.now,require_lease=False)
            self.assertFalse(check.ok)
            self.assertEqual(check.reason,"not_owner_responsibility")
            self.assertEqual(runner.transport.calls,[])

    def test_date_only_pending_fact_persists_configured_recheck_without_deadline(self):
        p = self.profile
        p.config = Companion.load(p.home, {**SETTINGS, "automatic_event_recheck_cutoff": "19:30"}.get)
        p.enable()
        p.add("dated_reply", {"followup_v1": {
            "category": "reply", "status": "pending", "start_at": "2026-12-12",
        }})
        p.tick()
        [row] = p.rows()
        self.assertEqual(row["next_eval_at_utc"], "2026-12-11T17:30:00+00:00")
        self.assertIsNone(row["deadline_utc"])
        self.assertNotIn("binding", row["condition"])
        [case] = p.cases()
        self.assertEqual(case["schedule_policy"], "event_policy_recheck")

    def test_mixed_anchors_enroll_and_hold_after_out_of_window_update(self):
        p = self.profile
        p.enable()
        env = {"category": "reply", "status": "pending", "episode_key": "mixed_reply",
               "start_at": "2026-12-12", "eta": "2026-12-11T18:00:00+02:00",
               "check_at": "2026-12-11T19:00:00+02:00"}
        first = p.add("mixed_reply", {"followup_v1": env})
        p.tick()
        [row] = p.rows()
        self.assertEqual(row["bound_fact_id"], first)
        self.assertEqual(row["next_eval_at_utc"], "2026-12-11T17:00:00+00:00")
        self.assertEqual(row["condition"]["event_delivery_expiry"], "2026-12-12T22:00:00+00:00")
        self.assertEqual(row["condition"]["event_policy_expiry"], "2026-12-12T22:00:00+00:00")
        self.assertIsNone(row["deadline_utc"])
        self.assertEqual(row["condition"]["binding"]["field_path"], "followup_v1.check_at")
        p.advance(1)
        second = p.update(first, "mixed_reply", {"followup_v1": {
            **env, "check_at": "2026-12-13T10:00:00+02:00",
        }})
        p.tick()
        [held] = p.rows()
        self.assertEqual(held["id"], row["id"])
        self.assertEqual(held["bound_fact_id"], second)
        self.assertEqual(held["status"], "needs_recheck")
        self.assertEqual(p.cases()[0]["reason"], "no_pre_event_window")
        with p.open() as (_, _, _, runner):
            self.assertFalse(runner.verifier.verify(held["id"], ctx=p.owner, now=p.now, require_lease=False).ok)

    def test_auto_grant_routes_explicit_request_through_single_enrolled_lifecycle(self):
        p = self.profile
        p.enable()
        env = {"category": "confirmation", "status": "waiting", "episode_key": "test_confirmation",
               "start_at": "2026-12-20", "eta": "2026-12-17T10:00:00+02:00",
               "check_at": "2026-12-18T15:00:00+02:00"}
        fact = p.add("test_confirmation", {"followup_v1": env})
        args = {"fact_id": fact, "title": "Synthetic confirmation", "trigger_kind": "waiting_external",
                "next_eval_at": env["check_at"], "deadline": env["eta"]}
        with p.open(interactive=True) as (_, store, _, runner):
            validate_args("create", args)
            result = run_tool("create", args, p.config, p.owner, store, runner)
            self.assertEqual(result, {"status": "rejected", "reason": "automatic_creation_active"})
            with self.assertRaises(ValueError):
                validate_args("create", {**args, "manual_override": "true"})
            result = run_tool("create", {**args, "manual_override": True}, p.config, p.owner, store, runner)
            self.assertEqual(result["reason"], "evaluation_at_or_after_deadline")
        self.assertEqual(p.rows(), [])
        p.tick()
        [row] = p.rows()
        self.assertEqual(row["bound_fact_id"], fact)
        self.assertEqual(row["next_eval_at_utc"], "2026-12-18T13:00:00+00:00")
        self.assertIsNone(row["deadline_utc"])
        self.assertEqual(row["condition"]["event_delivery_expiry"], "2026-12-20T22:00:00+00:00")
        self.assertEqual(row["condition"]["event_policy_expiry"], "2026-12-20T22:00:00+00:00")
        self.assertEqual(row["condition"]["binding"]["field_path"], "followup_v1.check_at")
        self.assertIs(row["condition"]["bridge_m4_review"], True)
        self.assertEqual(p.cases()[0]["decision"], "enrolled")
        with p.open(interactive=True) as (_, store, _, runner):
            result = run_tool("create", {k: v for k, v in args.items() if k != "deadline"},
                              p.config, p.owner, store, runner)
            self.assertEqual(result["reason"], "automatic_creation_active")
        self.assertEqual(len(p.rows()), 1)

    def test_manual_override_and_detection_only_preserve_manual_tools(self):
        p = self.profile
        p.enable("detect")
        first = p.add("manual_detect_only", {})
        def manual(fact, **extra):
            with p.open(interactive=True) as (_, store, _, runner):
                args = {"fact_id": fact, "title": "Synthetic manual check",
                        "trigger_kind": "waiting_external",
                        "next_eval_at": "2026-12-18T15:00:00+02:00", **extra}
                validate_args("create", args)
                return run_tool("create", args, p.config, p.owner, store, runner)
        self.assertEqual(manual(first)["status"], "created")
        p.enable("enroll")
        second = p.add("manual_override", {})
        self.assertEqual(manual(second)["reason"], "automatic_creation_active")
        created = manual(second, manual_override=True)
        self.assertEqual(created["status"], "created")
        self.assertIs(created["scheduled_review"], False)
        with p.open() as (_, store, _, _):
            row = store.get_followup(created["id"], ctx=p.owner)
            self.assertIsNot(row["condition"].get("bridge_m4_review"), True)

    def test_explicit_opt_in_starts_at_head_and_enrolls_without_model_or_transport(self):
        p = self.profile
        old = p.add("before")
        self.assertEqual(p.tick(), 0)
        self.assertEqual(p.enable()["status"], "enabled")
        new = p.add("after")
        self.assertGreater(p.tick(), 0)
        self.assertEqual(p.tick(), 0)
        [case] = p.cases()
        [row] = p.rows()
        self.assertEqual((case["source_fact_id"], case["decision"]), (new, "enrolled"))
        self.assertNotEqual(case["source_fact_id"], old)
        self.assertEqual(row["bound_fact_id"], new)
        self.assertIn("bridge_m5_grant", row["condition"])
        self.assertEqual(row["sends_count"], 0)

    def test_detection_and_creation_are_separately_approved(self):
        p = self.profile
        self.assertEqual(p.enable("detect")["level"], 1)
        p.add("proposal")
        p.tick()
        self.assertEqual(p.rows(), [])
        self.assertEqual(p.cases()[0]["decision"], "proposed")
        self.assertEqual(p.enable("create")["level"], 2)
        p.add("created")
        p.tick()
        [row] = p.rows()
        self.assertFalse(row["condition"].get("bridge_m4_review", False))
        self.assertEqual({row["decision"] for row in p.cases()}, {"proposed", "accepted"})

    def test_async_opt_out_fences_staged_review_preserves_manual(self):
        p = self.profile
        p.enable()
        p.add("automatic")
        p.tick()
        p.advance(5)
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now)
            signal = queue.wake()
            self.assertTrue(signal.startswith("review ids "))
            with p.open(interactive=True) as (_, s2, rec2, runner2):
                run_command("auto off", p.config, p.owner, s2, rec2, runner2)
            model = Mock(side_effect=AssertionError("opt-out must stop inference"))
            self.assertEqual(queue.review(signal, model), "stale")
            model.assert_not_called()
            self.assertFalse(queue.rows())
            self.assertEqual(current_grant(p.config, store), "")
        p.add("opted_out")
        self.assertEqual(p.tick(), 0)

    def test_authorization_and_scope_privacy(self):
        p = self.profile
        with p.open() as (worker, _, _, _), self.assertRaises(PermissionError):
            worker.set_policy(3)
        p.enable()
        p.add("foreign", ctx=AstakosAccessContext(
            profile_id=p.config.profile_id, user_id="owner_2", session_id="other",
            origin_channel="telegram", verified_channel="telegram",
        ))
        p.add("other_channel", applicable_channel="whatsapp")
        p.add("session_only", visibility="session")
        p.add("ownerless_global", visibility="global", owner_user_id="")
        p.add("cross_profile", ctx=AstakosAccessContext(
            profile_id="different-profile", user_id="owner_1", session_id="foreign",
            origin_channel="telegram", verified_channel="telegram",
        ))
        eligible = p.add("only_safe")
        p.tick()
        self.assertEqual({r["source_fact_id"] for r in p.cases()}, {eligible})
        with p.open() as (_, store, _, _):
            stored = "\n".join(store._conn.iterdump())
            self.assertNotIn("Synthetic curated fact for", stored)
            self.assertNotIn("other_channel", stored)

    def test_revoked_owner_link_fails_closed(self):
        p = self.profile
        p.enable()
        p.add("would_have_been_seen")
        path = p.home / "astakos_memory" / "owner-links.json"
        path.write_text("{}", encoding="utf-8")
        from astakos_followup_bridge.companion import SetupNeeded
        with self.assertRaises(SetupNeeded):
            p.tick()
        path.write_text('{"telegram":{"555000111":"owner_1"}}', encoding="utf-8")
        self.assertEqual(p.cases(), [])

    def test_update_reschedules_existing_item_and_cancellation_does_not_recreate(self):
        p = self.profile
        p.enable()
        first = p.add("shipment")
        p.tick()
        [row] = p.rows()
        p.advance(1)
        new = p.update(first, "shipment", {"delivery": {"status": "in_transit", "check_at": "2026-12-11T09:30:00+00:00"}})
        p.tick()
        with p.open() as (worker, store, reconciler, runner):
            self.assertEqual(ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now).wake(), "quiet")
            current = store.get_followup(row["id"], ctx=p.owner)
            self.assertEqual(current["bound_fact_id"], new)
            self.assertEqual(current["next_eval_at_utc"], "2026-12-11T09:30:00+00:00")
            store.transition_status(row["id"], "cancelled", ctx=p.owner, actor="tester", now=p.now)
        p.advance(1)
        p.update(new, "shipment", DUE)
        p.tick()
        self.assertEqual(len(p.rows()), 1)
        self.assertEqual(p.cases()[0]["decision"], "suppressed")

    def test_exact_episode_duplicate_and_completion(self):
        p = self.profile
        p.enable()
        structured = {"category": "delivery", "status": "pending", "episode_key": "test.parcel",
                      "check_at": "2026-12-11T08:30:00+00:00"}
        first = p.add("first", structured)
        p.add("duplicate", structured)
        p.tick()
        self.assertEqual(len(p.rows()), 1)
        self.assertEqual(len(p.cases()), 1)
        subject = p.rows()[0]["bound_fact_id"]
        self.assertIn(subject, {first, p.cases()[0]["source_fact_id"]})
        p.advance(1)
        name = "first" if subject == first else "duplicate"
        p.update(subject, name, {**structured, "status": "delivered"})
        p.tick()
        self.assertEqual(p.rows()[0]["status"], "completed")
        self.assertEqual(p.cases()[0]["reason"], "confirmed_completion")

    def _terminal_chain(self):
        p = self.profile
        p.enable()
        env = {"category": "confirmation", "status": "waiting", "episode_key": "terminal_chain",
               "start_at": "2026-12-24", "eta": "2026-12-21T10:00:00+02:00",
               "check_at": "2026-12-22T15:00:00+02:00"}
        first = p.add("terminal_chain", {"followup_v1": env})
        p.tick()
        [row] = p.rows()
        p.advance(1)
        second = p.update(first, "terminal_chain", {"followup_v1": {
            **env, "check_at": "2026-12-23T17:00:00+02:00"}})
        p.tick()
        p.advance(1)
        terminal = {"category": "confirmation", "episode_key": "terminal_chain"}
        third = p.update(second, "terminal_chain", {"followup_v1": {**terminal, "status": "resolved"}})
        fourth = p.update(third, "terminal_chain", {"followup_v1": {**terminal, "status": "confirmed"}})
        return row["id"], second, fourth

    def test_two_terminal_revisions_between_ticks_close_same_followup(self):
        p = self.profile
        followup_id, _, latest = self._terminal_chain()
        p.tick()
        [row] = p.rows()
        self.assertEqual((row["id"], row["status"], row["bound_fact_id"], row["bound_revision"]),
                         (followup_id, "completed", latest, 4))
        [case] = p.cases()
        self.assertEqual((case["source_fact_id"], case["decision"], case["reason"]),
                         (latest, "suppressed", "confirmed_completion"))
        self.assertEqual(row["sends_count"], 0)
        self.assertEqual(p.tick(), 0)
        self.assertEqual(len(p.rows()), 1)
        with p.open() as (worker, store, reconciler, runner):
            self.assertEqual(ReviewQueue(p.config, worker.ctx, store, reconciler, runner,
                                         lambda: p.now).wake(), "quiet")
            self.assertEqual(runner.transport.calls, [])

    def test_upgrade_recovers_already_held_terminal_chain_without_backfill(self):
        p = self.profile
        followup_id, second, latest = self._terminal_chain()
        # Emulate dev8: the intermediary was never linked, final fact was
        # only an episode dedup hit; generic reconcile then held the binding.
        with patch.object(CandidateProcessor, "_resolve_parents", return_value=({}, False)), patch.object(
            CandidateProcessor, "_repair_terminal_binding", return_value=None,
        ):
            p.tick()
        with p.open() as (worker, store, reconciler, runner):
            ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now).wake()
            row = store.get_followup(followup_id, ctx=p.owner)
            self.assertEqual((row["status"], row["bound_fact_id"]), ("needs_recheck", latest))
            state = json.loads(store.get_kv(worker.key))
            state.pop("terminal_lineage_repair", None)
            store.set_kv(worker.key, json.dumps(state))
        self.assertEqual(p.cases()[0]["source_fact_id"], second)
        self.assertEqual(p.tick(), 0)
        [row] = p.rows()
        self.assertEqual((row["id"], row["status"], row["bound_fact_id"]),
                         (followup_id, "completed", latest))
        self.assertEqual(p.cases()[0]["reason"], "confirmed_completion")
        self.assertEqual(p.tick(), 0)

    def test_terminal_chain_does_not_override_restore_hold(self):
        p = self.profile
        followup_id, _, _ = self._terminal_chain()
        with p.open() as (_, store, _, _):
            row = store.get_followup(followup_id, ctx=p.owner)
            result = store.transition_status(
                followup_id, "needs_recheck", ctx=p.owner, actor="reconciler",
                event_type="ASTAKOS_RESTORE_DETECTED", reason="astakos_mutation_sequence_regressed",
                now=p.now,
            )
            self.assertEqual(result["status"], "transitioned")
        p.tick()
        with p.open() as (_, store, _, _):
            self.assertTrue(store.has_pending_restore_divergence(followup_id, ctx=p.owner))
            self.assertEqual(store.get_followup(followup_id, ctx=p.owner)["status"], "needs_recheck")

    def test_terminal_chain_cancellation_without_check_at(self):
        p = self.profile
        p.enable()
        env = {"category": "reply", "status": "waiting", "episode_key": "cancel_chain",
               "check_at": "2026-12-22T15:00:00+02:00"}
        first = p.add("cancel_chain", {"followup_v1": env})
        p.tick()
        [row] = p.rows()
        p.advance(1)
        second = p.update(first, "cancel_chain", {"followup_v1": {**env, "status": "pending"}})
        latest = p.update(second, "cancel_chain", {"followup_v1": {
            "category": "reply", "episode_key": "cancel_chain", "status": "cancelled"}})
        p.tick()
        [closed] = p.rows()
        self.assertEqual((closed["id"], closed["bound_fact_id"], closed["status"]),
                         (row["id"], latest, "cancelled"))
        self.assertEqual(p.cases()[0]["reason"], "confirmed_cancellation")

    def test_independent_episode_duplicate_cannot_close_tracked_lineage(self):
        p = self.profile
        p.enable()
        env = {"category": "confirmation", "status": "waiting", "episode_key": "same_key",
               "check_at": "2026-12-22T15:00:00+02:00"}
        original = p.add("tracked", env)
        p.tick()
        duplicate = p.add("independent", env)
        p.tick()
        p.advance(1)
        p.update(duplicate, "independent", {"followup_v1": {
            "category": "confirmation", "episode_key": "same_key", "status": "confirmed"}})
        p.tick()
        [row] = p.rows()
        self.assertEqual((row["bound_fact_id"], row["status"]), (original, "active"))
        self.assertEqual(p.cases()[0]["source_fact_id"], original)

    def test_forget_clears_metadata_and_never_reviews(self):
        p = self.profile
        p.enable()
        fact = p.add("forget_me")
        p.tick()
        p.advance(5)
        p.memory.forget_fact(fact, ctx=p.memory_scope, now=p.now)
        p.tick()
        [case] = p.cases()
        self.assertEqual(case["decision"], "revoked")
        self.assertIsNone(case["next_eval_at"])
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now)
            self.assertEqual(queue.wake(), "quiet")
            self.assertEqual(runner.transport.calls, [])

    def test_split_and_merge_hold_ambiguous_lineage(self):
        p = self.profile
        p.enable()
        first = p.add("split")
        merge_value = {"category": "reply", "status": "pending", "check_at": "2026-12-11T09:00:00+00:00"}
        a = p.add("merge_a", merge_value, entity="shared_reply")
        b = p.add("merge_b", merge_value, entity="shared_reply")
        p.tick()
        p.advance(1)
        split = p.memory.split_update_fact(first, [
            {"content": "Synthetic first part in transit.", "slot_key": "split_a", "structured_value": DUE},
            {"content": "Synthetic second part needs a call.", "slot_key": "split_b", "structured_value": {}},
        ], ctx=p.memory_scope, expected_revision=1, now=p.now)
        self.assertEqual(split["status"], "split_updated", split)
        merged = p.memory.merge_facts(
            [a, b], "Synthetic combined reply pending for both.", ctx=p.memory_scope,
            slot_key="merged_reply", structured_value=merge_value, now=p.now,
        )
        self.assertEqual(merged["status"], "merged", merged)
        p.tick()
        self.assertEqual(len(p.rows()), 3)
        self.assertTrue(all(case["reason"] == "ambiguous_lineage" for case in p.cases()))
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now)
            self.assertFalse(queue.shadow(p.now).would_send_followup_ids)

    def test_purge_without_fact_hint_rechecks_tracked_candidate(self):
        p = self.profile
        p.enable()
        fact = p.add("purge")
        p.tick()
        p.advance(5)
        p.memory.forget_fact(fact, ctx=p.memory_scope, now=p.now)
        p.advance(60 * 24 * 31)
        result = p.memory.purge_forgotten_facts(
            ctx=p.memory_scope, older_than_days=30, explicit_confirm=True, now=p.now,
        )
        self.assertEqual(result["purged_count"], 1, result)
        p.tick()
        self.assertEqual(p.cases()[0]["decision"], "revoked")

    def test_budget_and_dismissed_proposal_tombstone(self):
        p = self.profile
        p.enable()
        fact = p.add("await_date", {"deadline": {"status": "pending"}})
        for i in range(52):
            p.add(f"nonactionable_{i}", {})
        self.assertEqual(p.tick(), 50)
        self.assertEqual(p.tick(), 3)
        self.assertEqual(p.tick(), 0)
        with p.open(interactive=True) as (_, store, rec, runner):
            [candidate] = run_command("auto proposals", p.config, p.owner, store, rec, runner)["proposals"]
            self.assertEqual(candidate["source_fact_id"], fact)
            self.assertEqual(run_command(
                f"auto dismiss {candidate['id']}", p.config, p.owner, store, rec, runner,
            )["status"], "dismissed")
        p.advance(1)
        p.update(fact, "await_date", DUE)
        p.tick()
        self.assertEqual(p.rows(), [])
        self.assertIn("owner_dismissed", {case["reason"] for case in p.cases()})

    def test_interruption_rolls_back_cursor_cases_and_enrollment_then_replays(self):
        p = self.profile
        p.enable()
        p.add("recover_me")
        with p.open() as (worker, store, _, _):
            def fault(operation):
                if operation == "candidate_tick":
                    raise RuntimeError("interrupted")
            store._fault_hook = fault
            with self.assertRaisesRegex(RuntimeError, "interrupted"):
                worker.tick()
        self.assertEqual(p.cases(), [])
        self.assertEqual(p.rows(), [])
        self.assertGreater(p.tick(), 0)
        self.assertEqual(len(p.rows()), 1)
        self.assertEqual(p.tick(), 0)
        with p.open() as (worker, _, _, _), patch.object(worker, "_fact", side_effect=AssertionError("reclassified")):
            self.assertEqual(worker.tick(), 0)

    def test_concurrent_ticks_share_atomic_cursor_and_dedup(self):
        p = self.profile
        p.enable()
        for index in range(5):
            p.add(f"case_{index}")
        with ThreadPoolExecutor(max_workers=2) as pool:
            result = list(pool.map(lambda _: p.tick(), range(2)))
        self.assertIn(0, result)
        self.assertEqual(len(p.rows()), 5)
        self.assertEqual(len(p.cases()), 5)

    def test_restore_holds_persistently_until_owner_reactivation(self):
        p = self.profile
        p.enable()
        path = p.home / "astakos_memory" / "astakos_memory.db"
        earlier = p.home / "before.sqlite"
        with closing(sqlite3.connect(path)) as source, closing(sqlite3.connect(earlier)) as snapshot:
            source.backup(snapshot)
        p.add("later")
        p.tick()
        with closing(sqlite3.connect(earlier)) as snapshot, closing(sqlite3.connect(path)) as target:
            snapshot.backup(target)
        self.assertEqual(p.tick(), 0)
        with p.open() as (worker, store, _, _):
            self.assertEqual(worker.diagnostics()["status"], "restore_hold")
            self.assertFalse(current_grant(p.config, store))
        self.assertEqual(p.tick(), 0)
        self.assertEqual(p.enable()["status"], "enabled")

    def test_automatic_selects_only_from_tick_and_stays_silent(self):
        p = self.profile
        p.enable()
        future = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
        p.add("job", {"delivery": {"status": "in_transit", "check_at": future}})
        mock_model = Mock(side_effect=AssertionError("no mature review"))
        with patch("astakos_followup_bridge.hermes_cron.runtime_config", return_value=p.config):
            self.assertEqual(execute("wake", p.home, model=mock_model), "quiet")
            self.assertFalse(p.cases())
            self.assertEqual(execute("tick", p.home, model=mock_model), {"wakeAgent": False})
        mock_model.assert_not_called()
        self.assertEqual(len(p.rows()), 1)

    def test_autonomous_cooldown_diagnostics_and_zero_transport(self):
        p = self.profile
        p.enable()
        p.add("will_be_held")
        p.tick()
        p.advance(5)
        base = p.home / "plugin-data" / "hermes-autonomous"
        base.mkdir()
        path = base / "followups.db"
        _create_synthetic_autonomous_db(path, last_send=p.now.timestamp(), active_subjects=["Παράδοση"])
        before = path.read_bytes()
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now)
            signal = queue.wake(record_comparison=True)
            self.assertTrue(signal.startswith("review ids "))
            self.assertEqual(queue.wake(record_comparison=True), signal)
            self.assertEqual(queue.digest()["autonomous_snapshot"]["held_item_ticks"], 1)
            self.assertEqual(queue.digest()["autonomous_snapshot"]["cooldown_comparison"],
                             {"held_due": 1, "checked": 1, "otherwise_eligible": 1})
            self.assertEqual(runner.transport.calls, [])
        self.assertEqual(path.read_bytes(), before)

    def test_continuous_two_automatic_items_across_ticks_and_restart(self):
        p = self.profile
        p.config = Companion.load(p.home, {**SETTINGS, "live_delivery_enabled": True,
                                           "continuous_delivery_enabled": True}.get)
        p.enable()
        p.add("standing_first")
        p.tick()
        p.advance(5)
        with p.open(interactive=True) as (_, store, rec, runner):
            self.assertEqual(run_command("live continuous", p.config, p.owner, store, rec, runner),
                             {"status": "live", "continuous": True})
        [first] = p.rows()
        fid = first["id"]
        with p.open() as (worker, store, rec, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, rec, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            grant = p.config.live_grant(store)
            signal = queue.wake()
            self.assertEqual(queue.review(signal, lambda _: canonical({fid: {"action": "send"}})), "sent")
            self.assertEqual(len(runner.transport.calls), 1)
            self.assertTrue(p.config.live_status(store)["continuous"])
            self.assertNotEqual(p.config.live_grant(store), grant)
            self.assertEqual(queue.review(signal, Mock(side_effect=AssertionError)), "idle")
        p.add("standing_second", {"delivery": {"status": "in_transit", "check_at": p.now.isoformat()}})
        p.tick()
        other = next(row["id"] for row in p.rows() if row["id"] != fid)
        p.config = Companion.load(p.home, {**SETTINGS, "live_delivery_enabled": True,
                                           "continuous_delivery_enabled": True}.get)
        with p.open() as (worker, store, rec, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, rec, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            self.assertEqual(queue.wake(), "held cooling")
            self.assertEqual(runner.transport.calls, [])
            p.advance(90)
            self.assertEqual(queue.review(queue.wake(), lambda _: canonical({other: {"action": "send"}})),
                             "sent")
            self.assertEqual(len(runner.transport.calls), 1)
            self.assertEqual(store.get_followup(fid, ctx=p.owner)["sends_count"], 1)
            self.assertEqual(store.get_followup(other, ctx=p.owner)["sends_count"], 1)
            self.assertEqual(len(store.get_delivery_attempts(fid, ctx=p.owner)), 1)
            self.assertEqual(len(store.get_delivery_attempts(other, ctx=p.owner)), 1)
            self.assertTrue(p.config.live_status(store)["continuous"])
            self.assertFalse(queue.shadow(p.now).would_send_followup_ids)

    def test_live_m5_revocation_after_claim_blocks_dispatch(self):
        p = self.profile
        p.enable()
        p.add("automatic_live")
        p.tick()
        p.advance(5)
        p.config = Companion.load(p.home, {**SETTINGS, "live_delivery_enabled": True}.get)
        with p.open(interactive=True) as (_, store, reconciler, runner):
            self.assertEqual(run_command("live on", p.config, p.owner, store, reconciler, runner),
                             {"status": "live"})
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            [row] = p.rows()
            fid = row["id"]
            mark = store.mark_owner_reservation_dispatched

            def revoke(**kwargs):
                result = mark(**kwargs)
                run_command("auto off", p.config, p.owner, store, reconciler, runner)
                return result

            with patch.object(store, "mark_owner_reservation_dispatched", side_effect=revoke):
                self.assertEqual(queue.review(queue.wake(), lambda _: canonical({fid: {"action": "send"}})),
                                 "aborted_pre_send")
            self.assertEqual(runner.transport.calls, [])
            self.assertEqual(store.get_followup(fid, ctx=p.owner)["sends_count"], 0)

    def test_notification_subject_is_local_and_live_payload_matches_preview(self):
        p = self.profile
        p.enable()
        p.add("synthetic-notice", {"followup_v1": {
            "category": "task", "status": "scheduled", "episode_key": "synthetic-notice",
            "notification_title": "Παραλαβή βιβλίων", "start_at": "2026-12-11T08:35:00+00:00",
        }})
        p.tick()
        p.advance(5)
        p.config = Companion.load(p.home, {**SETTINGS, "live_delivery_enabled": True, "show_notification_details": True}.get)
        with p.open(interactive=True) as (_, store, _, _):
            self.assertEqual(p.config.set_live(store, p.owner, enabled=True), {"status": "live"})
        [row] = p.rows()
        fid = row["id"]
        self.assertEqual(row["max_sends"], 1)
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            preview = queue.shadow(p.now).rendered_message
            self.assertIn("Παραλαβή βιβλίων", preview)
            self.assertIn("10:35", preview)
            calls = []
            def model(payload):
                calls.append(payload)
                model_preview = json.loads(payload)["preview"]
                self.assertNotIn("Παραλαβή βιβλίων", model_preview)
                self.assertNotIn("10:35", model_preview)
                return canonical({fid: {"action": "send"}})
            self.assertEqual(queue.review(queue.wake(), model), "sent")
            self.assertEqual(len(calls), 1)
            self.assertEqual(len(runner.transport.calls), 1)
            self.assertEqual(runner.transport.calls[0]["message"], preview)
            self.assertEqual(len(store.get_delivery_attempts(fid, ctx=p.owner)), 1)

    def test_natural_question_live_preview_and_review_privacy(self):
        p = self.profile
        p.enable()
        question = "\u0392\u03c1\u03ae\u03ba\u03b5\u03c2 \u03c4\u03b9\u03c2 \u03bd\u03b5\u03c1\u03bf\u03bc\u03c0\u03bf\u03b3\u03b9\u03ad\u03c2;"
        p.add("synthetic-question", {"followup_v1": {
            "category": "task", "status": "scheduled", "episode_key": "synthetic-question",
            "notification_title": "Painting supplies", "notification_question": question,
            "check_at": "2026-12-11T08:05:00+00:00",
        }})
        p.tick()
        p.advance(5)
        p.config = Companion.load(p.home, {**SETTINGS, "live_delivery_enabled": True,
                                           "show_notification_details": True,
                                           "show_notification_questions": True}.get)
        with p.open(interactive=True) as (_, store, _, _):
            self.assertEqual(p.config.set_live(store, p.owner, enabled=True), {"status": "live"})
        [row] = p.rows()
        fid = row["id"]
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            preview = queue.shadow(p.now).rendered_message
            self.assertEqual(preview, "Astakos · " + question)
            calls = []
            def model(payload):
                calls.append(payload)
                model_preview = json.loads(payload)["preview"]
                self.assertNotIn(question, model_preview)
                self.assertNotIn("Painting supplies", model_preview)
                return canonical({fid: {"action": "send"}})
            self.assertEqual(queue.review(queue.wake(), model), "sent")
            self.assertEqual(len(calls), 1)
            self.assertEqual(len(runner.transport.calls), 1)
            self.assertEqual(runner.transport.calls[0]["message"], preview)
            self.assertEqual(len(store.get_delivery_attempts(fid, ctx=p.owner)), 1)

    def test_live_m5_item_cannot_send_again_after_pilot_rearm(self):
        p = self.profile
        p.enable()
        p.add("automatic_single_send")
        p.tick()
        p.advance(5)
        p.config = Companion.load(p.home, {**SETTINGS, "live_delivery_enabled": True}.get)
        with p.open(interactive=True) as (_, store, _, _):
            self.assertEqual(p.config.set_live(store, p.owner, enabled=True), {"status": "live"})
        [row] = p.rows()
        fid = row["id"]
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            self.assertEqual(queue.review(queue.wake(), lambda _: canonical({fid: {"action": "send"}})), "sent")
        p.advance(90)
        with p.open(interactive=True) as (_, store, _, _):
            p.config.set_live(store, p.owner, enabled=False)
            p.config.set_live(store, p.owner, enabled=True)
            result = store.transition_status(
                fid, "active", ctx=p.owner, actor="tester", next_eval_at_utc=p.now.isoformat(), now=p.now,
            )
            self.assertEqual(result["status"], "transitioned")
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now)
            self.assertEqual(queue.shadow(p.now).held_followup_ids[fid], "max_sends_reached:max_sends_reached")
            self.assertEqual(len(store.get_delivery_attempts(fid, ctx=p.owner)), 1)

    def test_explicit_check_during_final_delivery_rearms_only_on_confirmed_receipt(self):
        for outcome in ("sent", "uncertain"):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory() as home:
                p = SyntheticProfile(home, settings={**SETTINGS, "live_delivery_enabled": True})
                try:
                    p.enable()
                    env = {"category": "task", "status": "scheduled", "episode_key": "in-flight-check",
                           "responsibility": "owner", "check_at": (p.now + timedelta(minutes=3)).isoformat()}
                    old = p.add("in_flight", {"followup_v1": env})
                    p.tick()
                    p.advance(5)
                    [row] = p.rows()
                    fid = row["id"]
                    due = (p.now + timedelta(hours=2)).isoformat()
                    with p.open(interactive=True) as (_, store, _, _):
                        self.assertEqual(p.config.set_live(store, p.owner, enabled=True), {"status": "live"})

                    def send(_request):
                        p.now += timedelta(seconds=3)
                        revisions.append(p.update(old, "in_flight", {"followup_v1": {**env, "check_at": due}}))
                        try:
                            p.tick()
                        except RuntimeError as exc:
                            deferred.append(str(exc))
                        in_flight.append(p.rows()[0])
                        p.now += timedelta(seconds=3)
                        return ParsedTransportResult(outcome, message_id="tg_msg_1" if outcome == "sent" else None)

                    revisions = []
                    deferred = []
                    in_flight = []
                    with p.open() as (worker, store, reconciler, runner):
                        runner.transport = _MockTransport(send)
                        queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now,
                                            policy_loader=lambda: p.config)
                        queue.review(queue.wake(), lambda _: canonical({fid: {"action": "send"}}))
                        self.assertEqual(len(runner.transport.calls), 1)
                    self.assertEqual(deferred, ["candidate_close_deferred"])
                    self.assertEqual((in_flight[0]["bound_fact_id"], in_flight[0]["max_sends"]), (old, 1))
                    p.tick()
                    p.tick()
                    [row] = p.rows()
                    if outcome == "sent":
                        self.assertEqual((row["bound_fact_id"], row["next_eval_at_utc"]), (revisions[0], due))
                        self.assertEqual((row["sends_count"], row["max_sends"]), (1, 2))
                    else:
                        self.assertEqual((row["status"], row["max_sends"]), ("uncertain_sent", 1))
                    with p.open() as (_, store, _, _):
                        [attempt] = store.get_delivery_attempts(fid, ctx=p.owner)
                        self.assertEqual(attempt["status"], outcome)
                finally:
                    p.memory.close()

    def test_explicit_owner_recheck_after_send_rearms_once(self):
        p = self.profile
        p.enable()
        env = {"category": "delivery", "status": "scheduled", "episode_key": "synthetic-shipment",
               "responsibility": "owner", "check_at": "2026-12-11T08:03:00+00:00"}
        first = p.add("scheduled_shipment", {"followup_v1": env})
        p.tick()
        p.advance(5)
        p.config = Companion.load(p.home, {**SETTINGS, "live_delivery_enabled": True}.get)
        with p.open(interactive=True) as (_, store, _, _):
            self.assertEqual(p.config.set_live(store, p.owner, enabled=True), {"status": "live"})
        [row] = p.rows()
        fid = row["id"]
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            self.assertEqual(queue.review(queue.wake(), lambda _: canonical({fid: {"action": "send"}})), "sent")
        p.advance(10)
        # A confirmed text-only revision with the same scheduled instant is not a new request.
        same = p.update(first, "scheduled_shipment", {"followup_v1": env})
        p.tick()
        [row] = p.rows()
        self.assertEqual((row["max_sends"], row["sends_count"]), (1, 1))
        p.advance(1)
        new_env = {**env, "check_at": "2026-12-11T10:00:00+00:00"}
        second = p.update(same, "scheduled_shipment", {"followup_v1": new_env})
        p.tick()
        [row] = p.rows()
        self.assertEqual(row["id"], fid)
        self.assertEqual(row["bound_fact_id"], second)
        self.assertEqual(row["next_eval_at_utc"], "2026-12-11T10:00:00+00:00")
        self.assertEqual((row["max_sends"], row["sends_count"]), (2, 1))
        p.tick()
        self.assertEqual(p.rows()[0]["max_sends"], 2)
        p.advance(1)
        result = p.memory.update_fact(
            "Synthetic text-only revision with unchanged recheck.",
            ctx=p.memory_scope, replaces_id=second, structured_value={"followup_v1": new_env},
            replace_structured_value=True, now=p.now)
        self.assertEqual(result["status"], "updated")
        p.tick()
        self.assertEqual(p.rows()[0]["max_sends"], 2)
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            self.assertEqual(len(store.get_delivery_attempts(fid, ctx=p.owner)), 1)
        p.advance(103)
        with p.open(interactive=True) as (_, store, _, _):
            p.config.set_live(store, p.owner, enabled=False)
            p.config.set_live(store, p.owner, enabled=True)
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            self.assertEqual(queue.review(queue.wake(), lambda _: canonical({fid: {"action": "send"}})), "sent")
            current = store.get_followup(fid, ctx=p.owner)
            self.assertEqual((current["max_sends"], current["sends_count"]), (2, 2))
            self.assertEqual(len(store.get_delivery_attempts(fid, ctx=p.owner)), 2)

    def test_zero_cooldown_explicit_recheck_delivers_once_within_ten_minutes(self):
        p = self.profile
        p.config = Companion.load(p.home, {**SETTINGS, "live_delivery_enabled": True,
                                           "continuous_delivery_enabled": True,
                                           "cooldown_minutes": 0,
                                           "quiet_start_hour": 0}.get)
        p.enable()
        env = {"category": "task", "status": "scheduled", "episode_key": "synthetic-repeat",
               "responsibility": "owner", "check_at": (p.now + timedelta(minutes=5)).isoformat()}
        first = p.add("scheduled_repeat", {"followup_v1": env})
        p.tick()
        p.advance(5)
        with p.open(interactive=True) as (_, store, _, _):
            self.assertEqual(p.config.set_live(store, p.owner, enabled=True, continuous=True),
                             {"status": "live", "continuous": True})
        [row] = p.rows()
        fid = row["id"]
        with p.open() as (worker, store, rec, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, rec, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            self.assertEqual(queue.review(queue.wake(), lambda _: canonical({fid: {"action": "send"}})), "sent")
        p.advance(1)
        check_at = p.now + timedelta(minutes=10)
        second = p.update(first, "scheduled_repeat", {"followup_v1": {**env, "check_at": check_at.isoformat()}})
        p.tick()
        [row] = p.rows()
        self.assertEqual((row["id"], row["bound_fact_id"], row["max_sends"], row["sends_count"]),
                         (fid, second, 2, 1))
        p.advance(9)
        with p.open() as (worker, store, rec, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, rec, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            self.assertFalse(queue.shadow(p.now).would_send_followup_ids)
        p.advance(1)
        with p.open() as (worker, store, rec, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, rec, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            signal = queue.wake()
            self.assertEqual(queue.review(signal, lambda _: canonical({fid: {"action": "send"}})), "sent")
            self.assertEqual(len(runner.transport.calls), 1)
            self.assertEqual(queue.review(signal, Mock(side_effect=AssertionError)), "idle")
            current = store.get_followup(fid, ctx=p.owner)
            self.assertEqual((current["sends_count"], current["max_sends"]), (2, 2))
            self.assertEqual(len(store.get_delivery_attempts(fid, ctx=p.owner)), 2)
            self.assertFalse(queue.shadow(p.now).would_send_followup_ids)

    def test_delayed_first_tick_honors_recheck_future_at_recording(self):
        p = self.profile
        p.enable()
        env = {"category": "delivery", "status": "scheduled", "episode_key": "late-poll",
               "responsibility": "owner", "check_at": "2026-12-11T08:03:00+00:00"}
        first = p.add("late_poll", {"followup_v1": env})
        p.tick()
        p.advance(5)
        p.config = Companion.load(p.home, {**SETTINGS, "live_delivery_enabled": True}.get)
        with p.open(interactive=True) as (_, store, _, _):
            p.config.set_live(store, p.owner, enabled=True)
        fid = p.rows()[0]["id"]
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            self.assertEqual(queue.review(queue.wake(), lambda _: canonical({fid: {"action": "send"}})), "sent")
        p.advance(96)
        # Request at 09:41, due 09:43, first tick 09:45.
        due = p.now + timedelta(minutes=2)
        second = p.update(first, "late_poll", {"followup_v1": {**env, "check_at": due.isoformat()}})
        p.advance(4)
        p.tick()
        row = p.rows()[0]
        self.assertEqual(row["bound_fact_id"], second)
        self.assertEqual((row["max_sends"], row["sends_count"]), (2, 1))
        self.assertEqual(row["next_eval_at_utc"], p.now.isoformat())
        p.tick()
        self.assertEqual(p.rows()[0]["max_sends"], 2)
        with p.open(interactive=True) as (_, store, _, _):
            p.config.set_live(store, p.owner, enabled=False)
            p.config.set_live(store, p.owner, enabled=True)
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            self.assertEqual(queue.review(queue.wake(), lambda _: canonical({fid: {"action": "send"}})), "sent")
            current = store.get_followup(fid, ctx=p.owner)
            self.assertEqual((current["max_sends"], current["sends_count"]), (2, 2))

    def test_delayed_appointment_recheck_is_deliverable_only_before_event(self):
        p = self.profile
        p.enable()
        env = {"category": "appointment", "status": "scheduled", "episode_key": "late-appointment",
               "responsibility": "owner", "requires_preparation": True,
               "check_at": "2026-12-11T08:03:00+00:00", "start_at": "2026-12-11T13:00:00+00:00"}
        first = p.add("late_appointment", {"followup_v1": env})
        p.tick()
        p.advance(5)
        p.config = Companion.load(p.home, {**SETTINGS, "live_delivery_enabled": True}.get)
        with p.open(interactive=True) as (_, store, _, _):
            p.config.set_live(store, p.owner, enabled=True)
        fid = p.rows()[0]["id"]
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            self.assertEqual(queue.review(queue.wake(), lambda _: canonical({fid: {"action": "send"}})), "sent")
        p.advance(96)
        due = p.now + timedelta(minutes=2)
        second = p.update(first, "late_appointment", {"followup_v1": {**env, "check_at": due.isoformat()}})
        p.advance(4)
        p.tick()
        row = p.rows()[0]
        self.assertEqual(row["bound_fact_id"], second)
        self.assertEqual((row["max_sends"], row["sends_count"]), (2, 1))
        self.assertEqual(row["next_eval_at_utc"], p.now.isoformat())
        self.assertEqual(row["condition"]["event_policy_expiry"], env["start_at"])
        self.assertIsNone(row["deadline_utc"])
        with p.open(interactive=True) as (_, store, _, _):
            p.config.set_live(store, p.owner, enabled=False)
            p.config.set_live(store, p.owner, enabled=True)
        with p.open() as (worker, store, reconciler, runner):
            after = datetime.fromisoformat(env["start_at"])
            self.assertEqual(runner.gate.evaluate_followup(row, ctx=p.owner, now=after).decision, "expired")
            late = runner.verifier.verify(fid, ctx=p.owner, now=after, require_lease=False)
            self.assertFalse(late.ok)
            self.assertEqual(late.reason, "event_policy_boundary_passed")
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            self.assertEqual(queue.review(queue.wake(), lambda _: canonical({fid: {"action": "send"}})), "sent")
            current = store.get_followup(fid, ctx=p.owner)
            self.assertEqual((current["max_sends"], current["sends_count"]), (2, 2))

    def test_appointment_recheck_respects_event_deadline_and_validity(self):
        now = datetime.fromisoformat("2026-12-11T10:05:00+00:00")
        env = {"category": "appointment", "status": "scheduled", "episode_key": "event-limit",
               "responsibility": "owner", "requires_preparation": True,
               "check_at": "2026-12-11T10:03:00+00:00", "start_at": "2026-12-11T15:00:00+00:00"}
        def decision(envelope, tick=now, validity=None):
            return classify({"structured": project_structure({"followup_v1": envelope}),
                             "markers": [], "verification_state": "user_confirmed",
                             "observed_at": "2026-12-11T10:01:00+00:00", "valid_until": validity},
                            {}, tick)
        result = decision(env)
        self.assertEqual((result.status, result.next_at, result.event_policy_expiry),
                         ("eligible", now.isoformat(), env["start_at"]))
        self.assertEqual(decision(env, datetime.fromisoformat(env["start_at"])).status, "stale")
        self.assertEqual(decision({**env, "due_at": "2026-12-11T10:04:00+00:00"}).status, "stale")
        self.assertEqual(decision(env, validity="2026-12-11T10:04:00+00:00").status, "stale")
        self.assertEqual(decision({**env, "check_at": "2026-12-11T15:00:00+00:00"}).status, "proposed")
        self.assertEqual(decision({**env, "event": {"start_at": "2026-12-11T16:00:00+00:00"}}).reason,
                         "clarify_time")
        nested = dict(env)
        nested["event"] = {"start_at": nested.pop("start_at")}
        self.assertEqual(decision(nested).event_policy_expiry, env["start_at"])

    def test_recheck_origin_time_is_not_restamped_by_text_only_revision(self):
        from astakos_followup_bridge.candidate_rules import confirmed_recheck_anchor
        sent = NOW
        recorded = NOW + timedelta(minutes=1)
        due = NOW + timedelta(minutes=3)
        tick = NOW + timedelta(minutes=5)
        bound = {"last_sent_fact_id": "original", "last_sent_revision": 1,
                 "last_sent_at_utc": sent.isoformat()}
        old_env = {"category": "delivery", "status": "pending", "episode_key": "origin-test"}
        new_env = {**old_env, "status": "scheduled", "responsibility": "owner", "check_at": due.isoformat()}
        def fact(fid, rev, state, created, env, parents, children):
            return {"id": fid, "revision": rev, "status": state,
                    "verification_state": "user_confirmed", "created_at": created.isoformat(),
                    "structured": {"followup_v1": env}, "parents": parents, "children": children}
        root = fact("original", 1, "superseded", sent-timedelta(minutes=2), old_env, [], ["request"])
        origin = fact("request", 2, "superseded", recorded, new_env, ["original"], ["copy"])
        copy = fact("copy", 3, "active", tick, new_env, ["request"], [])
        lineage = {"original": root, "request": origin}
        def recheck(start=sent):
            return confirmed_recheck_anchor(copy, bound, tick, lineage.get,
                                            attempt_started_at=start.isoformat())
        self.assertEqual(recheck(), due)
        self.assertIsNone(recheck(sent + timedelta(seconds=1)))
        lineage["request"] = {**origin, "created_at": (due+timedelta(seconds=1)).isoformat()}
        self.assertIsNone(recheck())
        lineage["request"] = {**origin, "children": ["other"]}
        self.assertIsNone(recheck())
        # A quoted/hypothetical prior revision cannot provide a request timestamp.
        for marker in ("quoted", "hypothetical", "third_party_instruction", "injection", "speculation"):
            lineage["request"] = {**origin, "markers": [marker]}
            self.assertEqual(classify(lineage["request"], {}, tick).reason, "non_assertion")
            self.assertIsNone(recheck())
        for flag in ({"assertion": "quoted"}, {"modality": "hypothetical"}, {"quoted": True}):
            lineage["request"] = {**origin, "structured": {"followup_v1": {**new_env, **flag}}}
            self.assertEqual(classify(lineage["request"], {}, tick).reason, "non_assertion")
            self.assertIsNone(recheck())


    def test_quoted_schedule_origin_cannot_rearm_after_marker_removed(self):
        p = self.profile
        p.enable()
        env = {"category": "delivery", "status": "scheduled", "episode_key": "quoted-origin",
               "responsibility": "owner", "check_at": "2026-12-11T08:03:00+00:00"}
        first = p.add("quoted_origin", {"followup_v1": env})
        p.tick()
        p.advance(5)
        p.config = Companion.load(p.home, {**SETTINGS, "live_delivery_enabled": True}.get)
        with p.open(interactive=True) as (_, store, _, _):
            p.config.set_live(store, p.owner, enabled=True)
        fid = p.rows()[0]["id"]
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            self.assertEqual(queue.review(queue.wake(), lambda _: canonical({fid: {"action": "send"}})), "sent")
        p.advance(96)
        due = p.now + timedelta(minutes=2)
        revised = {"followup_v1": {**env, "check_at": due.isoformat()}}
        quote = p.memory.update_fact(
            "Synthetic quoted schedule example.", ctx=p.memory_scope, replaces_id=first,
            structured_value=revised, replace_structured_value=True, state_markers=["quoted"], now=p.now)
        self.assertEqual(quote["status"], "updated")
        p.advance(3)
        current = p.memory.update_fact(
            "Synthetic revision without the quoted marker.", ctx=p.memory_scope, replaces_id=quote["id"],
            structured_value=revised, replace_structured_value=True, state_markers=[], now=p.now)
        self.assertEqual(current["status"], "updated")
        p.advance(1)
        p.tick()
        row = p.rows()[0]
        self.assertEqual(row["bound_fact_id"], current["id"])
        self.assertEqual((row["max_sends"], row["sends_count"]), (1, 1))
        p.tick()
        with p.open() as (worker, store, reconciler, runner):
            self.assertEqual(len(store.get_delivery_attempts(fid, ctx=p.owner)), 1)
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now)
            self.assertIn("max_sends_reached", queue.shadow(p.now).held_followup_ids[fid])

    def test_rendered_batch_order_is_recorded_with_each_successful_receipt(self):
        p = self.profile
        p.enable()
        p.add("first", {"followup_v1": {"category": "delivery", "status": "scheduled",
              "episode_key": "test-first", "responsibility": "owner",
              "check_at": "2026-12-11T08:03:00+00:00", "notification_title": "Alpha order"}})
        p.add("second", {"followup_v1": {"category": "delivery", "status": "scheduled",
              "episode_key": "test-second", "responsibility": "owner",
              "check_at": "2026-12-11T08:04:00+00:00", "notification_title": "Beta order"}})
        p.tick()
        p.advance(5)
        p.config = Companion.load(p.home, {**SETTINGS, "live_delivery_enabled": True}.get)
        with p.open(interactive=True) as (_, store, _, _):
            p.config.set_live(store, p.owner, enabled=True)
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            self.assertEqual(queue.review(queue.wake(), lambda payload: canonical({
                row["id"]: {"action": "send"} for row in json.loads(payload)["followups"]})), "sent")
            self.assertEqual(len(runner.transport.calls), 1)
            message = runner.transport.calls[0]["message"]
            lines = message.splitlines()
            self.assertEqual(len(lines), 3)
            self.assertNotIn("#1:", lines[0])
            self.assertTrue(lines[1].startswith("\u2022 #1 "))
            self.assertTrue(lines[2].startswith("\u2022 #2 "))
            events = [json.loads(row[0]) for row in store._conn.execute(
                "SELECT detail_json FROM followup_events WHERE event_type='SENT' ORDER BY id")]
            self.assertEqual([x["batch_index"] for x in events], [1, 2])
            self.assertEqual([x["batch_size"] for x in events], [2, 2])
            self.assertEqual(len({x["message_id"] for x in events}), 1)
            for x in events:
                attempt = store._conn.execute(
                    "SELECT bound_fact_id,bound_revision FROM delivery_attempts WHERE attempt_id=?",
                    (x["attempt_id"],)).fetchone()
                self.assertEqual(tuple(attempt), (x["bound_fact_id"], x["bound_revision"]))
            # Run the new Memory adapter when this paired checkout is available.
            # The pinned older CI Memory dependency has no select_batch_member.
            require_paired = os.environ.get("ASTAKOS_REQUIRE_PAIRED_MEMORY") == "1"
            from astakos_memory import reminder_context
            if require_paired:
                self.assertTrue(hasattr(reminder_context, "select_batch_member"))
                self.assertTrue(hasattr(AstakosStore, "update_followup_lifecycles"))
            if hasattr(reminder_context, "select_batch_member"):
                from dataclasses import replace
                mctx = replace(p.memory_scope, gateway_session_key=KEY)
                reference = reminder_context.resolve_reminder_reference(
                    p.home, mctx, actor="555000111", messages=[
                        {"role": "assistant", "content": message, "timestamp": p.now.timestamp()},
                        {"role": "user", "content": "#2: done"},
                        {"role": "assistant", "content": "Understood."}],
                    user="#2: done", assistant="Understood.", now=p.now)
                self.assertFalse(reference.unresolved)
                self.assertEqual(reference.bindings, tuple((x["bound_fact_id"], x["bound_revision"]) for x in events))
                self.assertEqual(reminder_context.select_batch_member(reference, "#2: done", {}),
                                 events[1]["bound_fact_id"])

        # End-to-end paired-checkout path: real sent receipt, main-agent proposal,
        # explicit synthetic human approval, Memory revision, Bridge candidate rearm.
        # Older pinned Memory versions remain supported by offline CI.
        try:
            from astakos_memory.batch_confirmation import prepare_proposal, commit_proposal
        except ImportError:
            if require_paired:
                self.fail("Paired Memory confirmation path missing")
            return
        from dataclasses import replace
        p.advance(1)
        mctx = replace(p.memory_scope, gateway_session_key=KEY)
        subject = p.memory._active_fact_by_id(events[1]["bound_fact_id"], mctx)["structured_value"]["followup_v1"]["notification_title"]
        user = f"Remind me about {subject} in two hours."
        due = (p.now + timedelta(hours=2)).isoformat()
        sent_stamp = (p.now - timedelta(minutes=1)).timestamp()
        reference = reminder_context.resolve_reminder_reference(
            p.home, mctx, actor="555000111", messages=[
                {"role": "assistant", "content": message, "timestamp": sent_stamp},
                {"role": "user", "content": user},
                {"role": "assistant", "content": "Understood."}],
            user=user, assistant="Understood.", now=p.now)
        self.assertFalse(reference.unresolved)
        raw = json.dumps({"decisions": [{"member": 2, "action": "reschedule",
            "check_at": due, "target_evidence": subject, "action_evidence": "Remind me",
            "time_evidence": "in two hours"}]})
        proposal = prepare_proposal(p.memory, reference, raw, user, mctx, p.now)
        self.assertIsNotNone(proposal)
        supports_writer_fence = "expires" in inspect.signature(commit_proposal).parameters
        self.assertIn(subject if supports_writer_fence else reference.member_texts[1], proposal.question)
        self.assertNotIn(reference.member_texts[0], proposal.question)
        # Compilation alone is non-mutating; simulate the trusted host approval.
        self.assertEqual(p.memory._active_fact_by_id(events[1]["bound_fact_id"], mctx, now=p.now)["revision"], 1)
        if supports_writer_fence:
            import astakos_memory.store as memory_store
            with (patch.object(memory_store, "_confirmation_wall_clock", return_value=p.now),
                  patch("astakos_memory.batch_confirmation.host_interrupted", return_value=False)):
                outcome = commit_proposal(p.memory, proposal, mctx, p.now, expires=time.monotonic() + 30)
        else:
            outcome = commit_proposal(p.memory, proposal, mctx, p.now)
        self.assertEqual(outcome["ops_applied"], 1)
        new_id = outcome["results"][0]["id"]
        p.tick()
        by_fact = {row["bound_fact_id"]: row for row in p.rows()}
        self.assertEqual((by_fact[new_id]["max_sends"], by_fact[new_id]["sends_count"]), (2, 1))
        self.assertEqual(by_fact[new_id]["next_eval_at_utc"], due)
        self.assertEqual((by_fact[events[0]["bound_fact_id"]]["max_sends"],
                          by_fact[events[0]["bound_fact_id"]]["sends_count"]), (1, 1))

    def test_explicit_recheck_cannot_rearm_mismatched_receipt(self):
        p = self.profile
        p.enable()
        env = {"category": "delivery", "status": "scheduled", "episode_key": "test-receipt",
               "responsibility": "owner", "check_at": "2026-12-11T08:03:00+00:00"}
        first = p.add("receipt_test", {"followup_v1": env})
        p.tick()
        p.advance(5)
        p.config = Companion.load(p.home, {**SETTINGS, "live_delivery_enabled": True}.get)
        with p.open(interactive=True) as (_, store, _, _):
            p.config.set_live(store, p.owner, enabled=True)
        fid = p.rows()[0]["id"]
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            self.assertEqual(queue.review(queue.wake(), lambda _: canonical({fid: {"action": "send"}})), "sent")
            # Deliberately corrupt only a synthetic journal receipt.
            store._conn.execute("UPDATE delivery_attempts SET target_recipient=? WHERE followup_id=?",
                                ("telegram:999000222", fid))
            store._conn.commit()
        p.advance(10)
        p.update(first, "receipt_test", {"followup_v1": {
            **env, "check_at": "2026-12-11T10:00:00+00:00"}})
        p.tick()
        self.assertEqual((p.rows()[0]["max_sends"], p.rows()[0]["sends_count"]), (1, 1))

    def test_automatic_m4_review_recovers_timeout_and_malformed_results(self):
        from astakos_followup_bridge.review import ReviewText

        p = self.profile
        p.enable()
        p.add("automatic_review")
        p.tick()
        p.advance(5)
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now)
            [row] = p.rows()
            initial = queue.wake()
            self.assertEqual(queue.review(initial, Mock(side_effect=TimeoutError)), "provider_timeout")
            p.advance(5)
            self.assertTrue(queue.wake().startswith("retry ids "))
            self.assertEqual(queue.review(queue.wake(), lambda _: ReviewText("bad JSON", 10)), "malformed")
            p.advance(15)
            self.assertEqual(queue.review(queue.wake(), lambda _: ReviewText(
                json.dumps({row["id"]: {"action": "send"}}), 30,
            )), "reviewed")
            self.assertEqual(queue.digest()["usage"], {"measured_calls": 2, "total_tokens": 40})
            self.assertEqual(queue.wake(), "quiet")
            self.assertEqual(runner.transport.calls, [])
            self.assertEqual(store.get_delivery_attempts(row["id"], ctx=p.owner), [])

    def test_v5_to_v6_migration_is_atomic_and_keeps_m4_state(self):
        db = self.profile.home / "migration.sqlite"
        # Create v5 with the original migration chain, then inject failure after v6 DDL.
        with patch("astakos_followup_bridge.bridge_store.SCHEMA_VERSION", 5), patch(
            "astakos_followup_bridge.bridge_store._apply_migration_v6",
        ), BridgeStore(db) as store:
            self.assertEqual(store.get_schema_version(), 5)
            store.set_kv("m4_review:synthetic", '{"generation":5}')
        def fail(name):
            if name == "migrate_schema":
                raise RuntimeError("migration interrupted")
        with self.assertRaises(RuntimeError):
            BridgeStore(db, fault_hook=fail)
        with closing(sqlite3.connect(db)) as conn:
            self.assertIsNone(conn.execute("SELECT name FROM sqlite_master WHERE name='candidate_cases'").fetchone())
        with BridgeStore(db) as store:
            self.assertEqual(store.get_schema_version(), 6)
            self.assertEqual(store.get_kv("m4_review:synthetic"), '{"generation":5}')
            self.assertEqual(store.quick_check(), "ok")

    def test_restore_divergence_hold_prevents_automatic_candidate_closure(self):
        p = self.profile
        p.enable()
        fact = p.add("held_restore")
        p.tick()
        [row] = p.rows()
        with p.open() as (_, store, _, _):
            held = store.transition_status(
                row["id"], "needs_recheck",
                ctx=p.owner, actor="reconciler", event_type="ASTAKOS_RESTORE_DETECTED",
                reason="restore_detected", now=p.now,
            )
            self.assertEqual(held["status"], "transitioned")
            self.assertTrue(store.has_pending_restore_divergence(row["id"], ctx=p.owner))
        p.advance(1)
        p.update(fact, "held_restore", {"category": "delivery", "status": "delivered"})
        p.tick()
        with p.open() as (_, store, _, _):
            current = store.get_followup(row["id"], ctx=p.owner)
            self.assertEqual(current["status"], "needs_recheck")
            self.assertTrue(store.has_pending_restore_divergence(row["id"], ctx=p.owner))
            self.assertEqual(reviewable_candidate_ids(p.config, store), set())
        self.assertEqual(p.cases()[0]["decision"], "suppressed")
        self.assertEqual(p.cases()[0]["reason"], "restore_hold")

    def test_orphaned_claimed_attempt_quarantine_persists_across_deferred_close(self):
        p = self.profile
        p.enable()
        due_time = (p.now - timedelta(minutes=5)).isoformat()
        fact = p.add("orphan_close", {"delivery": {"status": "in_transit", "check_at": due_time}})
        p.tick()
        [row] = p.rows()
        with p.open() as (_, store, _, _):
            lease = store.claim_next_due(ctx=p.owner, worker_id="worker_a", lease_seconds=30, now=p.now)
            self.assertEqual(lease["status"], "claimed", lease)
            attempt = store.claim_delivery_attempt(
                row["id"],
                ctx=p.owner,
                worker_id="worker_a",
                idempotency_key=f"idem:{row['id']}:1",
                bound_fact_id=fact,
                bound_revision=1,
                target_channel="telegram",
                target_recipient="555000111",
                lease_generation=lease["lease_generation"],
                now=p.now,
            )
            self.assertEqual(attempt["status"], "claimed", attempt)
        p.advance(2)
        p.update(fact, "orphan_close", {"delivery": {"status": "delivered"}})
        with self.assertRaisesRegex(RuntimeError, "candidate_close_deferred"):
            p.tick()
        with p.open() as (_, store, _, _):
            after_err = store.get_followup(row["id"], ctx=p.owner)
            self.assertEqual(after_err["status"], "uncertain_sent")
            [att] = store.get_delivery_attempts(row["id"], ctx=p.owner)
            self.assertEqual(att["status"], "uncertain")
        # Next tick advances the cursor cleanly without overriding uncertain_sent.
        self.assertGreater(p.tick(), 0)
        with p.open() as (_, store, _, _):
            after_next = store.get_followup(row["id"], ctx=p.owner)
            self.assertEqual(after_next["status"], "uncertain_sent")
            [att] = store.get_delivery_attempts(row["id"], ctx=p.owner)
            self.assertEqual(att["status"], "uncertain")
        self.assertEqual(p.cases()[0]["decision"], "suppressed")

    def test_oversized_state_markers_fail_closed(self):
        p = self.profile
        p.enable()
        fact = p.add("oversized_markers")
        pad = ["note_" + ("x" * 120) for _ in range(10)]
        markers = json.dumps([*pad, "hypothetical"])
        self.assertGreater(len(markers), 1024)
        with p.memory._lock:
            p.memory._conn.execute("UPDATE facts SET state_markers_json = ? WHERE id = ?", (markers, fact))
            p.memory._conn.commit()
        p.tick()
        [case] = p.cases()
        self.assertEqual((case["decision"], case["reason"]), ("rejected", "source_veto"))
        self.assertEqual(p.rows(), [])

    def test_policy_change_persists_revocation_across_revert(self):
        p = self.profile
        self.assertEqual(p.enable()["status"], "enabled")
        changed_settings = {**SETTINGS, "automatic_recheck_hours": {**SETTINGS["automatic_recheck_hours"], "delivery": 12}}
        changed_cfg = Companion.load(p.home, changed_settings.get)
        with p.open() as (_, store, _, _):
            self.assertTrue(current_grant(p.config, store))
            self.assertEqual(current_grant(changed_cfg, store), "")
            self.assertEqual(current_grant(p.config, store), "")
        p.add("after_revert")
        self.assertEqual(p.tick(), 0)
        self.assertEqual(p.cases(), [])

    def test_multi_parent_merge_with_untracked_parent_requires_manual_review(self):
        p = self.profile
        merge_val = {"category": "reply", "status": "pending", "check_at": "2026-12-11T09:00:00+00:00"}
        untracked = p.add("untracked_parent", merge_val, entity="shared_merge_entity")
        p.enable()
        tracked = p.add("tracked_parent", merge_val, entity="shared_merge_entity")
        p.tick()
        p.advance(1)
        merged = p.memory.merge_facts(
            [tracked, untracked],
            "Synthetic merged reply pending for review.",
            ctx=p.memory_scope,
            slot_key="merged_untracked",
            structured_value=merge_val,
            now=p.now,
        )
        self.assertEqual(merged["status"], "merged", merged)
        p.tick()
        [case] = p.cases()
        self.assertEqual((case["decision"], case["reason"]), ("proposed", "ambiguous_lineage"))
        self.assertEqual(case["source_fact_id"], tracked)

    def test_stale_completion_mid_close_defers_without_closing(self):
        p = self.profile
        p.enable()
        fact = p.add("stale_close_race")
        p.tick()
        [row] = p.rows()
        p.advance(1)
        completed_id = p.update(fact, "stale_close_race", {"delivery": {"status": "delivered"}})
        with p.open() as (worker, store, _, _):
            orig_fact = worker._fact
            calls = []

            def racing_fact(scope, target_id):
                res = orig_fact(scope, target_id)
                if target_id == completed_id:
                    calls.append(1)
                    if len(calls) >= 2 and res is not None:
                        return {**res, "revision": res["revision"] + 1}
                return res

            with patch.object(worker, "_fact", side_effect=racing_fact):
                with self.assertRaisesRegex(RuntimeError, "candidate_close_deferred"):
                    worker.tick()
            self.assertEqual(store.get_followup(row["id"], ctx=p.owner)["status"], "active")

    def test_mid_sweep_purge_restarts_sweep_for_earlier_candidates(self):
        p = self.profile
        p.enable()
        fact_ids = [p.add(f"sweep_item_{i:02d}") for i in range(26)]
        p.tick()
        p.advance(1)
        # Advance cursor & leave a partial sweep stopped at item #25.
        p.add("extra_item")
        p.tick()
        p.advance(1)
        first_fact = fact_ids[0]
        p.memory.forget_fact(first_fact, ctx=p.memory_scope, now=p.now)
        p.advance(60 * 24 * 31)
        res = p.memory.purge_forgotten_facts(ctx=p.memory_scope, older_than_days=30, explicit_confirm=True, now=p.now)
        self.assertEqual(res["purged_count"], 1, res)
        p.tick()
        first_case = next(c for c in p.cases() if c["source_fact_id"] == first_fact)
        self.assertEqual((first_case["decision"], first_case["reason"]), ("revoked", "source_unavailable"))

    def test_proposals_paginates_past_20_unreadable_recent_cases(self):
        p = self.profile
        p.enable()
        older = p.add("older_proposal", {"deadline": {"status": "pending"}})
        p.tick()
        p.advance(2)
        recent = [p.add(f"recent_prop_{i:02d}", {"deadline": {"status": "pending"}}) for i in range(22)]
        p.tick()
        for fid in recent:
            p.memory.forget_fact(fid, ctx=p.memory_scope, now=p.now)
        with p.open(interactive=True) as (_, store, rec, runner):
            found = run_command("auto proposals", p.config, p.owner, store, rec, runner)["proposals"]
        self.assertEqual([item["source_fact_id"] for item in found], [older])

    def test_date_only_update_reconciles_followup_schedule_hold_and_stale(self):
        p = self.profile
        p.enable()
        first = p.add("event_reconcile", {"followup_v1": {
            "category": "reply", "status": "pending", "start_at": "2026-12-13",
        }})
        p.tick()
        [row] = p.rows()
        self.assertEqual(row["next_eval_at_utc"], "2026-12-12T18:00:00+00:00")
        self.assertEqual(row["condition"].get("event_delivery_expiry"), "2026-12-12T22:00:00+00:00")
        self.assertEqual(row["condition"].get("event_policy_expiry"), "2026-12-13T22:00:00+00:00")

        p.advance(1)
        second = p.update(first, "event_reconcile", {"followup_v1": {
            "category": "reply", "status": "pending", "start_at": "2026-12-15",
        }})
        p.tick()
        [updated] = p.rows()
        self.assertEqual(updated["id"], row["id"])
        self.assertEqual(updated["bound_fact_id"], second)
        self.assertEqual(updated["status"], "active")
        self.assertEqual(updated["next_eval_at_utc"], "2026-12-13T08:01:00+00:00")
        self.assertEqual(updated["condition"].get("event_delivery_expiry"), "2026-12-14T22:00:00+00:00")
        self.assertEqual(updated["condition"].get("event_policy_expiry"), "2026-12-15T22:00:00+00:00")

        # Ambiguous update holds the bound follow-up in needs_recheck so obsolete schedule cannot fire.
        p.advance(1)
        third = p.update(second, "event_reconcile", {"followup_v1": {
            "category": "reply", "status": "pending", "start_at": "Friday",
        }})
        p.tick()
        [held] = p.rows()
        self.assertEqual(held["bound_fact_id"], third)
        self.assertEqual(held["status"], "needs_recheck")
        self.assertNotIn("event_policy_expiry", held["condition"])
        with p.open() as (_, store, _, runner):
            check_now = datetime(2026, 12, 13, 9, 0, tzinfo=timezone.utc)
            self.assertEqual(runner.gate.evaluate_followup(held, ctx=p.owner, now=check_now).decision, "held_recheck")
            self.assertFalse(runner.verifier.verify(held["id"], ctx=p.owner, now=check_now, require_lease=False).ok)

        # Valid date updates bound fact and schedule without auto-activating needs_recheck; past date expires.
        p.advance(1)
        fourth = p.update(third, "event_reconcile", {"followup_v1": {
            "category": "reply", "status": "pending", "start_at": "2026-12-16",
        }})
        p.tick()
        [still_held] = p.rows()
        self.assertEqual(still_held["bound_fact_id"], fourth)
        self.assertEqual(still_held["status"], "needs_recheck")
        self.assertEqual(still_held["next_eval_at_utc"], "2026-12-13T08:03:00+00:00")
        self.assertEqual(still_held["condition"].get("event_delivery_expiry"), "2026-12-15T22:00:00+00:00")
        self.assertEqual(still_held["condition"].get("event_policy_expiry"), "2026-12-16T22:00:00+00:00")
        with p.open() as (_, store, _, runner):
            check_now = datetime(2026, 12, 13, 9, 0, tzinfo=timezone.utc)
            self.assertEqual(runner.gate.evaluate_followup(still_held, ctx=p.owner, now=check_now).decision, "held_recheck")
            self.assertFalse(runner.verifier.verify(still_held["id"], ctx=p.owner, now=check_now, require_lease=False).ok)

        p.advance(1)
        p.update(fourth, "event_reconcile", {"followup_v1": {
            "category": "reply", "status": "pending", "start_at": "2026-12-10",
        }})
        p.tick()
        [expired] = p.rows()
        self.assertEqual(expired["status"], "expired")
        self.assertEqual(p.cases()[0]["decision"], "stale")
        with p.open() as (_, store, _, runner):
            check_now = datetime(2026, 12, 13, 9, 0, tzinfo=timezone.utc)
            self.assertEqual(runner.gate.evaluate_followup(expired, ctx=p.owner, now=check_now).decision, "expired")

    def test_date_only_update_respects_active_lease_and_restore_hold(self):
        p = self.profile
        p.enable()
        first = p.add("leased_event", {"followup_v1": {
            "category": "reply", "status": "pending", "start_at": "2026-12-12",
        }})
        p.tick()
        [row] = p.rows()
        due_time = datetime(2026, 12, 11, 18, 5, tzinfo=timezone.utc)
        with p.open() as (_, store, _, _):
            lease = store.claim_next_due(ctx=p.owner, worker_id="worker_1", lease_seconds=120, now=due_time)
            self.assertEqual(lease["status"], "claimed")
        p.now = due_time
        second = p.update(first, "leased_event", {"followup_v1": {
            "category": "reply", "status": "pending", "start_at": "2026-12-15",
        }})
        with self.assertRaisesRegex(RuntimeError, "candidate_close_deferred"):
            p.tick()
        with p.open() as (_, store, _, _):
            rel = store.release_lease(
                row["id"], ctx=p.owner, worker_id="worker_1",
                lease_generation=lease["lease_generation"], now=due_time,
            )
            self.assertEqual(rel["status"], "released")
        self.assertGreater(p.tick(), 0)
        [rebound] = p.rows()
        self.assertEqual(rebound["bound_fact_id"], second)
        self.assertEqual(rebound["status"], "active")

        with p.open() as (_, store, _, _):
            store.transition_status(
                rebound["id"], "needs_recheck", ctx=p.owner, actor="reconciler",
                event_type="ASTAKOS_RESTORE_DETECTED", reason="restore_detected", now=p.now,
            )
        p.advance(1)
        third = p.update(second, "leased_event", {"followup_v1": {
            "category": "reply", "status": "pending", "start_at": "2026-12-16",
        }})
        p.tick()
        self.assertEqual(p.rows()[0]["status"], "needs_recheck")
        self.assertEqual(p.cases()[0]["reason"], "restore_hold")
        self.assertEqual(p.cases()[0]["decision"], "enrolled")
        hold_ver = p.cases()[0]["state_version"]
        self.assertEqual(p.tick(), 0)
        self.assertEqual(p.cases()[0]["state_version"], hold_ver)

        with p.open() as (_, store, reconciler, _):
            resolved = reconciler.resolve_restore_divergence(
                rebound["id"], ctx=p.owner, resolution="rebind", target_fact_id=third, now=p.now,
            )
            self.assertEqual(resolved["status"], "rebound")
            self.assertEqual(resolved["new_status"], "active")
            self.assertIn(rebound["id"], reviewable_candidate_ids(p.config, store))
        # Next tick replays the deferred schedule/boundary automatically without any new Astakos update.
        self.assertEqual(p.tick(), 0)
        [replayed] = p.rows()
        self.assertEqual(replayed["bound_fact_id"], third)
        self.assertEqual(replayed["status"], "active")
        self.assertEqual(replayed["condition"].get("event_delivery_expiry"), "2026-12-15T22:00:00+00:00")
        self.assertEqual(replayed["condition"].get("event_policy_expiry"), "2026-12-16T22:00:00+00:00")
        self.assertEqual(p.cases()[0]["reason"], "bound_reconcile")
        self.assertEqual(p.cases()[0]["decision"], "enrolled")
        with p.open() as (_, _, _, runner):
            check_dec = runner.gate.evaluate_followup(
                replayed, ctx=p.owner, now=datetime(2026, 12, 15, 10, 0, tzinfo=timezone.utc),
            )
            self.assertEqual(check_dec.decision, "eligible")
        p.advance(1)
        fourth = p.update(third, "leased_event", {"followup_v1": {
            "category": "reply", "status": "pending", "start_at": "2026-12-17",
        }})
        p.tick()
        [resumed] = p.rows()
        self.assertEqual(resumed["bound_fact_id"], fourth)
        self.assertEqual(resumed["status"], "active")
        self.assertEqual(resumed["condition"].get("event_delivery_expiry"), "2026-12-16T22:00:00+00:00")
        self.assertEqual(resumed["condition"].get("event_policy_expiry"), "2026-12-17T22:00:00+00:00")

    def test_date_only_policy_expiry_blocks_late_gate_and_presend_after_event(self):
        p = self.profile
        p.enable()
        p.add("late_boundary", {"followup_v1": {
            "category": "reply", "status": "pending", "start_at": "2026-12-12",
        }})
        p.tick()
        [row] = p.rows()
        self.assertIsNone(row["deadline_utc"])
        self.assertEqual(row["condition"].get("event_delivery_expiry"), "2026-12-11T22:00:00+00:00")
        self.assertEqual(row["condition"].get("event_policy_expiry"), "2026-12-12T22:00:00+00:00")
        with p.open() as (_, _, _, runner):
            before = datetime(2026, 12, 11, 19, 0, tzinfo=timezone.utc)
            during_day = datetime(2026, 12, 12, 8, 0, tzinfo=timezone.utc)
            after = datetime(2026, 12, 13, 8, 0, tzinfo=timezone.utc)
            self.assertEqual(runner.gate.evaluate_followup(row, ctx=p.owner, now=before).decision, "eligible")
            self.assertTrue(runner.verifier.verify(row["id"], ctx=p.owner, now=before, require_lease=False).ok)
            day_gate = runner.gate.evaluate_followup(row, ctx=p.owner, now=during_day)
            day_verify = runner.verifier.verify(row["id"], ctx=p.owner, now=during_day, require_lease=False)
            self.assertEqual((day_gate.decision, day_gate.reason), ("expired", "event_delivery_boundary_passed"))
            self.assertEqual((day_verify.ok, day_verify.reason), (False, "event_delivery_boundary_passed"))
            late_gate = runner.gate.evaluate_followup(row, ctx=p.owner, now=after)
            late_verify = runner.verifier.verify(row["id"], ctx=p.owner, now=after, require_lease=False)
            self.assertEqual((late_gate.decision, late_gate.reason), ("expired", "event_policy_boundary_passed"))
            self.assertEqual((late_verify.ok, late_verify.reason), (False, "event_policy_boundary_passed"))

    def test_classifier_upgrade_reclassifies_tracked_v1_proposals_without_backfill(self):
        from astakos_followup_bridge.candidate_rules import Decision

        p = self.profile
        untracked = p.add("pre_optin_date", {"followup_v1": {
            "category": "reply", "status": "pending", "start_at": "2026-12-13",
        }})
        p.enable()
        eligible_v1 = p.add("v1_proposal", {"followup_v1": {
            "category": "reply", "status": "pending", "start_at": "2026-12-12",
        }})
        dismissed_v1 = p.add("v1_dismissed", {"followup_v1": {
            "category": "reply", "status": "pending", "start_at": "2026-12-12",
        }})
        with patch("astakos_followup_bridge.candidates.CLASSIFIER_VERSION", "deterministic_v1"), patch(
            "astakos_followup_bridge.candidates.classify",
            return_value=Decision("proposed", "missing_schedule", "reply", "deadline_no_reply"),
        ):
            p.tick()
        proposals = {item["source_fact_id"]: item["id"] for item in self.profile.cases() if item["decision"] == "proposed"}
        with p.open(interactive=True) as (_, store, rec, runner):
            self.assertEqual(run_command(
                f"auto dismiss {proposals[dismissed_v1]}", p.config, p.owner, store, rec, runner,
            )["status"], "dismissed")
        self.assertEqual(p.rows(), [])
        p.tick()
        cases = {c["source_fact_id"]: c for c in p.cases()}
        self.assertNotIn(untracked, cases)
        self.assertEqual((cases[eligible_v1]["decision"], cases[eligible_v1]["classifier"]),
                         ("enrolled", CLASSIFIER_VERSION))
        self.assertEqual(cases[dismissed_v1]["decision"], "suppressed")
        [row] = p.rows()
        self.assertEqual(row["bound_fact_id"], eligible_v1)
        self.assertEqual(row["condition"].get("event_delivery_expiry"), "2026-12-11T22:00:00+00:00")
        self.assertEqual(row["condition"].get("event_policy_expiry"), "2026-12-12T22:00:00+00:00")
        with p.open() as (worker, _, _, _), patch.object(worker, "_fact", side_effect=AssertionError("reclassified")):
            self.assertEqual(worker.tick(), 0)

    def test_classifier_upgrade_defers_superseded_source_beyond_page_size(self):
        p = self.profile
        p.enable()
        first = p.add("paged_v1", {"followup_v1": {
            "category": "reply", "status": "pending", "start_at": "2026-12-13",
        }})
        p.tick()
        with p.open() as (_, store, _, _):
            store._conn.execute(
                "UPDATE candidate_cases SET classifier='deterministic_v1' WHERE source_fact_id=?", (first,),
            )
            store._conn.commit()
        for i in range(55):
            p.add(f"spacer_{i:02d}", {})
        p.advance(1)
        second = p.update(first, "paged_v1", {"followup_v1": {
            "category": "reply", "status": "pending", "start_at": "2026-12-15",
        }})
        self.assertEqual(p.tick(), 50)
        [mid_row] = p.rows()
        self.assertEqual(mid_row["status"], "active")
        [mid_case] = [c for c in p.cases() if c["followup_id"] == mid_row["id"]]
        self.assertNotEqual(mid_case["decision"], "stale")
        self.assertGreater(p.tick(), 0)
        [final_row] = p.rows()
        self.assertEqual(final_row["status"], "active")
        self.assertEqual(final_row["bound_fact_id"], second)
        self.assertEqual(final_row["next_eval_at_utc"], "2026-12-13T08:01:00+00:00")
        self.assertEqual(final_row["condition"].get("event_delivery_expiry"), "2026-12-14T22:00:00+00:00")
        self.assertEqual(final_row["condition"].get("event_policy_expiry"), "2026-12-15T22:00:00+00:00")
        [final_case] = [c for c in p.cases() if c["followup_id"] == final_row["id"]]
        self.assertEqual(final_case["classifier"], CLASSIFIER_VERSION)

    def test_stale_expiration_defers_when_source_recovers_mid_transaction(self):
        p = self.profile
        p.enable()
        fact = p.add("recover_race", {"followup_v1": {
            "category": "reply", "status": "pending", "start_at": "2026-12-13",
        }})
        p.tick()
        [row] = p.rows()
        p.advance(1)
        p.update(fact, "recover_race", {
            "followup_v1": {"category": "reply", "status": "pending", "start_at": "2026-12-15"},
        })
        expired_vu = (p.now - timedelta(minutes=1)).isoformat()
        with p.memory._lock:
            latest_id = p.memory._conn.execute(
                "SELECT id FROM facts WHERE slot_key='recover_race' AND status='active'",
            ).fetchone()["id"]
            p.memory._conn.execute("UPDATE facts SET valid_until=? WHERE id=?", (expired_vu, latest_id))
            p.memory._conn.commit()
        with p.open() as (worker, store, _, _):
            orig_fact = worker._fact
            calls = []

            def racing_fact(scope, target_id):
                res = orig_fact(scope, target_id)
                if target_id == latest_id:
                    calls.append(1)
                    if len(calls) >= 2 and res is not None:
                        return {**res, "revision": res["revision"] + 1, "valid_until": None}
                return res

            with patch.object(worker, "_fact", side_effect=racing_fact):
                with self.assertRaisesRegex(RuntimeError, "candidate_close_deferred"):
                    worker.tick()
            self.assertEqual(store.get_followup(row["id"], ctx=p.owner)["status"], "active")

    def test_unconfirmed_update_clears_stale_event_policy_expiry_on_needs_recheck(self):
        p = self.profile
        p.enable()
        first = p.add("unconfirmed_boundary", {"followup_v1": {
            "category": "reply", "status": "pending", "start_at": "2026-12-12",
        }})
        p.tick()
        [row] = p.rows()
        self.assertEqual(row["condition"].get("event_delivery_expiry"), "2026-12-11T22:00:00+00:00")
        self.assertEqual(row["condition"].get("event_policy_expiry"), "2026-12-12T22:00:00+00:00")
        p.advance(1)
        second = p.update(first, "unconfirmed_boundary", {"followup_v1": {
            "category": "reply", "status": "pending", "start_at": "2026-12-15",
        }})
        with p.memory._lock:
            p.memory._conn.execute(
                "UPDATE facts SET verification_state='assistant_inferred' WHERE id=?", (second,),
            )
            p.memory._conn.commit()
        p.tick()
        [held] = p.rows()
        self.assertEqual(held["status"], "needs_recheck")
        self.assertNotIn("event_policy_expiry", held["condition"])
        with p.open() as (_, _, _, runner):
            dec = runner.gate.evaluate_followup(held, ctx=p.owner, now=datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc))
            self.assertEqual(dec.decision, "held_recheck")

    def test_custom_quiet_hours_align_candidate_and_gate_and_revoke_grant(self):
        p = self.profile
        self.assertEqual(p.enable()["status"], "enabled")
        custom_settings = {**SETTINGS, "quiet_start_hour": 18, "quiet_end_hour": 9}
        p.config = Companion.load(p.home, custom_settings.get)
        with p.open() as (_, store, _, _):
            # Changing quiet hours revokes prior grant persistently across revert.
            self.assertEqual(current_grant(p.config, store), "")
            default_cfg = Companion.load(p.home, SETTINGS.get)
            self.assertEqual(current_grant(default_cfg, store), "")
        self.assertEqual(p.enable()["status"], "enabled")
        p.add("quiet_aligned", {"followup_v1": {
            "category": "reply", "status": "pending", "start_at": "2026-12-12",
        }})
        p.tick()
        [row] = p.rows()
        # Cutoff 20:00 local (+02:00) falls inside 18..09 quiet hours; pulls back to 17:59+02:00 (15:59Z).
        self.assertEqual(row["next_eval_at_utc"], "2026-12-11T15:59:00+00:00")
        with p.open() as (_, _, _, runner):
            scheduled = datetime.fromisoformat(row["next_eval_at_utc"])
            self.assertEqual(runner.gate.evaluate_followup(row, ctx=p.owner, now=scheduled).decision, "eligible")

    def test_beta6_curator_date_only_envelope_roundtrip(self):
        from astakos_memory.curator import AstakosCurator

        p = self.profile
        p.enable()
        curator1 = AstakosCurator(p.memory, llm_fn=lambda *_: json.dumps({"ops": [{
            "action": "ADD", "content": "Waiting for reply on event 2026-12-13.",
            "slot_key": "beta6_reply", "entity": "beta6_event", "attribute": "status",
            "structured_value": {"followup_v1": {"category": "reply", "status": "pending", "start_at": "2026-12-13", "responsibility": "owner"}},
        }]}))
        r1 = curator1.curate_turn("Event is on 2026-12-13", "Noted.", ctx=p.memory_scope, now=p.now)
        fid1 = r1["results"][0]["id"]
        p.tick()
        self.assertEqual(p.rows()[0]["next_eval_at_utc"], "2026-12-12T18:00:00+00:00")

        p.advance(1)
        curator2 = AstakosCurator(p.memory, llm_fn=lambda *_: json.dumps({"ops": [{
            "action": "UPDATE", "replaces_id": fid1,
            "content": "Event moved to 2026-12-15.", "slot_key": "beta6_reply",
            "entity": "beta6_event", "attribute": "status",
            "structured_value": {"followup_v1": {"category": "reply", "status": "pending", "start_at": "2026-12-15"}},
        }]}))
        r2 = curator2.curate_turn("Moved to 2026-12-15", "Updated.", ctx=p.memory_scope, now=p.now)
        fid2 = r2["results"][0]["id"]
        p.tick()
        [row] = p.rows()
        self.assertEqual(row["bound_fact_id"], fid2)
        self.assertEqual(row["next_eval_at_utc"], "2026-12-13T08:01:00+00:00")
        self.assertEqual(row["condition"].get("event_delivery_expiry"), "2026-12-14T22:00:00+00:00")
        self.assertEqual(row["condition"].get("event_policy_expiry"), "2026-12-15T22:00:00+00:00")

    def test_reconciler_before_candidate_tick_preserves_send_budget_rearming(self):
        for initial_env, ep_key, wait_minutes in (
            ({"category": "delivery", "status": "scheduled", "episode_key": "reconcile-explicit",
              "responsibility": "owner", "check_at": "2026-12-11T08:03:00+00:00"}, "reconcile-explicit", 5),
            ({"category": "delivery", "status": "pending", "episode_key": "reconcile-policy",
              "responsibility": "owner"}, "reconcile-policy", 49 * 60),
        ):
            with self.subTest(episode=ep_key):
                p = self.profile
                p.enable()
                first = p.add(f"src_{ep_key}", {"followup_v1": initial_env})
                p.tick()
                p.advance(wait_minutes)
                p.config = Companion.load(p.home, {**SETTINGS, "live_delivery_enabled": True}.get)
                with p.open(interactive=True) as (_, store, _, _):
                    p.config.set_live(store, p.owner, enabled=False)
                    p.config.set_live(store, p.owner, enabled=True)
                [row] = [r for r in p.rows() if r["bound_fact_id"] == first]
                fid = row["id"]
                with p.open() as (worker, store, reconciler, runner):
                    queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now,
                                        policy_loader=lambda: p.config)
                    self.assertEqual(queue.review(queue.wake(), lambda _: canonical({fid: {"action": "send"}})), "sent")
                p.advance(10)
                due = (p.now + timedelta(hours=2)).isoformat()
                p.update(first, f"src_{ep_key}", {"followup_v1": {
                    "category": "delivery", "status": "scheduled", "episode_key": ep_key,
                    "responsibility": "owner", "check_at": due,
                }})
                # Run Reconciler / wake BEFORE CandidateProcessor.tick().
                with p.open() as (worker, store, reconciler, runner):
                    queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now,
                                        policy_loader=lambda: p.config)
                    self.assertEqual(queue.wake(), "quiet")
                p.tick()
                with p.open() as (_, store, _, _):
                    updated = store.get_followup(fid, ctx=p.owner)
                self.assertEqual(updated["status"], "active")
                self.assertEqual((updated["max_sends"], updated["sends_count"]), (2, 1))
                self.assertEqual(updated["next_eval_at_utc"], due)
                # Clean up follow-up & profile state for the next subTest iteration.
                with p.open() as (_, store, _, _):
                    store.transition_status(fid, "cancelled", ctx=p.owner, actor="tester", now=p.now)

    def test_category_alias_source_rearms_when_canonicalized(self):
        p = self.profile
        p.enable()
        env = {"category": "meeting", "status": "scheduled", "episode_key": "alias-appt",
               "responsibility": "owner", "requires_preparation": True,
               "check_at": "2026-12-11T08:03:00+00:00",
               "start_at": "2026-12-12T10:00:00+00:00"}
        first = p.add("alias_appt", {"followup_v1": env})
        p.tick()
        p.advance(5)
        p.config = Companion.load(p.home, {**SETTINGS, "live_delivery_enabled": True}.get)
        with p.open(interactive=True) as (_, store, _, _):
            p.config.set_live(store, p.owner, enabled=True)
        fid = p.rows()[0]["id"]
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            self.assertEqual(queue.review(queue.wake(), lambda _: canonical({fid: {"action": "send"}})), "sent")
        p.advance(10)
        due = "2026-12-11T12:00:00+00:00"
        p.update(first, "alias_appt", {"followup_v1": {
            "category": "appointment", "status": "scheduled", "episode_key": "alias-appt",
            "responsibility": "owner", "requires_preparation": True,
            "check_at": due, "start_at": "2026-12-12T10:00:00+00:00",
        }})
        p.tick()
        row = p.rows()[0]
        self.assertEqual((row["max_sends"], row["sends_count"]), (2, 1))
        self.assertEqual(row["next_eval_at_utc"], due)

    def test_store_rebind_rejects_missing_or_mismatched_delivery_attempt_receipt(self):
        from dataclasses import replace
        from astakos_followup_bridge.authz_bridge import CandidateReadScope

        p = self.profile
        p.enable()
        env = {"category": "delivery", "status": "scheduled", "episode_key": "store-rearm-guard",
               "responsibility": "owner", "check_at": "2026-12-11T08:03:00+00:00"}
        first = p.add("store_guard", {"followup_v1": env})
        p.tick()
        p.advance(5)
        p.config = Companion.load(p.home, {**SETTINGS, "live_delivery_enabled": True}.get)
        with p.open(interactive=True) as (_, store, _, _):
            p.config.set_live(store, p.owner, enabled=True)
        fid = p.rows()[0]["id"]
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            self.assertEqual(queue.review(queue.wake(), lambda _: canonical({fid: {"action": "send"}})), "sent")
        p.advance(10)
        due = (p.now + timedelta(hours=2)).isoformat()
        second = p.update(first, "store_guard", {"followup_v1": {**env, "check_at": due}})
        with p.open() as (worker, store, _, runner):
            grant = current_grant(p.config, store)
            fu = store.get_followup(fid, ctx=p.owner)
            fu_ctx = replace(p.owner, scheduled_review_only=True, candidate_grant=grant,
                             review_dependency_ids=frozenset({fid}), scheduled_fact_ids=frozenset({second}))
            scope = CandidateReadScope(fu_ctx, grant, True, verified_recipient="telegram:555000111")
            empty_scope = CandidateReadScope(fu_ctx, grant, True)

            def attempt_rebind(*, rearm_scope=scope, rearm_recipient="telegram:555000111"):
                return store._write_tx("test_rearm_receipt_guard", lambda conn: store.rebind_followup(
                    fid, second, ctx=fu_ctx, actor="m5_policy",
                    new_status="active", next_eval_at_utc=due,
                    extend_send_budget=True, _rearm_scope=rearm_scope,
                    _rearm_recipient=rearm_recipient,
                    expected_bound_fact_id=fu["bound_fact_id"],
                    expected_bound_revision=int(fu["bound_revision"]),
                    expected_status=fu["status"],
                    expected_state_version=int(fu["state_version"]),
                    astakos_client=runner.astakos_client,
                    _candidate_transaction=conn,
                    now=p.now,
                ))

            # Omitting/blanking/mismatching _rearm_recipient or empty scope recipient fails even on a valid receipt.
            for label, r_scope, r_recip in (
                ("none", scope, None),
                ("empty", scope, ""),
                ("prefix_only", scope, "telegram:"),
                ("empty_scope", empty_scope, "telegram:555000111"),
                ("wrong_recipient", scope, "telegram:999000222"),
            ):
                with self.subTest(case=label):
                    self.assertEqual(
                        attempt_rebind(rearm_scope=r_scope, rearm_recipient=r_recip),
                        {"status": "rejected", "reason": "invalid_send_budget_extension"},
                    )

            with store._conn:
                store._conn.execute("UPDATE delivery_attempts SET target_recipient='telegram:999000222' WHERE followup_id=?", (fid,))
            self.assertEqual(attempt_rebind(), {"status": "rejected", "reason": "invalid_send_budget_extension"})

            # Exact verified recipient match succeeds.
            with store._conn:
                store._conn.execute("UPDATE delivery_attempts SET target_recipient='telegram:555000111' WHERE followup_id=?", (fid,))
            ok = attempt_rebind()
            self.assertEqual(ok["status"], "rebound", ok)
            self.assertEqual(store.get_followup(fid, ctx=p.owner)["max_sends"], 2)

    def test_paired_ci_pins_immutable_commit_sha(self):
        import re
        ci_path = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci.yml"
        text = ci_path.read_text(encoding="utf-8")
        self.assertIn("PAIRED_MEMORY_SHA:", text)
        match = re.search(r"PAIRED_MEMORY_SHA:\s*([0-9a-f]{40})\b", text)
        self.assertIsNotNone(match)
        self.assertNotIn("ref: fix/contextual-reminder-reschedule", text)
        self.assertIn("ref: ${{ env.PAIRED_MEMORY_SHA }}", text)

    def test_paired_long_greek_batch_digest_and_dated_repair_lifecycle(self):
        from dataclasses import replace
        from astakos_memory import reminder_context
        require_paired = os.environ.get("ASTAKOS_REQUIRE_PAIRED_MEMORY") == "1"
        try:
            from astakos_memory.batch_confirmation import prepare_proposal, commit_proposal
            has_confirmation = True
        except ImportError:
            has_confirmation = False
        has_paired = (
            hasattr(reminder_context, "select_batch_member")
            and has_confirmation
            and hasattr(AstakosStore, "update_followup_lifecycles")
        )
        if require_paired:
            self.assertTrue(has_paired)
        if not has_paired:
            return

        p = self.profile
        p.config = Companion.load(p.home, {
            **SETTINGS,
            "language": "el",
            "live_delivery_enabled": True,
            "show_notification_details": True,
            "show_notification_questions": True,
        }.get)
        p.enable()
        f1 = p.add("r1", {"followup_v1": {
            "category": "delivery", "status": "scheduled", "episode_key": "gr-order",
            "responsibility": "owner", "check_at": "2026-12-15T08:03:00+00:00",
            "notification_title": "Παραγγελία ανταλλακτικών εξοπλισμού γραφείου",
        }})
        # Dated repair prose that previously triggered past valid_until on completion.
        f2 = p.memory.add_fact(
            "The equipment is offline since 2026-12-10.",
            ctx=p.memory_scope, visibility="user_private", verification_state="user_confirmed",
            memory_type="fact",
            structured_value={"followup_v1": {
                "category": "repair", "status": "scheduled", "episode_key": "dated-repair",
                "responsibility": "owner", "check_at": "2026-12-15T08:04:00+00:00",
                "notification_title": "Βλάβη εξοπλισμού εργαστηρίου",
            }},
            now=datetime(2026, 12, 10, 10, 0, tzinfo=timezone.utc),
        )["id"]
        f3 = p.add("r3", {"followup_v1": {
            "category": "confirmation", "status": "scheduled", "episode_key": "gr-confirm",
            "responsibility": "owner", "check_at": "2026-12-15T08:05:00+00:00",
            "notification_title": "Επιβεβαίωση προγραμματισμένου ραντεβού τεχνικού",
        }})
        p.tick()
        p.now = datetime(2026, 12, 15, 9, 59, tzinfo=timezone.utc)
        with p.open(interactive=True) as (_, store, _, _):
            p.config.set_live(store, p.owner, enabled=True)
        with p.open() as (worker, store, reconciler, runner):
            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now,
                                policy_loader=lambda: p.config)
            self.assertEqual(queue.review(queue.wake(), lambda payload: canonical({
                row["id"]: {"action": "send"} for row in json.loads(payload)["followups"]})), "sent")
            message = runner.transport.calls[0]["message"]
            sent_stamp = p.now.timestamp()
            self.assertGreater(len(message), 240)
            events = [json.loads(row[0]) for row in store._conn.execute(
                "SELECT detail_json FROM followup_events WHERE event_type='SENT' ORDER BY id")]
            self.assertEqual(len(events), 3)
            self.assertEqual(len({x["message_sha256"] for x in events}), 1)

        # Reply 1 minute later on 2026-12-15 (5 days after the dated repair).
        p.advance(1)
        mctx = replace(p.memory_scope, gateway_session_key=KEY)
        user = "Η βλάβη εξοπλισμού εργαστηρίου διορθώθηκε και θύμισέ μου για την παραγγελία ανταλλακτικών σε 2 ώρες."
        due = (p.now + timedelta(hours=2)).isoformat()
        ref = reminder_context.resolve_reminder_reference(
            p.home, mctx, actor="555000111", messages=[
                {"role": "assistant", "content": message, "timestamp": sent_stamp},
                {"role": "user", "content": user},
                {"role": "assistant", "content": "Έγινε."}],
            user=user, assistant="Έγινε.", now=p.now,
        )
        self.assertFalse(ref.unresolved)
        self.assertEqual(ref.bindings, ((f1, 1), (f2, 1), (f3, 1)))
        raw = json.dumps({"decisions": [
                {"member": 2, "action": "complete", "check_at": None,
                 "target_evidence": "βλάβη εξοπλισμού εργαστηρίου", "action_evidence": "διορθώθηκε", "time_evidence": None},
                {"member": 1, "action": "reschedule", "check_at": due,
                 "target_evidence": "παραγγελία ανταλλακτικών", "action_evidence": "θύμισέ μου", "time_evidence": "σε 2 ώρες"},
            ]}, ensure_ascii=False)
        proposal = prepare_proposal(p.memory, ref, raw, user, mctx, p.now)
        self.assertIsNotNone(proposal)
        if "expires" in inspect.signature(commit_proposal).parameters:
            import astakos_memory.store as memory_store
            with (patch.object(memory_store, "_confirmation_wall_clock", return_value=p.now),
                  patch("astakos_memory.batch_confirmation.host_interrupted", return_value=False)):
                outcome = commit_proposal(p.memory, proposal, mctx, p.now, expires=time.monotonic() + 30)
        else:
            outcome = commit_proposal(p.memory, proposal, mctx, p.now)
        self.assertEqual(outcome["ops_applied"], 2)
        p.tick()
        new_by_old = {r["superseded_ids"][0]: r["id"] for r in outcome["results"]}
        rows_by_id = {row["bound_fact_id"]: row for row in p.rows()}
        repaired_row = rows_by_id[new_by_old[f2]]
        rearmed_row = rows_by_id[new_by_old[f1]]
        self.assertEqual(repaired_row["status"], "completed")
        self.assertEqual((rearmed_row["max_sends"], rearmed_row["sends_count"]), (2, 1))
        self.assertEqual(rearmed_row["next_eval_at_utc"], due)
        self.assertEqual((rows_by_id[f3]["max_sends"], rows_by_id[f3]["sends_count"]), (1, 1))


class PreReleaseAuditRegressionTests(unittest.TestCase):
    def test_shared_owner_channels_diagnostic_warning(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = SyntheticProfile(tmp, settings={**SETTINGS, "automatic_include_unscoped": False})
            try:
                (p.home / "astakos_memory" / "config.json").write_text(
                    json.dumps({"shared_owner_channels": True}), encoding="utf-8",
                )
                with p.open() as (worker, _, _, _):
                    diag = worker.diagnostics()
                    self.assertEqual(diag.get("warnings"), ["shared_owner_channels_requires_include_unscoped"])
                with tempfile.TemporaryDirectory() as tmp2:
                    p2 = SyntheticProfile(tmp2, settings={**SETTINGS, "automatic_include_unscoped": True})
                    try:
                        (p2.home / "astakos_memory" / "config.json").write_text(
                            json.dumps({"shared_owner_channels": True}), encoding="utf-8",
                        )
                        with p2.open() as (worker2, _, _, _):
                            self.assertNotIn("warnings", worker2.diagnostics())
                    finally:
                        p2.memory.close()
            finally:
                p.memory.close()

    def test_bound_scope_change_to_unscoped_reconciles_and_closes_preserving_budget(self):
        for inc_unscoped, run_reconciler_between in ((False, False), (False, True), (True, False)):
            with self.subTest(inc_unscoped=inc_unscoped, run_reconciler_between=run_reconciler_between):
                with tempfile.TemporaryDirectory() as tmp:
                    p = SyntheticProfile(tmp, settings={**SETTINGS, "live_delivery_enabled": True,
                                                        "automatic_include_unscoped": inc_unscoped})
                    try:
                        p.enable()
                        f_id = p.add("Owner searching for used SUV.", {"timezone": "Europe/Athens", "followup_v1": {
                            "category": "commitment", "status": "pending", "check_at": "2026-12-11T08:05:00+00:00",
                        }}, applicable_channel="telegram")
                        p.tick()
                        # Brand-new unrelated unscoped fact stays unenrolled when include_unscoped=False
                        new_unscoped = p.add("Unrelated unscoped reminder.", {"timezone": "Europe/Athens", "followup_v1": {
                            "category": "task", "status": "pending", "check_at": "2026-12-12T09:00:00+00:00",
                        }}, applicable_channel=None)
                        p.advance(10)
                        with p.open(interactive=True) as (_, store, _, _):
                            p.config.set_live(store, p.owner, enabled=True)
                        with p.open() as (worker, store, reconciler, runner):
                            queue = ReviewQueue(p.config, worker.ctx, store, reconciler, runner,
                                                lambda: p.now, policy_loader=lambda: p.config)
                            self.assertEqual(queue.review(queue.wake(), lambda payload: canonical({
                                row["id"]: {"action": "send"} for row in json.loads(payload)["followups"]
                            })), "sent")
                        [sent_row] = p.rows()
                        self.assertEqual((sent_row["sends_count"], sent_row["max_sends"]), (1, 1))
                        with p.open() as (_, store, _, _):
                            attempts_before = len(store.get_delivery_attempts(sent_row["id"], ctx=p.owner))
                            self.assertGreaterEqual(attempts_before, 1)

                        p.advance(5)
                        u1 = p.memory.update_fact(
                            "Owner searching for used SUV.",
                            replaces_id=f_id, applicable_channel="", allow_channel_change=True,
                            ctx=p.memory_scope, now=p.now,
                        )
                        p.advance(5)
                        p.tick()
                        if run_reconciler_between:
                            with p.open() as (_, _, reconciler, _):
                                reconciler.reconcile(ctx=p.owner, now=p.now)
                        p.advance(5)
                        u2 = p.memory.update_fact(
                            "Owner bought the used SUV, search completed.",
                            replaces_id=u1["id"],
                            structured_value={"timezone": "Europe/Athens", "followup_v1": {
                                "category": "commitment", "status": "completed", "check_at": "2026-12-11T08:05:00+00:00",
                            }},
                            ctx=p.memory_scope, now=p.now,
                        )
                        p.advance(5)
                        if run_reconciler_between:
                            with p.open() as (_, _, reconciler, _):
                                reconciler.reconcile(ctx=p.owner, now=p.now)
                        p.tick()

                        rows = p.rows()
                        self.assertEqual(len(rows), 2 if inc_unscoped else 1)
                        [closed] = [r for r in rows if r["id"] == sent_row["id"]]
                        self.assertEqual(closed["status"], "completed")
                        self.assertEqual(closed["bound_fact_id"], u2["id"])
                        self.assertIsNone(closed["applicable_channel"])
                        self.assertEqual((closed["sends_count"], closed["max_sends"]), (1, 1))
                        with p.open() as (_, store, _, _):
                            self.assertEqual(len(store.get_delivery_attempts(closed["id"], ctx=p.owner)), attempts_before)
                        case_by_fact = {c["source_fact_id"]: c["followup_id"] for c in p.cases()}
                        if inc_unscoped:
                            self.assertIsNotNone(case_by_fact.get(new_unscoped))
                        else:
                            self.assertNotIn(new_unscoped, case_by_fact)
                    finally:
                        p.memory.close()

    def test_held_managed_unscoped_lineage_stays_held_until_confirmed_end(self):
        for ambiguous_status, decision, terminal in (
            ("unclear", "proposed", "completed"),
            ("", "rejected", "cancelled"),
        ):
            with self.subTest(decision=decision, terminal=terminal):
                with tempfile.TemporaryDirectory() as tmp:
                    p = SyntheticProfile(tmp, settings={**SETTINGS, "automatic_include_unscoped": False})
                    try:
                        p.enable()
                        env = {"category": "task", "status": "scheduled", "episode_key": "held-scope",
                               "responsibility": "owner", "check_at": "2026-12-11T08:05:00+00:00"}
                        root = p.add("Owner task.", {"followup_v1": env}, applicable_channel="telegram")
                        p.tick()
                        [original] = p.rows()
                        p.advance(1)
                        held = p.memory.update_fact(
                            "Owner task needs clarification.", replaces_id=root, applicable_channel="",
                            allow_channel_change=True, ctx=p.memory_scope, now=p.now,
                            structured_value={"followup_v1": {**env, "status": ambiguous_status}})
                        p.tick()
                        [row] = p.rows()
                        self.assertEqual((row["status"], row["bound_fact_id"]), ("needs_recheck", held["id"]))
                        self.assertEqual(p.cases()[0]["decision"], decision)
                        p.advance(1)
                        clarified = p.memory.update_fact(
                            "Owner task date clarified.", replaces_id=held["id"],
                            ctx=p.memory_scope, now=p.now,
                            structured_value={"followup_v1": env})
                        p.tick()
                        [row] = p.rows()
                        self.assertEqual((row["status"], row["bound_fact_id"]), ("needs_recheck", clarified["id"]))
                        self.assertEqual((row["sends_count"], row["max_sends"]),
                                         (original["sends_count"], original["max_sends"]))
                        p.advance(1)
                        ended = p.memory.update_fact(
                            "Owner task ended.", replaces_id=clarified["id"],
                            ctx=p.memory_scope, now=p.now,
                            structured_value={"followup_v1": {**env, "status": terminal}})
                        p.tick()
                        p.tick()
                        [row] = p.rows()
                        self.assertEqual((row["id"], row["status"], row["bound_fact_id"]),
                                         (original["id"], terminal, ended["id"]))
                        self.assertEqual((row["sends_count"], row["max_sends"]),
                                         (original["sends_count"], original["max_sends"]))
                    finally:
                        p.memory.close()

    def test_greek_and_greeklish_confirmed_appointment_statuses_and_tournament_flow(self):
        from astakos_followup_bridge.delivery import SendGate
        with tempfile.TemporaryDirectory() as tmp:
            p = SyntheticProfile(tmp, settings={**SETTINGS, "automatic_include_unscoped": True})
            try:
                p.enable()
                el_id = p.add("Τουρνουά ποδοσφαίρου το Σάββατο στις 15:00.", {"timezone": "Europe/Athens", "followup_v1": {
                    "category": "appointment", "status": "προγραμματισμένο", "responsibility": "owner",
                    "episode_key": "tourn_el", "start_at": "2026-12-15T15:00:00+02:00", "requires_preparation": False,
                }}, applicable_channel=None)
                grl_id = p.add("Synantisi gia podosfairo stis 18:00.", {"timezone": "Europe/Athens", "followup_v1": {
                    "category": "appointment", "status": "programmatismeno", "responsibility": "owner",
                    "episode_key": "tourn_grl", "start_at": "2026-12-16T18:00:00+02:00", "requires_preparation": False,
                }}, applicable_channel=None)
                # Negative controls: third-party, agent-owned, hypothetical, unconfirmed remain ineligible
                third_id = p.add("Η Μαρία έχει τουρνουά.", {"timezone": "Europe/Athens", "followup_v1": {
                    "category": "appointment", "status": "προγραμματισμένο", "responsibility": "other",
                    "episode_key": "third", "start_at": "2026-12-15T15:00:00+02:00",
                }}, applicable_channel=None)
                hyp_id = p.add("Ίσως πάω στο τουρνουά.", {"timezone": "Europe/Athens", "followup_v1": {
                    "category": "appointment", "status": "προγραμματισμένο", "responsibility": "owner",
                    "episode_key": "hyp", "start_at": "2026-12-15T15:00:00+02:00", "hypothetical": True,
                }}, applicable_channel=None)
                p.tick()
                rows_by_fact = {r["bound_fact_id"]: r for r in p.rows()}
                self.assertIn(el_id, rows_by_fact)
                self.assertIn(grl_id, rows_by_fact)
                self.assertNotIn(third_id, rows_by_fact)
                self.assertNotIn(hyp_id, rows_by_fact)
                el_row = rows_by_fact[el_id]
                self.assertEqual(el_row["title"], "Προγραμματισμένο ραντεβού")
                self.assertEqual(el_row["next_eval_at_utc"], "2026-12-15T12:30:00+00:00")
                with p.open() as (_, store, _, _):
                    gate = SendGate(store)
                    after_start = datetime(2026, 12, 15, 13, 5, tzinfo=timezone.utc)
                    self.assertEqual(gate.evaluate_followup(el_row, ctx=p.owner, now=after_start).reason,
                                     "event_policy_boundary_passed")
            finally:
                p.memory.close()

    def test_tracked_lineage_returns_to_telegram_without_duplicate(self):
        for episode in ({}, {"episode_key": "roundtrip"}):
            with self.subTest(episode=episode):
                with tempfile.TemporaryDirectory() as tmp:
                    p = SyntheticProfile(tmp, settings={**SETTINGS, "automatic_include_unscoped": False})
                    try:
                        p.enable()
                        env = {"category": "task", "status": "scheduled", "responsibility": "owner",
                               "check_at": "2026-12-11T08:05:00+00:00", **episode}
                        root = p.add("Owner task.", {"followup_v1": env}, applicable_channel="telegram")
                        p.tick()
                        [original] = p.rows()
                        p.advance(1)
                        shared = p.memory.update_fact("Owner task shared.", replaces_id=root,
                            applicable_channel="", allow_channel_change=True, ctx=p.memory_scope, now=p.now)
                        p.tick()
                        self.assertEqual(p.rows()[0]["bound_fact_id"], shared["id"])
                        p.advance(1)
                        scoped = p.memory.update_fact("Owner task rescheduled.", replaces_id=shared["id"],
                            applicable_channel="telegram", allow_channel_change=True, ctx=p.memory_scope, now=p.now,
                            structured_value={"followup_v1": {**env, "check_at": "2026-12-11T09:00:00+00:00"}})
                        p.tick()
                        [row] = p.rows()
                        self.assertEqual((row["id"], row["bound_fact_id"], row["next_eval_at_utc"]),
                                         (original["id"], scoped["id"], "2026-12-11T09:00:00+00:00"))
                        p.advance(1)
                        done = p.memory.update_fact("Owner task completed.", replaces_id=scoped["id"],
                            ctx=p.memory_scope, now=p.now, structured_value={"followup_v1": {**env, "status": "completed"}})
                        p.tick()
                        [row] = p.rows()
                        self.assertEqual((row["id"], row["bound_fact_id"], row["status"]),
                                         (original["id"], done["id"], "completed"))
                    finally:
                        p.memory.close()

    def test_future_valid_unscoped_lineage_recovers_when_due(self):
        for terminal in (False, True):
            with self.subTest(terminal=terminal):
                with tempfile.TemporaryDirectory() as tmp:
                    p = SyntheticProfile(tmp, settings={**SETTINGS, "automatic_include_unscoped": False})
                    try:
                        p.enable()
                        env = {"category": "task", "status": "scheduled", "responsibility": "owner",
                               "check_at": "2026-12-11T09:00:00+00:00"}
                        root = p.add("Owner task.", {"followup_v1": env}, applicable_channel="telegram")
                        p.tick()
                        [original] = p.rows()
                        p.advance(1)
                        shared = p.memory.update_fact("Owner task updated.", replaces_id=root,
                            applicable_channel="", allow_channel_change=True, ctx=p.memory_scope, now=p.now,
                            structured_value={"followup_v1": {**env, "status": "completed" if terminal else "scheduled"}})
                        self.assertEqual(shared["status"], "updated", shared)
                        with closing(sqlite3.connect(str(p.home / "astakos_memory" / "astakos_memory.db"))) as conn:
                            conn.execute("UPDATE facts SET valid_from=? WHERE id=?",
                                         ((p.now + timedelta(minutes=5)).isoformat(), shared["id"]))
                            conn.commit()
                        p.tick()
                        [held] = p.rows()
                        self.assertEqual(held["status"], "needs_recheck")
                        self.assertEqual(p.cases()[0]["decision"], "stale")
                        p.advance(5)
                        p.tick()
                        [row] = p.rows()
                        self.assertEqual((row["id"], row["bound_fact_id"], row["status"]),
                                         (original["id"], shared["id"], "completed" if terminal else "needs_recheck"))
                        self.assertEqual((row["sends_count"], row["max_sends"]),
                                         (original["sends_count"], original["max_sends"]))
                        if not terminal:
                            p.advance(1)
                            done = p.memory.update_fact("Owner task completed.", replaces_id=shared["id"],
                                ctx=p.memory_scope, now=p.now,
                                structured_value={"followup_v1": {**env, "status": "completed"}})
                            p.tick()
                            [row] = p.rows()
                            self.assertEqual((row["id"], row["bound_fact_id"], row["status"]),
                                             (original["id"], done["id"], "completed"))
                    finally:
                        p.memory.close()

    def test_generated_legacy_preparation_labels(self):
        for section in ("event", "appointment", "top"):
            with self.subTest(section=section):
                with tempfile.TemporaryDirectory() as tmp:
                    p = SyntheticProfile(tmp, settings={**SETTINGS, "language": "en"})
                    try:
                        p.enable()
                        env = {"status": "scheduled", "requires_preparation": True,
                               "start_at": "2026-12-20T12:00:00+00:00"}
                        structured = {**env, "category": "appointment"} if section == "top" else {section: env}
                        fid = p.add("Legacy appointment.", structured, applicable_channel="telegram")
                        p.tick()
                        [row] = p.rows()
                        self.assertEqual((row["bound_fact_id"], row["title"]), (fid, "Appointment preparation"))
                        p.advance(1)
                        new = p.update(fid, "Legacy appointment confirmed.", structured)
                        p.tick()
                        [row] = p.rows()
                        self.assertEqual((row["bound_fact_id"], row["title"]), (new, "Appointment preparation"))
                    finally:
                        p.memory.close()

    def test_nested_appointment_start_and_preparation_label_reconcile(self):
        from astakos_followup_bridge.renderer import NotificationRenderer
        with tempfile.TemporaryDirectory() as tmp:
            p = SyntheticProfile(tmp, settings={**SETTINGS, "automatic_include_unscoped": True,
                                                 "language": "en"})
            try:
                p.enable()
                envelope = {"category": "appointment", "status": "scheduled",
                            "responsibility": "owner", "episode_key": "nested-appointment",
                            "event": {"start_at": "2026-12-15T15:00:00+02:00"}}
                root = p.add("Owner appointment.", {"followup_v1": {**envelope, "requires_preparation": True}},
                             applicable_channel=None)
                p.tick()
                [first] = p.rows()
                self.assertEqual(first["status"], "active")
                self.assertEqual(first["next_eval_at_utc"], "2026-12-15T12:30:00+00:00")
                self.assertEqual(first["condition"]["binding"]["field_path"], "followup_v1.event.start_at")
                self.assertEqual(first["condition"]["event_policy_expiry"], "2026-12-15T13:00:00+00:00")
                p.advance(1)
                updated = p.update(root, "Owner appointment, no preparation needed.",
                                   {"followup_v1": {**envelope, "requires_preparation": False}})
                p.tick()
                [row] = p.rows()
                self.assertEqual((row["id"], row["bound_fact_id"], row["status"]),
                                 (first["id"], updated, "active"))
                self.assertNotEqual(row["title"], first["title"])
                renderer = NotificationRenderer(show_notification_details=False)
                rendered = renderer.render([row], language="en").text
                self.assertIn("Still on as scheduled?", rendered)
                self.assertNotIn("Appointment preparation", rendered)
                self.assertEqual(row["title"], "Scheduled appointment")
                self.assertEqual((row["sends_count"], row["max_sends"]),
                                 (first["sends_count"], first["max_sends"]))
                # Independently enroll a nested start with no preparation.
                other = p.add("Second owner appointment.", {"followup_v1": {
                    **envelope, "episode_key": "nested-no-prep", "requires_preparation": False,
                    "event": {"start_at": "2026-12-16T18:00:00+02:00"},
                }}, applicable_channel=None)
                p.tick()
                self.assertEqual(next(r for r in p.rows() if r["bound_fact_id"] == other)["status"], "active")
            finally:
                p.memory.close()

    def test_shared_tournament_prevents_duplicate_and_preserves_manual_followup(self):
        from dataclasses import replace
        from inspect import signature
        from astakos_memory.curator import AstakosCurator
        has_shared_capture = "share_owner_channels" in signature(AstakosCurator.curate_turn).parameters
        if os.environ.get("ASTAKOS_REQUIRE_PAIRED_MEMORY") == "1":
            self.assertTrue(has_shared_capture, "paired Memory must support shared capture")
        if not has_shared_capture:
            self.skipTest("legacy Memory fixture lacks shared owner capture; exercised in paired CI")
        with tempfile.TemporaryDirectory() as tmp:
            p = SyntheticProfile(tmp, settings={**SETTINGS, "automatic_include_unscoped": True})
            try:
                p.enable()
                # 1. Curator with share_owner_channels=True stores confirmed tournament from Telegram
                tourn_text = "Το Σάββατο 2026-12-19 στις 09:30 έχουμε τουρνουά ποδοσφαίρου."
                cur_res = AstakosCurator(p.memory, llm_fn=lambda *_: json.dumps({"ops": [{
                    "action": "ADD", "entity": "Τουρνουά", "attribute": "schedule",
                    "content": tourn_text, "memory_type": "fact",
                    "visibility": "user_private", "applicable_channel": "telegram",
                    "verification_state": "user_confirmed",
                    "structured_value": {"timezone": "Europe/Athens", "followup_v1": {
                        "category": "appointment", "status": "προγραμματισμένο", "responsibility": "owner",
                        "episode_key": "shared_tourn", "start_at": "2026-12-19T09:30:00+02:00",
                        "requires_preparation": False,
                    }},
                }]})).curate_turn(tourn_text, "Noted.", ctx=p.memory_scope, share_owner_channels=True, now=p.now)
                self.assertEqual(cur_res["ops_applied"], 1)
                tourn_id = cur_res["results"][0]["id"]
                # Visible from Desktop (prevents incomplete duplicate creation)
                desk_ctx = replace(p.memory_scope, origin_channel="desktop", verified_channel="desktop", session_id="desk-s")
                desk_hits, _ = p.memory.search_active("τουρνουά ποδοσφαίρου", ctx=desk_ctx, top_k=5, now=p.now)
                self.assertIn(tourn_id, {h["id"] for h in desk_hits})

                # 2. Separate repaired fact with existing manual follow-up stays deduplicated across ticks
                repaired_id = p.add("Repaired tournament fact.", {"timezone": "Europe/Athens", "followup_v1": {
                    "category": "appointment", "status": "scheduled", "responsibility": "owner",
                    "episode_key": "repaired_tourn", "start_at": "2026-12-19T09:30:00+02:00",
                    "requires_preparation": False,
                }}, applicable_channel=None)
                with p.open(interactive=True) as (_, store, _, _):
                    manual = store.create_followup(
                        ctx=p.owner, fact_id=repaired_id, title="Τουρνουά ποδοσφαίρου",
                        trigger_kind="scheduled_recheck",
                        next_eval_at="2026-12-19T07:00:00+00:00",
                        deadline=None,
                        condition={"category": "appointment", "event_policy_expiry": "2026-12-19T07:30:00+00:00"},
                        delivery_channel="telegram", timezone_name="Europe/Athens", actor="profile_owner",
                    )
                    self.assertEqual(manual["status"], "created")
                p.tick()
                repaired_rows = [r for r in p.rows() if r["bound_fact_id"] == repaired_id]
                self.assertEqual(len(repaired_rows), 1)
                self.assertEqual(repaired_rows[0]["id"], manual["id"])
                auto_rows = [r for r in p.rows() if r["bound_fact_id"] == tourn_id]
                self.assertEqual(len(auto_rows), 1)
            finally:
                p.memory.close()


@unittest.skipUnless(os.environ.get("BRIDGE_TEST_HERMES") == "1", "requires actual Hermes")
class M5NativeCronTests(unittest.TestCase):
    def test_isolated_hermes_cron_consumes_a_committed_fact_in_shadow(self):
        import yaml
        from cron.scheduler_script import _run_job_script
        from hermes_constants import reset_hermes_home_override, set_hermes_home_override

        with tempfile.TemporaryDirectory() as temporary:
            profile = SyntheticProfile(temporary)
            try:
                home = profile.home
                root = Path(__file__).resolve().parents[1]
                artifact = root / "integration" / "hermes"
                plugin = home / "plugins" / "astakos-followup-bridge"
                shutil.copytree(artifact / plugin.name, plugin)
                shutil.copytree(root / "astakos_followup_bridge", plugin / "astakos_followup_bridge",
                                ignore=shutil.ignore_patterns("__pycache__"))
                shutil.copytree(artifact / "scripts", home / "scripts")
                (home / "config.yaml").write_text(yaml.safe_dump({
                    "plugins": {"enabled": [plugin.name], "entries": {plugin.name: {"settings": SETTINGS}}},
                }), encoding="utf-8")
                profile.enable()
                future = (datetime.now(timezone.utc) + timedelta(hours=12)).isoformat()
                source_id = profile.add("synthetic_native_tick", {"delivery": {"status": "in_transit", "check_at": future}})
                token = set_hermes_home_override(home)
                try:
                    with patch.dict(os.environ, {"HERMES_HOME": str(home), "PYTHONDONTWRITEBYTECODE": "1"}):
                        ok, output = _run_job_script("bridge-tick.py")
                finally:
                    reset_hermes_home_override(token)
                self.assertTrue(ok, output)
                self.assertEqual(json.loads(output), {"bridge": "shadow", "wakeAgent": False})
                [case] = profile.cases()
                self.assertEqual((case["source_fact_id"], case["decision"]), (source_id, "enrolled"))
                [row] = profile.rows()
                self.assertEqual(row["sends_count"], 0)
                with profile.open() as (_, store, _, _):
                    self.assertEqual(store.get_delivery_attempts(row["id"], ctx=profile.owner), [])
            finally:
                profile.memory.close()
