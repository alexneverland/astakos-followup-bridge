"""M4 integration coverage. All paths, facts, providers and transports are isolated."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, redirect_stdout
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from io import StringIO
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from threading import Event
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from astakos_followup_bridge import BridgeAccessContext
from astakos_followup_bridge.companion import CHANNELS, Companion, PLUGIN_ID, SetupNeeded
from astakos_followup_bridge.delivery import HermesCliTransport, ParsedTransportResult
from astakos_followup_bridge.hermes_cron import (
    _reconcile_windows_venv_overlay, execute, hermes_model, provision, script_main,
)
from astakos_followup_bridge.hermes_plugin import JOB_NAME, TOOLS, register, run_tool, run_command
from astakos_followup_bridge.review import ProviderInitError, ReviewQueue, canonical
from tests.test_delivery_m3 import (
    AstakosAccessContext, AstakosStore, _MockTransport, _SyntheticEmbedder,
    _create_synthetic_autonomous_db,
)

SETTINGS = {"owner_id": "owner_1", "channel": "telegram", "recipient": "555000111", "cron_enabled": True}
KEY = "agent:main:telegram:dm:555000111"


class M4CompanionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name).resolve()
        self.now = datetime(2026, 12, 11, 8, 0, tzinfo=timezone.utc)
        path = self.home / "astakos_memory"
        path.mkdir()
        (path / "owner-links.json").write_text(json.dumps({
            "telegram": {"555000111": "owner_1", "999000222": "owner_2"},
        }), encoding="utf-8")
        self.config = Companion.load(self.home, SETTINGS.get)
        self.owner = self.config.interactive_context("telegram", "dm", "555000111", KEY, "555000111")
        self.memory_scope = AstakosAccessContext(
            profile_id=self.config.profile_id, user_id="owner_1",
            origin_channel="telegram", verified_channel="telegram",
        )
        self.memory = AstakosStore(path / "astakos_memory.db", _SyntheticEmbedder(), profile_id=self.config.profile_id)
        self.addCleanup(self.memory.close)

    def advance(self, minutes):
        self.now += timedelta(minutes=minutes)

    def create(self, slot="package", enroll=True, applicable_channel=None, dependency=None, condition=None):
        fact = self.memory.add_fact(
            f"Private source transcript for {slot}", ctx=self.memory_scope, slot_key=slot,
            entity="SSD", attribute="status", visibility="user_private",
            applicable_channel=applicable_channel, now=self.now - timedelta(hours=1),
        )
        with self.config.open() as (store, reconciler, runner):
            row = store.create_followup(
                ctx=self.owner, fact_id=fact["id"], next_eval_at=self.now.isoformat(),
                delivery_channel="telegram", title="Παραλαβή SSD από courier", trigger_kind="waiting_external",
                dependency_followup_id=dependency, condition=condition, now=self.now,
            )
            self.assertEqual(row["status"], "created", row)
            if enroll:
                result = run_command(f"enroll {row['id']}", self.config, self.owner, store, reconciler, runner)
                self.assertEqual(result["status"], "transitioned", result)
        return fact["id"], row["id"]

    @contextmanager
    def queue(self):
        with self.config.open() as (store, reconciler, runner):
            runner.transport = _MockTransport()
            yield ReviewQueue(self.config, self.config.cron_context(), store, reconciler, runner, lambda: self.now,
                              policy_loader=lambda: self.config)

    def enable_live(self):
        self.config = replace(self.config, live_delivery_enabled=True)
        with self.config.open() as (store, reconciler, runner):
            self.assertEqual(run_command("live on", self.config, self.owner, store, reconciler, runner),
                             {"status": "live"})

    def test_continuous_requires_separate_ceiling_and_owner_activation(self):
        self.enable_live()
        with self.queue() as queue:
            old_grant = self.config.live_grant(queue.store)
            self.assertEqual(run_command("live continuous", self.config, self.owner,
                                         queue.store, queue.reconciler, queue.runner),
                             {"status": "continuous_ceiling_disabled"})
            self.assertEqual(self.config.live_grant(queue.store), old_grant)
        self.config = replace(self.config, continuous_delivery_enabled=True)
        with self.queue() as queue:
            self.assertFalse(self.config.live_grant(queue.store))
            with self.assertRaises(PermissionError):
                self.config.set_live(queue.store, replace(self.owner, owner_user_id="owner_2"),
                                     enabled=True, continuous=True)
            self.assertEqual(run_command("live on", self.config, self.owner,
                                         queue.store, queue.reconciler, queue.runner), {"status": "live"})
            self.assertFalse(self.config.live_status(queue.store)["continuous"])
            self.assertEqual(run_command("live continuous", self.config, self.owner,
                                         queue.store, queue.reconciler, queue.runner),
                             {"status": "live", "continuous": True})
            grant = self.config.live_grant(queue.store)
            self.assertEqual(run_command("live continuous", self.config, self.owner,
                                         queue.store, queue.reconciler, queue.runner),
                             {"status": "live", "continuous": True})
            self.assertEqual(self.config.live_grant(queue.store), grant)
            self.assertTrue(self.config.live_status(queue.store)["continuous"])
            self.assertIsNone(self.config.live_status(queue.store)["pilot_remaining_dms"])
            self.assertFalse(replace(self.config, continuous_delivery_enabled=False).live_grant(queue.store))
            self.assertFalse(replace(self.config, live_delivery_enabled=False).live_grant(queue.store))
            self.assertFalse(replace(self.config, cron_enabled=False).live_grant(queue.store))
            self.assertFalse(replace(self.config, language="en").live_grant(queue.store))
            self.assertEqual(run_command("live off", self.config, self.owner,
                                         queue.store, queue.reconciler, queue.runner), {"status": "shadow"})
            self.assertFalse(self.config.live_grant(queue.store))
            self.assertEqual(run_command("live on", self.config, self.owner,
                                         queue.store, queue.reconciler, queue.runner), {"status": "live"})
            self.assertFalse(self.config.live_status(queue.store)["continuous"])
        with self.assertRaises(SetupNeeded):
            Companion.load(self.home, {**SETTINGS, "continuous_delivery_enabled": "true"}.get)

    def test_notification_details_opt_in_requires_new_live_grant(self):
        self.enable_live()
        with self.queue() as queue:
            old_grant = self.config.live_grant(queue.store)
            self.assertTrue(old_grant)
            self.assertFalse(queue.runner.renderer.show_notification_details)
            enabled = replace(self.config, show_notification_details=True)
            self.assertFalse(enabled.live_grant(queue.store))
            self.assertEqual(enabled.set_live(queue.store, self.owner, enabled=True), {"status":"live"})
            self.assertTrue(enabled.live_grant(queue.store))
            self.assertNotEqual(enabled.live_grant(queue.store), old_grant)
            self.assertFalse(self.config.live_grant(queue.store))
        with self.assertRaises(SetupNeeded):
            Companion.load(self.home, {**SETTINGS, "show_notification_details":"true"}.get)

    def test_notification_question_opt_in_requires_fresh_grant(self):
        self.config = replace(self.config, show_notification_details=True)
        self.enable_live()
        with self.queue() as queue:
            self.assertTrue(self.config.live_grant(queue.store))
            enabled = replace(self.config, show_notification_questions=True)
            self.assertFalse(enabled.live_grant(queue.store))
            self.assertEqual(enabled.set_live(queue.store, self.owner, enabled=True), {"status":"live"})
            self.assertTrue(enabled.live_grant(queue.store))
        with self.assertRaises(SetupNeeded):
            Companion.load(self.home, {**SETTINGS, "show_notification_questions":True}.get)

    def test_continuous_dispatch_rotates_grant_and_fences_old_checkpoint(self):
        self.config = replace(self.config, live_delivery_enabled=True, continuous_delivery_enabled=True)
        with self.queue() as queue:
            self.config.set_live(queue.store, self.owner, enabled=True, continuous=True)
            grant = self.config.live_grant(queue.store)
            queue.store.set_kv("synthetic_checkpoint", "generation1")
            self.assertFalse(self.config.authorize_dispatch(queue.store, grant,
                             checkpoint=("synthetic_checkpoint", "stale")))
            self.assertEqual(self.config.live_grant(queue.store), grant)
            self.assertTrue(self.config.authorize_dispatch(queue.store, grant,
                            checkpoint=("synthetic_checkpoint", "generation1")))
            next_grant = self.config.live_grant(queue.store)
            self.assertTrue(next_grant)
            self.assertNotEqual(next_grant, grant)
            self.assertFalse(self.config.authorize_dispatch(queue.store, grant,
                             checkpoint=("synthetic_checkpoint", "generation1")))
            self.config.set_live(queue.store, self.owner, enabled=False)
            self.assertFalse(self.config.authorize_dispatch(queue.store, next_grant,
                             checkpoint=("synthetic_checkpoint", "generation1")))

    def test_continuous_kill_switch_after_claim_blocks_real_dispatch(self):
        _, fid = self.create()
        self.config = replace(self.config, live_delivery_enabled=True, continuous_delivery_enabled=True)
        with self.queue() as queue:
            self.config.set_live(queue.store, self.owner, enabled=True, continuous=True)
        with self.queue() as queue:
            mark = queue.store.mark_owner_reservation_dispatched
            def revoke(**kwargs):
                result = mark(**kwargs)
                self.config.set_live(queue.store, self.owner, enabled=False)
                return result
            with patch.object(queue.store, "mark_owner_reservation_dispatched", side_effect=revoke):
                self.assertEqual(queue.review(queue.wake(), lambda _: canonical({fid: {"action": "send"}})),
                                 "aborted_pre_send")
            self.assertEqual(queue.runner.transport.calls, [])
            self.assertEqual(queue.store.get_followup(fid, ctx=self.owner)["sends_count"], 0)

    def test_continuous_uncertain_transport_quarantines_item_not_grant(self):
        _, fid = self.create()
        self.config = replace(self.config, live_delivery_enabled=True, continuous_delivery_enabled=True)
        with self.queue() as queue:
            self.config.set_live(queue.store, self.owner, enabled=True, continuous=True)
        with self.queue() as queue:
            queue.runner.transport = _MockTransport(lambda _: ParsedTransportResult(
                outcome="uncertain", error_code="timeout"))
            self.assertEqual(queue.review(queue.wake(), lambda _: canonical({fid: {"action": "send"}})),
                             "uncertain")
            self.assertEqual(len(queue.runner.transport.calls), 1)
            self.assertEqual(queue.store.get_followup(fid, ctx=self.owner)["status"], "uncertain_sent")
            self.assertTrue(self.config.live_status(queue.store)["continuous"])
        self.advance(90)
        with self.queue() as queue:
            self.assertFalse(queue.shadow(self.now).would_send_followup_ids)
            self.assertEqual(len(queue.store.get_delivery_attempts(fid, ctx=self.owner)), 1)

    def test_live_tick_sends_only_approved_ids_despite_autonomous_cooldown(self):
        _, approved = self.create(slot="approved")
        _, skipped = self.create(slot="skipped")
        self.enable_live()
        auto = self.home / "plugin-data" / "hermes-autonomous"
        auto.mkdir()
        _create_synthetic_autonomous_db(auto / "followups.db", last_send=self.now.timestamp(),
                                        active_subjects=["Παραλαβή SSD από courier"])
        model = Mock(return_value=canonical({approved: {"action": "send"}, skipped: {"action": "skip"}}))
        with (
            patch("astakos_followup_bridge.hermes_cron.runtime_config", return_value=self.config),
            patch("astakos_followup_bridge.review.datetime", wraps=datetime) as clock,
            patch.object(HermesCliTransport, "send", return_value=ParsedTransportResult(
                outcome="sent", message_id="tg_test_42",
            )) as send,
        ):
            clock.now.return_value = self.now
            self.assertEqual(execute("tick", self.home, model=model), {"wakeAgent": False})
            self.assertEqual(execute("tick", self.home, model=model), {"wakeAgent": False})
            send.assert_called_once()
            self.assertEqual(send.call_args.kwargs["target"], "telegram:555000111")
            self.assertTrue(send.call_args.kwargs["message"].startswith("Astakos · "))
        model.assert_called_once()
        with self.queue() as queue:
            row = queue.store.get_followup(approved, ctx=self.owner)
            self.assertEqual((row["sends_count"], row["last_sent_msg_id"]), (1, "tg_test_42"))
            self.assertEqual(queue.store.get_delivery_attempts(skipped, ctx=self.owner), [])
            self.assertEqual(queue.store.get_last_send_ts(self.owner.profile_id, self.owner.owner_user_id),
                             self.now.timestamp())
            _, state = queue.read()
            self.assertEqual(state["items"][skipped]["ready"], int(self.now.timestamp()) + 86400)
            self.assertEqual(self.config.set_live(queue.store, self.owner, enabled=True),
                             {"status": "pilot_exhausted"})
        self.advance(90)
        _, later = self.create(slot="later")
        with self.queue() as queue:
            self.assertEqual(queue.review(queue.wake(), lambda _: canonical({later: {"action": "send"}})),
                             "reviewed")
            self.assertEqual(queue.runner.transport.calls, [])

    def test_live_requires_owner_grant_and_denies_foreign_owner(self):
        _, fid = self.create()
        self.config = replace(self.config, live_delivery_enabled=True)
        with self.queue() as queue:
            foreign = replace(self.owner, owner_user_id="owner_2")
            with self.assertRaises(PermissionError):
                self.config.set_live(queue.store, foreign, enabled=True)
            self.assertEqual(queue.review(queue.wake(), lambda _: canonical({fid: {"action": "send"}})),
                             "reviewed")
            self.assertEqual(queue.runner.transport.calls, [])

    def test_live_dispatch_rechecks_kill_switch_source_and_expiry_after_claim(self):
        self.enable_live()
        for scenario in ("revoked", "source_changed", "expired"):
            with self.subTest(scenario=scenario):
                expiry = (self.now + timedelta(seconds=1)).isoformat() if scenario == "expired" else None
                fact_id, fid = self.create(slot=scenario, condition={"event_policy_expiry": expiry} if expiry else None)
                with self.queue() as queue:
                    mark = queue.store.mark_owner_reservation_dispatched

                    def interrupt(**kwargs):
                        result = mark(**kwargs)
                        if scenario == "revoked":
                            self.config.set_live(queue.store, self.owner, enabled=False)
                        elif scenario == "source_changed":
                            updated = self.memory.update_fact(
                                "Synthetic source revision changed", ctx=self.memory_scope,
                                replaces_id=fact_id, now=self.now,
                            )
                            self.assertEqual(updated["status"], "updated")
                        else:
                            self.now += timedelta(seconds=2)
                        return result

                    with patch.object(queue.store, "mark_owner_reservation_dispatched", side_effect=interrupt):
                        self.assertEqual(queue.review(queue.wake(), lambda _: canonical({fid: {"action": "send"}})),
                                         "aborted_pre_send")
                    self.assertEqual(queue.runner.transport.calls, [])
                    [attempt] = queue.store.get_delivery_attempts(fid, ctx=self.owner)
                    self.assertEqual(attempt["status"], "failed")
                    self.assertEqual(queue.store.get_followup(fid, ctx=self.owner)["sends_count"], 0)
                    run_command(f"cancel {fid}", self.config, self.owner, queue.store, queue.reconciler, queue.runner)
                if scenario == "revoked":
                    self.enable_live()

    def test_concurrent_live_review_consumes_once_and_quarantines_uncertain_transport(self):
        _, fid = self.create()
        self.enable_live()
        entered, finish = Event(), Event()
        def model(_):
            entered.set()
            self.assertTrue(finish.wait(5))
            return canonical({fid: {"action": "send"}})

        with self.queue() as first, self.queue() as second, ThreadPoolExecutor(max_workers=1) as pool:
            first.runner.transport = _MockTransport(lambda _: ParsedTransportResult(
                outcome="uncertain", error_code="timeout",
            ))
            signal = first.wake()
            running = pool.submit(first.review, signal, model)
            try:
                self.assertTrue(entered.wait(5))
                self.assertEqual(second.review(second.wake(), Mock(side_effect=AssertionError)), "idle")
            finally:
                finish.set()
            self.assertEqual(running.result(timeout=5), "uncertain")
            self.assertEqual(len(first.runner.transport.calls), 1)
            self.assertEqual(second.runner.transport.calls, [])
            self.assertEqual(second.store.get_followup(fid, ctx=self.owner)["status"], "uncertain_sent")
            self.assertEqual(second.review(signal, Mock(side_effect=AssertionError)), "idle")
            self.assertTrue(self.config.live_status(second.store)["pilot_exhausted"])

    def test_kill_switch_abort_can_receive_a_fresh_review_after_rearm(self):
        _, fid = self.create()
        self.enable_live()
        with self.queue() as queue:
            signal = queue.wake()
            mark = queue.store.mark_owner_reservation_dispatched

            def kill_before_transport(**kwargs):
                result = mark(**kwargs)
                self.config.set_live(queue.store, self.owner, enabled=False)
                return result

            model = Mock(return_value=canonical({fid: {"action": "send"}}))
            with patch.object(queue.store, "mark_owner_reservation_dispatched", side_effect=kill_before_transport):
                self.assertEqual(queue.review(signal, model), "aborted_pre_send")
            self.assertEqual(queue.runner.transport.calls, [])
            self.assertEqual(self.config.set_live(queue.store, self.owner, enabled=True), {"status": "live"})
            self.advance(5)
            fresh = queue.wake()
            self.assertNotEqual(fresh, signal)
            self.assertEqual(queue.review(signal, model), "idle")
            self.assertEqual(queue.review(fresh, model), "sent")
            self.assertEqual(model.call_count, 2)
            self.assertEqual(len(queue.runner.transport.calls), 1)

    def test_live_respects_bridge_cooldown_and_quiet_hours(self):
        self.now = self.now.replace(hour=21)  # 23:00 in Athens
        _, fid = self.create()
        self.enable_live()
        with self.queue() as queue:
            self.assertEqual(queue.wake(), "held night")
            self.advance(9 * 60)  # 08:00 local
            queue.store.set_last_send_ts(self.owner.profile_id, self.owner.owner_user_id, self.now.timestamp())
            self.assertEqual(queue.wake(), "held cooling")
            self.advance(90)
            self.assertEqual(queue.review(queue.wake(), lambda _: canonical({fid: {"action": "send"}})), "sent")

    def test_zero_cooldown_and_midnight_quiet_hours_require_fresh_live_consent(self):
        self.enable_live()
        with self.config.open() as (store, _, _):
            self.assertTrue(self.config.live_grant(store))
        settings = {**SETTINGS, "live_delivery_enabled": True,
                    "continuous_delivery_enabled": True,
                    "quiet_start_hour": 0, "quiet_end_hour": 8, "cooldown_minutes": 0}
        self.config = Companion.load(self.home, settings.get)
        self.assertEqual(self.config.gate_policy.cooldown_minutes, 0)
        for invalid in (-1, True, "0", None):
            with self.assertRaises(SetupNeeded):
                Companion.load(self.home, {**settings, "cooldown_minutes": invalid}.get)
        self.now = self.now.replace(hour=21, minute=50)
        _, first = self.create("first_zero_cd")
        with self.config.open() as (store, _, _):
            self.assertFalse(self.config.live_grant(store))
            self.assertEqual(self.config.set_live(store, self.owner, enabled=True,
                                                 continuous=True),
                             {"status": "live", "continuous": True})
        with self.queue() as queue:
            self.assertEqual(queue.review(queue.wake(), lambda _: canonical({first: {"action": "send"}})), "sent")
            self.assertEqual(len(queue.runner.transport.calls), 1)
        self.advance(5)
        _, second = self.create("second_zero_cd")
        with self.queue() as queue:
            self.assertEqual(queue.review(queue.wake(), lambda _: canonical({second: {"action": "send"}})), "sent")
            self.assertEqual(len(queue.runner.transport.calls), 1)
            self.assertEqual(queue.store.get_followup(first, ctx=self.owner)["sends_count"], 1)
            self.assertEqual(queue.store.get_followup(second, ctx=self.owner)["sends_count"], 1)
        self.advance(5)
        _, third = self.create("third_zero_cd")
        with self.queue() as queue:
            self.assertEqual(queue.wake(), "held night")
            self.assertEqual(queue.runner.transport.calls, [])
            self.advance(8 * 60)
            self.assertEqual(queue.review(queue.wake(), lambda _: canonical({third: {"action": "send"}})), "sent")
            self.assertEqual(len(queue.runner.transport.calls), 1)
            for fid in (first, second, third):
                self.assertEqual(len(queue.store.get_delivery_attempts(fid, ctx=self.owner)), 1)

    def test_live_followup_change_after_consumption_fences_lease(self):
        _, fid = self.create()
        self.enable_live()
        with self.queue() as queue:
            claim = queue.store.claim_due_followup

            def change_schedule(*args, **kwargs):
                result = queue.store.transition_status(
                    fid, "active", ctx=self.owner, actor="tester",
                    deadline_utc=(self.now + timedelta(hours=4)).isoformat(), now=self.now,
                )
                self.assertEqual(result["status"], "transitioned")
                return claim(*args, **kwargs)

            with patch.object(queue.store, "claim_due_followup", side_effect=change_schedule):
                self.assertEqual(queue.review(queue.wake(), lambda _: canonical({fid: {"action": "send"}})),
                                 "aborted_pre_send")
            self.assertEqual(queue.runner.transport.calls, [])
            self.assertEqual(queue.store.get_delivery_attempts(fid, ctx=self.owner), [])

    def test_interactive_tools_create_view_update_resolve_and_cancel(self):
        from astakos_followup_bridge.hermes_plugin import validate_args

        for slot, close, expected in (("ready", "resolve", "completed"), ("retired", "cancel", "cancelled")):
            fact = self.memory.add_fact(
                "Synthetic delivery", ctx=self.memory_scope, slot_key=slot,
                visibility="user_private", now=self.now - timedelta(hours=1),
            )
            with self.config.open() as (store, _, runner):
                def tool(operation, args):
                    validate_args(operation, args)
                    return run_tool(operation, args, self.config, self.owner, store, runner)

                created = tool("create", {
                    "fact_id": fact["id"], "title": "Synthetic delivery", "trigger_kind": "waiting_external",
                    "next_eval_at": self.now.isoformat(),
                })
                self.assertEqual(created.get("status"), "created", created)
                fid = created["id"]
                self.assertEqual(tool("view", {"id": fid})["followup"]["title"], "Synthetic delivery")
                self.assertIsNot(store.get_followup(fid, ctx=self.owner)["condition"].get("bridge_m4_review"), True)
                update = tool("update", {"id": fid, "deadline": "2026-12-11T12:00:00+02:00"})
                self.assertEqual(update["status"], "transitioned")
                self.assertEqual(store.get_followup(fid, ctx=self.owner)["deadline_utc"], "2026-12-11T10:00:00+00:00")
                self.assertEqual(tool("update", {"id": fid, "clear_deadline": True})["status"], "transitioned")
                self.assertIsNone(store.get_followup(fid, ctx=self.owner)["deadline_utc"])
                self.assertEqual(tool(close, {"id": fid})["new_status"], expected)

    def test_manual_schedule_rejects_eta_as_expiry_and_reports_unenrolled(self):
        fact = self.memory.add_fact(
            "Synthetic confirmation", ctx=self.memory_scope, slot_key="test_schedule",
            visibility="user_private", now=self.now - timedelta(hours=1),
        )
        with self.config.open() as (store, _, runner):
            def tool(operation, args):
                return run_tool(operation, args, self.config, self.owner, store, runner)
            args = {"fact_id": fact["id"], "title": "Synthetic confirmation",
                    "trigger_kind": "waiting_external",
                    "next_eval_at": "2026-12-18T15:00:00+02:00"}
            for invalid in ("2026-12-17T10:00:00+02:00", "2026-12-18T13:00:00+00:00"):
                result = tool("create", {**args, "deadline": invalid})
                self.assertEqual(result, {"status": "rejected", "reason": "evaluation_at_or_after_deadline"})
            self.assertEqual(store.list_followups(ctx=self.owner), [])
            created = tool("create", args)
            self.assertEqual(created["status"], "created")
            self.assertIs(created["scheduled_review"], False)
            fid = created["id"]
            original = store.get_followup(fid, ctx=self.owner)
            result = tool("update", {"id": fid, "deadline": "2026-12-17T10:00:00+02:00"})
            self.assertEqual(result, {"status": "rejected", "reason": "evaluation_at_or_after_deadline"})
            self.assertEqual(store.get_followup(fid, ctx=self.owner), original)
            result = tool("update", {"id": fid, "deadline": "2026-12-20T00:00:00+02:00"})
            self.assertEqual(result["status"], "transitioned")
            result = tool("update", {"id": fid, "next_eval_at": "2026-12-21T00:00:00+02:00"})
            self.assertEqual(result["reason"], "evaluation_at_or_after_deadline")
            self.assertEqual(tool("cancel", {"id": fid})["new_status"], "cancelled")

    def test_model_resolution_proposal_is_typed_and_advisory(self):
        _, fid = self.create()
        with self.queue() as queue:
            decision = canonical({fid: {"action": "propose_resolution", "proposal": "confirm_outcome"}})
            self.assertEqual(queue.review(queue.wake(), lambda _: decision), "reviewed")
            self.assertEqual(queue.digest()["proposals"], {fid: "confirm_outcome"})
            self.assertEqual(queue.store.get_followup(fid, ctx=self.owner)["status"], "active")

    def test_idle_and_missing_enrollment_are_stable_across_ticks(self):
        self.create(enroll=False)
        with self.queue() as queue:
            self.assertEqual(queue.wake(), "quiet")
            self.advance(10)
            self.assertEqual(queue.wake(), "quiet")
            self.assertEqual(queue.digest()["authorized_followups"], [])

    def test_scheduler_fact_reader_denies_unbound_facts_for_same_owner(self):
        enrolled, _ = self.create(slot="enrolled")
        unbound, _ = self.create(slot="unenrolled", enroll=False)
        with self.queue() as queue:
            client = queue.runner.astakos_client
            self.assertIsNone(client.get_authorized_fact(enrolled, queue.ctx, delivery_channel="telegram", now=self.now))
            scope = queue.scoped_context(queue.rows())
            self.assertIsNotNone(client.get_authorized_fact(enrolled, scope, delivery_channel="telegram", now=self.now))
            self.assertIsNone(client.get_authorized_fact(unbound, scope, delivery_channel="telegram", now=self.now))
            self.assertIsNone(client.get_fact_lineage_snapshot(unbound, scope, delivery_channel="telegram"))
            log = client.read_curator_log_since(0, ctx=scope)
            self.assertNotIn(unbound, [entry["target_id"] for entry in log.entries])

    def test_cron_reconciles_verified_lineage_and_reschedules_athens_meeting(self):
        changes = {
            "ctx": self.memory_scope, "slot_key": "client.review", "entity": "ClientReview",
            "attribute": "schedule", "memory_type": "event",
        }
        original = self.memory.add_fact(
            "Meeting at 10:00", visibility="user_private",
            structured_value={"event": {"start_at": "2026-12-11T10:00:00+02:00"}},
            now=min(self.now, datetime.now(timezone.utc)) - timedelta(days=1), **changes,
        )
        with self.config.open() as (store, reconciler, runner):
            row = store.create_followup(
                ctx=self.owner, fact_id=original["id"], next_eval_at="2026-12-11T09:30:00+02:00",
                delivery_channel="telegram", title="Client review", trigger_kind="scheduled_recheck",
                condition={"binding": {"field_path": "event.start_at", "value_type": "datetime",
                                       "rule": "reschedule_event", "timezone": "UTC", "reminder_offset_minutes": -30}},
                now=self.now - timedelta(hours=1),
            )
            fid = row["id"]
            self.assertEqual(run_command(
                f"enroll {fid}", self.config, self.owner, store, reconciler, runner,
            )["status"], "transitioned")
        replacement = self.memory.update_fact(
            "Meeting moved to 11:30", replaces_id=original["id"], reschedule=True,
            replace_structured_value=True,
            structured_value={"event": {"start_at": "2026-12-11T11:30:00+02:00"}},
            valid_until="2026-12-11T11:30:00+02:00",
            now=self.now - timedelta(minutes=5), **changes,
        )
        self.assertEqual(replacement["status"], "updated", replacement)
        with self.queue() as queue:
            self.assertEqual(queue.wake(), "quiet")
            resolved = queue.store.get_followup(fid, ctx=self.owner)
            self.assertEqual(resolved["bound_fact_id"], replacement["id"])
            self.assertEqual(resolved["next_eval_at_utc"], "2026-12-11T09:00:00+00:00")
            self.advance(60)
            self.assertEqual(queue.wake(), f"review ids {fid} generation 1")

    def test_shadow_acknowledgment_survives_restart_without_delivery_state(self):
        _, fid = self.create()
        with self.queue() as queue:
            signal = queue.wake()
            self.assertEqual(signal, f"review ids {fid} generation 1")
            self.assertEqual(queue.wake(), signal)

            def model(payload):
                self.assertNotIn("Private source transcript", payload)
                self.assertNotIn("555000111", payload)
                self.assertEqual(json.loads(payload)["followups"][0]["id"], fid)
                return canonical({fid: {"action": "send"}})

            self.assertEqual(queue.review(signal, model), "reviewed")
            self.assertEqual(queue.runner.transport.calls, [])
            self.assertEqual(queue.store.get_delivery_attempts(fid, ctx=self.owner), [])
            self.assertEqual(queue.store.get_followup(fid, ctx=self.owner)["sends_count"], 0)
            self.assertIsNone(queue.store.get_last_send_ts(self.owner.profile_id, "owner_1"))
        with self.queue() as queue:
            model = Mock(side_effect=AssertionError("duplicate model evaluation"))
            self.assertEqual(queue.review(signal, model), "idle")
            self.assertEqual(queue.wake(), "quiet")
            self.assertEqual(queue.digest()["outcomes"], {fid: "would_send"})
            model.assert_not_called()

    def test_timeout_retry_and_malformed_backoff_with_durable_generation(self):
        _, fid = self.create()
        with self.queue() as queue:
            self.assertEqual(queue.review(queue.wake(), Mock(side_effect=TimeoutError("private"))), "provider_timeout")
        self.advance(4)
        with self.queue() as queue:
            self.assertEqual(queue.wake(), "held recheck")
            self.advance(1)
            retry = queue.wake()
            self.assertEqual(retry, f"retry ids {fid} generation 2")
            self.assertEqual(queue.wake(), retry)
            self.assertEqual(queue.review(retry, lambda _: '{"unexpected":{}}'), "malformed")
        self.advance(14)
        with self.queue() as queue:
            self.assertEqual(queue.wake(), "held recheck")
            self.advance(1)
            self.assertEqual(queue.wake(), f"retry ids {fid} generation 3")

    def test_model_process_crash_and_expired_completion(self):
        class ProcessCrash(BaseException):
            pass

        _, fid = self.create()
        with self.queue() as queue:
            initial = queue.wake()
            with self.assertRaises(ProcessCrash):
                queue.review(initial, Mock(side_effect=ProcessCrash))
        self.advance(1)
        with self.queue() as queue:
            self.assertEqual(queue.wake(), initial)
            self.assertEqual(queue.review(initial, Mock()), "idle")
        self.advance(1)
        with self.queue() as queue:
            self.assertEqual(queue.wake(), "held recheck")
        self.advance(3)
        with self.queue() as queue:
            self.assertEqual(queue.wake(), f"retry ids {fid} generation 2")

    def test_two_process_handles_can_only_claim_one_generation(self):
        _, fid = self.create()
        with self.queue() as queue:
            signal = queue.wake()
        calls = Mock(return_value=canonical({fid: {"action": "skip"}}))

        def worker():
            with self.queue() as queue:
                return queue.review(signal, calls)

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: worker(), range(2)))
        self.assertEqual(outcomes.count("reviewed"), 1)
        self.assertEqual(calls.call_count, 1)

    def test_rejects_bad_snooze_duplicate_ids_and_model_supplied_text(self):
        _, fid = self.create()
        with self.queue() as queue:
            for index, response in enumerate((
                f'{{"{fid}":{{"action":"snooze","minutes":true}}}}',
                f'{{"{fid}":{{"action":"send"}},"{fid}":{{"action":"send"}}}}',
                canonical({fid: {"action": "send", "message": "invented"}}),
            )):
                with self.subTest(response=index):
                    signal = queue.wake()
                    self.assertEqual(queue.review(signal, lambda _: response), "malformed")
                    self.advance((5, 15, 60)[index])

    def test_tool_failure_before_model_keeps_pending_retry(self):
        _, fid = self.create()
        with self.queue() as queue:
            signal = queue.wake()
            model = Mock()
            with patch.object(queue, "digest", side_effect=RuntimeError("private")):
                self.assertEqual(queue.review(signal, model), "tool_failure")
            model.assert_not_called()
        self.advance(5)
        with self.queue() as queue:
            self.assertEqual(queue.wake(), f"retry ids {fid} generation 2")

    def test_owner_link_revoked_after_wake_blocks_model_egress(self):
        _, fid = self.create()
        links = self.home / "astakos_memory" / "owner-links.json"
        with self.queue() as queue:
            signal = queue.wake()
            links.write_text(json.dumps({"telegram": {"999000222": "owner_2"}}), encoding="utf-8")
            model = Mock()
            self.assertEqual(queue.review(signal, model), "tool_failure")
            model.assert_not_called()
            _, state = queue.read()
            self.assertIsNone(state["batch"])
            self.assertEqual(state["evaluations"], 0)
            self.assertEqual(state["items"][fid]["outcome"], "tool_failure")
            self.assertEqual(queue.runner.transport.calls, [])
            self.assertEqual(queue.store.get_delivery_attempts(fid, ctx=self.owner), [])

    def test_owner_link_revoked_during_inference_claim_blocks_model_egress(self):
        _, fid = self.create()
        links = self.home / "astakos_memory" / "owner-links.json"
        with self.queue() as queue:
            signal = queue.wake()
            commit = queue.commit

            def revoke_after_commit(raw, state, versions=None):
                committed = commit(raw, state, versions)
                if committed and state["evaluations"] == 1 and state["batch"] is not None:
                    links.write_text(json.dumps({"telegram": {"555000111": "owner_2"}}), encoding="utf-8")
                return committed

            model = Mock()
            with patch.object(queue, "commit", side_effect=revoke_after_commit):
                self.assertEqual(queue.review(signal, model), "tool_failure")
            model.assert_not_called()
            _, state = queue.read()
            self.assertIsNone(state["batch"])
            self.assertEqual(state["items"][fid]["outcome"], "tool_failure")
            self.assertEqual(queue.runner.transport.calls, [])

    def test_owner_link_revoked_during_model_discards_decision(self):
        _, fid = self.create()
        links = self.home / "astakos_memory" / "owner-links.json"
        with self.queue() as queue:
            def model(_data):
                links.unlink()
                return canonical({fid: {"action": "send"}})

            self.assertEqual(queue.review(queue.wake(), model), "tool_failure")
            _, state = queue.read()
            self.assertEqual(state["items"][fid]["outcome"], "tool_failure")
            self.assertEqual(queue.runner.transport.calls, [])

    def test_shadow_handles_legacy_uncertainty_without_counting_a_send(self):
        _, fid = self.create()
        with self.queue() as queue:
            store = queue.store
            reservation = store.acquire_owner_delivery_reservation(
                ctx=self.owner, worker_id="old-worker", delivery_channel="telegram", followup_ids=[fid],
                lease_seconds=60, cooldown_seconds=0, now=self.now,
            )
            dispatched = store.mark_owner_reservation_dispatched(
                ctx=self.owner, worker_id="old-worker", reservation_token=reservation["reservation_token"],
                reservation_gen=reservation["reservation_gen"], now=self.now,
            )
            self.assertEqual(dispatched["status"], "dispatched", dispatched)
            changed = store.transition_status(fid, "uncertain_sent", ctx=self.owner, actor="tester", now=self.now)
            self.assertEqual(changed["status"], "transitioned", changed)
            self.advance(5)
            self.assertEqual(queue.wake(), "held uncertain")
            result = run_command(
                f"uncertain {fid} close", self.config, self.owner, store, queue.reconciler, queue.runner,
            )
            self.assertEqual(result["new_status"], "completed")
            self.assertEqual(store.get_followup(fid, ctx=self.owner)["sends_count"], 0)
            self.assertIsNone(store.get_last_send_ts(self.owner.profile_id, "owner_1"))
            self.assertEqual(store.get_delivery_receipt_evidence(fid, ctx=self.owner), [])

    def test_snooze_reopens_after_requested_interval_without_changing_send_state(self):
        _, fid = self.create()
        with self.queue() as queue:
            self.assertEqual(queue.review(queue.wake(), lambda _: canonical({
                fid: {"action": "snooze", "minutes": 15},
            })), "reviewed")
            self.advance(14)
            self.assertEqual(queue.wake(), "held recheck")
            self.advance(1)
            self.assertEqual(queue.wake(), f"review ids {fid} generation 2")
            self.assertEqual(queue.store.get_followup(fid, ctx=self.owner)["sends_count"], 0)

    def test_forget_during_model_step_rejects_stale_preview(self):
        fact, fid = self.create()
        with self.queue() as queue:
            def model(_data):
                result = self.memory.forget_fact(fact, ctx=self.memory_scope, now=self.now)
                self.assertIsNotNone(result)
                return canonical({fid: {"action": "send"}})

            self.assertEqual(queue.review(queue.wake(), model), "stale")
            self.assertEqual(queue.runner.transport.calls, [])
            self.assertEqual(queue.store.get_delivery_attempts(fid, ctx=self.owner), [])
            self.assertEqual(queue.wake(), "quiet")
            self.assertIsNone(queue.digest()["rendered_preview"])

    def test_autonomous_cooldown_and_only_boolean_overlap_in_model(self):
        _, fid = self.create()
        auto = self.home / "plugin-data" / "hermes-autonomous"
        auto.mkdir()
        path = auto / "followups.db"
        _create_synthetic_autonomous_db(path, last_send=self.now.timestamp(),
                                        active_subjects=["Παραλαβή SSD από courier"])
        original = path.read_bytes()
        with self.queue() as queue:
            model = Mock(return_value=canonical({fid: {"action": "skip"}}))
            self.assertEqual(queue.review(queue.wake(), model), "reviewed")
            sent = json.loads(model.call_args.args[0])
            self.assertTrue(sent["followups"][0]["topic_overlap"])
            self.assertNotIn("autonomous_snapshot", sent)
        self.assertEqual(path.read_bytes(), original)

    def test_bound_dependency_is_allowed_as_evidence_without_its_own_review(self):
        _, dependency = self.create(slot="dependency", enroll=False)
        _, fid = self.create(slot="dependent", dependency=dependency)
        with self.queue() as queue:
            self.assertEqual(queue.wake(), "held dependency")
            queue.store.transition_status(dependency, "completed", ctx=self.owner, actor="tester", now=self.now)
            self.assertEqual(queue.wake(), f"review ids {fid} generation 1")

    def test_batch_does_not_starve_fourth_followup_after_prior_ack(self):
        ids = {self.create(slot=f"package{i}")[1] for i in range(4)}
        with self.queue() as queue:
            def model(data):
                current = {row["id"] for row in json.loads(data)["followups"]}
                self.assertTrue(current <= ids)
                ids.difference_update(current)
                return canonical({fid: {"action": "skip"} for fid in current})
            self.assertEqual(queue.review(queue.wake(), model), "reviewed")
            self.assertGreater(len(ids), 0)
            self.assertEqual(queue.review(queue.wake(), model), "reviewed")
            self.assertEqual(ids, set())
            self.assertEqual(queue.wake(), "quiet")

    def test_scope_and_console_tools_fail_closed(self):
        for args in (
            ("telegram", "group", "555000111", KEY, "555000111"),
            ("telegram", "dm", "999000222", KEY, "999000222"),
            ("telegram", "dm", "555000111", KEY, "-100123"),
            ("telegram", "dm", "555000111", "agent:main:telegram:dm:999000222", "555000111"),
            ("whatsapp", "dm", "555000111", KEY, "555000111"),
        ):
            with self.subTest(args=args), self.assertRaises(PermissionError):
                self.config.interactive_context(*args)
        with self.assertRaises(SetupNeeded):
            Companion.load(self.home, {**SETTINGS, "live_delivery_enabled": "true"}.get)
        _, fid = self.create()
        with self.config.open() as (store, _, runner):
            foreign = BridgeAccessContext(self.owner.profile_id, "owner_2", "telegram")
            wrong_profile = BridgeAccessContext("different_profile", "owner_1", "telegram")
            for access in (foreign, wrong_profile):
                self.assertEqual(run_tool("view", {"id": fid}, self.config, access, store, runner),
                                 {"status": "not_found"})

    def test_linked_desktop_owner_can_manage_shared_followups(self):
        path = self.home / "astakos_memory" / "owner-links.json"
        links = json.loads(path.read_text(encoding="utf-8"))
        links["desktop"] = {"local-owner": "owner_1", "other-owner": "owner_2"}
        path.write_text(json.dumps(links), encoding="utf-8")
        key = "agent:main:local:dm:desktop-chat"
        access = self.config.interactive_context("local", "dm", "local-owner", key, "desktop-chat")
        self.assertEqual(access.verified_channel, "desktop")
        self.assertEqual(access.owner_user_id, self.owner.owner_user_id)
        self.assertEqual(self.config.interactive_context(
            "desktop", "dm", "local-owner", key, "desktop-chat"), access)
        for args in (
            ("local", "group", "local-owner", key, "desktop-chat"),
            ("local", "dm", "other-owner", key, "desktop-chat"),
            ("local", "dm", "unlinked", key, "desktop-chat"),
            ("local", "dm", "local-owner", key, "wrong-chat"),
            ("local", "dm", "local-owner", KEY, "555000111"),
            ("telegram", "dm", "local-owner", key, "desktop-chat"),
        ):
            with self.subTest(args=args), self.assertRaises(PermissionError):
                self.config.interactive_context(*args)
        _, shared = self.create("shared", enroll=False)
        _, scoped = self.create("telegram-only", enroll=False, applicable_channel="telegram")
        _, cancel_id = self.create("cancel", enroll=False)
        fact = self.memory.add_fact(
            "Synthetic shared reminder", ctx=self.memory_scope, slot_key="new-shared",
            entity="SSD", attribute="new", visibility="user_private", now=self.now,
        )
        with self.config.open() as (store, _, runner):
            runner.transport = _MockTransport()
            visible = run_tool("view", {}, self.config, access, store, runner)
            self.assertIn(shared, {x["id"] for x in visible["followups"]})
            self.assertNotIn(scoped, {x["id"] for x in visible["followups"]})
            self.assertEqual(run_tool("view", {"id": scoped}, self.config, access, store, runner),
                             {"status": "not_found"})
            created = run_tool("create", {"fact_id": fact["id"], "title": "Synthetic shared",
                "trigger_kind": "waiting_external", "next_eval_at": "2027-01-01T10:00:00+00:00"},
                self.config, access, store, runner)
            self.assertEqual(created["status"], "created", created)
            self.assertEqual(store.get_followup(created["id"], ctx=self.owner)["delivery_channel"], "telegram")
            updated = run_tool("update", {"id": shared, "next_eval_at": "2027-01-02T10:00:00+00:00"},
                               self.config, access, store, runner)
            self.assertEqual(updated["status"], "transitioned", updated)
            self.assertEqual(run_tool("resolve", {"id": shared}, self.config, access, store, runner)["status"],
                             "transitioned")
            self.assertEqual(run_tool("cancel", {"id": cancel_id}, self.config, access, store, runner)["status"],
                             "transitioned")
            self.assertEqual(store.get_followup(shared, ctx=self.owner)["status"], "completed")
            self.assertEqual(store.get_followup(cancel_id, ctx=self.owner)["status"], "cancelled")
            self.assertEqual(runner.transport.calls, [])
            with self.assertRaises(PermissionError):
                self.config.set_live(store, access, enabled=True)

    def test_registration_is_lazy_and_unload_invalidates_handlers(self):
        values = {
            "PLATFORM": "telegram", "CHAT_TYPE": "dm", "USER_ID": "555000111",
            "CHAT_ID": "555000111", "ACTOR_ID": "555000111", "KEY": KEY,
        }
        ctx = Mock()
        ctx.get_config = SETTINGS.get
        gateway = ModuleType("gateway.session_context")
        gateway.bound_session_env = lambda key: values.get(key.removeprefix("HERMES_").removeprefix("SESSION_"), "")
        constants = ModuleType("hermes_constants")
        constants.get_hermes_home = lambda: self.home
        parent = ModuleType("gateway")
        with patch.dict(sys.modules, {"gateway": parent, "gateway.session_context": gateway,
                                      "hermes_constants": constants}):
            register(ctx)
            self.assertFalse((self.home / "plugin-data").exists())
            calls = {call.args[0]: call for call in ctx.register_tool.call_args_list}
            self.assertEqual(set(calls), {f"bridge_{name}" for name in TOOLS})
            for call in calls.values():
                self.assertEqual(set(call.kwargs["default_platforms"]),
                                 {"telegram", "whatsapp", "cli", "local", "desktop"})
            args = calls["bridge_view"].args
            self.assertFalse(args[2]["parameters"]["additionalProperties"])
            view = args[3]
            self.assertEqual(json.loads(view({"owner_id": "spoofed"})), {"status": "invalid_arguments"})
            self.assertEqual(json.loads(view({})), {"followups": []})
            with patch.dict(values, {"CRON_SESSION": "job"}):
                self.assertEqual(json.loads(view({})), {"status": "unauthorized"})
            command = ctx.register_command.call_args.args[1]
            self.assertEqual(json.loads(command("")), {"status": "unauthorized"})
            source = SimpleNamespace(platform=SimpleNamespace(value="telegram"), chat_type="dm",
                                     user_id="555000111", chat_id="555000111")
            self.assertEqual(json.loads(command("diagnostics", source=source, session_key=KEY))["db_check"], "ok")
            ctx.on_unload.call_args.args[0]()
            self.assertEqual(json.loads(view({})), {"status": "inactive"})

    def test_registered_tools_obey_shared_turn_policy_and_native_command_is_independent(self):
        from astakos_followup_bridge import hermes_plugin

        values = {"PLATFORM": "telegram", "CHAT_TYPE": "dm", "USER_ID": "555000111",
                  "CHAT_ID": "555000111", "ACTOR_ID": "555000111", "KEY": KEY, "MESSAGE_ID": "200"}
        ctx = Mock()
        ctx.get_config = SETTINGS.get
        gateway = ModuleType("gateway.session_context")
        gateway.bound_session_env = lambda key: values.get(key.removeprefix("HERMES_SESSION_"), "")
        constants = ModuleType("hermes_constants")
        constants.get_hermes_home = lambda: self.home
        plugins = ModuleType("plugins.memory")
        provider = ModuleType("installed_astakos_policy")
        provider.ordinary_write_allowed = Mock(return_value=False)
        plugins.import_provider_module = Mock(return_value=provider)
        with (patch.dict(sys.modules, {"gateway": ModuleType("gateway"), "gateway.session_context": gateway,
                   "hermes_constants": constants, "plugins.memory": plugins}),
              patch.object(hermes_plugin, "run_tool", return_value={"status": "executed"}) as mutation):
            register(ctx)
            tools = {call.args[0]: call.args[3] for call in ctx.register_tool.call_args_list}
            for operation in ("resolve", "cancel", "update"):
                args = {"id": "synthetic"}
                if operation == "update":
                    args["next_eval_at"] = "2026-12-25T10:00:00+00:00"
                self.assertEqual(json.loads(tools[f"bridge_{operation}"](args))["reason"],
                                 "ordinary_turn_write_not_authorized")
            mutation.assert_not_called()
            self.assertEqual(provider.ordinary_write_allowed.call_args.args[1], KEY)
            plugins.import_provider_module.side_effect = ImportError
            self.assertEqual(json.loads(tools["bridge_cancel"]({"id": "synthetic"}))["status"], "rejected")
            mutation.assert_not_called()
            plugins.import_provider_module.side_effect = None
            provider.ordinary_write_allowed.return_value = True
            provider.current_schedule_commit = Mock(return_value=False)
            args = {"fact_id": "synthetic", "expected_revision": 1}
            self.assertEqual(json.loads(tools["bridge_confirm_schedule"](args))["reason"],
                             "same_turn_schedule_commit_required")
            provider.current_schedule_commit.return_value = True
            self.assertEqual(json.loads(tools["bridge_confirm_schedule"](args))["status"], "executed")
            self.assertEqual(json.loads(tools["bridge_cancel"]({"id": "synthetic"}))["status"], "executed")
            provider.ordinary_write_allowed.return_value = False
            command = ctx.register_command.call_args.args[1]
            source = SimpleNamespace(platform=SimpleNamespace(value="telegram"), chat_type="dm",
                                     user_id="555000111", chat_id="555000111")
            self.assertEqual(json.loads(command("cancel synthetic", source=source, session_key=KEY))["status"], "executed")
            self.assertEqual(json.loads(command("cancel synthetic"))["status"], "unauthorized")
            link_path = self.home / "astakos_memory" / "owner-links.json"
            links = json.loads(link_path.read_text(encoding="utf-8"))
            links["desktop"] = {"local-owner": "owner_1"}
            link_path.write_text(json.dumps(links), encoding="utf-8")
            desktop_key = "agent:main:local:dm:desktop-chat"
            with patch.dict(values, {"PLATFORM": "local", "CHAT_TYPE": "dm",
                    "USER_ID": "local-owner", "ACTOR_ID": "local-owner",
                    "CHAT_ID": "desktop-chat", "KEY": desktop_key}):
                self.assertEqual(json.loads(tools["bridge_view"]({}))["status"], "executed")
                self.assertEqual(json.loads(tools["bridge_cancel"]({"id": "synthetic"}))["reason"],
                                 "ordinary_turn_write_not_authorized")
                provider.ordinary_write_allowed.return_value = True
                self.assertEqual(json.loads(tools["bridge_cancel"]({"id": "synthetic"}))["status"], "executed")
                self.assertEqual(provider.ordinary_write_allowed.call_args.args[1], desktop_key)
                provider.current_schedule_commit.return_value = False
                self.assertEqual(json.loads(tools["bridge_confirm_schedule"](args))["reason"],
                                 "same_turn_schedule_commit_required")
                provider.current_schedule_commit.return_value = True
                self.assertEqual(json.loads(tools["bridge_confirm_schedule"](args))["status"], "executed")
                self.assertEqual(provider.current_schedule_commit.call_args.args[1], desktop_key)
                with patch.dict(values, {"ACTOR_ID": "other"}):
                    self.assertEqual(json.loads(tools["bridge_view"]({}))["status"], "unauthorized")
                with patch.dict(values, {"HERMES_CRON_SESSION": "job"}):
                    self.assertEqual(json.loads(tools["bridge_view"]({}))["status"], "unauthorized")
            desktop_source = SimpleNamespace(
                is_bot=False, platform=SimpleNamespace(value="local"), chat_type="dm",
                user_id="local-owner", chat_id="desktop-chat",
            )
            for cmd in ("status", "live on", "auto enable enroll", "mute task"):
                self.assertEqual(
                    json.loads(command(cmd, source=desktop_source, session_key=desktop_key))["status"],
                    "unauthorized",
                )

    def test_default_platforms_enables_hermes_local_cli_desktop_and_excludes_api_cron(self):
        try:
            from tools.toolsets import _enabled_plugin_toolsets
        except ImportError:
            self.skipTest("Hermes host runtime required")
        scoped = {"astakos-followup-bridge": frozenset((*CHANNELS, "cli", "local", "desktop"))}
        for plat in ("cli", "local", "desktop", "telegram", "whatsapp"):
            self.assertEqual(
                _enabled_plugin_toolsets({}, plat, [], {"astakos-followup-bridge"}, scoped=scoped),
                {"astakos-followup-bridge"},
                plat,
            )
        for plat in ("api_server", "cron", "webhook", "discord", "slack"):
            self.assertEqual(
                _enabled_plugin_toolsets({}, plat, [], {"astakos-followup-bridge"}, scoped=scoped),
                set(),
                plat,
            )

    def test_desktop_end_to_end_paired_memory_and_all_six_bridge_tools(self):
        try:
            from gateway.config import Platform
            from gateway.platforms.event import MessageEvent
            from gateway.session import SessionSource
            from gateway.session_context import clear_session_vars, set_session_vars
            from astakos_memory import AstakosMemoryProvider, batch_confirmation
        except ImportError:
            self.skipTest("Hermes host runtime and paired Astakos Memory required")

        from astakos_followup_bridge import hermes_plugin
        from astakos_followup_bridge.candidates import CandidateProcessor, LEVELS

        desk_actor = "local-owner"
        sid = "desk-e2e-session"
        desk_key = f"agent:main:local:dm:{sid}"
        link_path = self.home / "astakos_memory" / "owner-links.json"
        links = json.loads(link_path.read_text(encoding="utf-8"))
        links["desktop"] = {desk_actor: "owner_1"}
        link_path.write_text(json.dumps(links), encoding="utf-8")

        # Enable M5 enroll grant via the real Telegram owner path.
        settings = {
            "owner_id": "owner_1", "channel": "telegram", "recipient": "555000111",
            "language": "el", "cron_enabled": True, "shadow_mode": True,
            "automatic_detection": True, "automatic_creation": True,
            "automatic_enrollment": True, "automatic_include_unscoped": True,
            "live_delivery_enabled": False, "continuous_delivery_enabled": False,
        }
        config = Companion.load(self.home, settings.get)
        with config.open() as (store, _, runner):
            CandidateProcessor(config, self.owner, store, runner.astakos_client,
                               gate_policy=runner.gate.policy).set_policy(LEVELS["enroll"])

        _, shared_id = self.create("shared-e2e", enroll=False)
        _, scoped_id = self.create("tg-only-e2e", enroll=False, applicable_channel="telegram")
        _, cancel_id = self.create("cancel-e2e", enroll=False)
        manual_fact = self.memory.add_fact(
            "Shared manual desktop reminder", ctx=self.memory_scope, slot_key="desk-manual-e2e",
            entity="Disk", attribute="check", visibility="user_private", now=self.now,
        )

        # Initialize real AstakosMemoryProvider on the Desktop session.
        provider = AstakosMemoryProvider()
        self.addCleanup(provider.shutdown)
        provider.initialize(sid, hermes_home=str(self.home), platform="desktop",
                            gateway_session_key=desk_key, is_multiplexed=True,
                            embedder=self.memory.embedder, llm_fn=lambda _s, _p: '{"ops": []}')

        # Register real Bridge plugin tools.
        ctx = Mock()
        ctx.get_config.side_effect = settings.get
        with patch("hermes_constants.get_hermes_home", return_value=self.home):
            hermes_plugin.register(ctx)
        tools = {call.args[0]: call.args[3] for call in ctx.register_tool.call_args_list}
        command = ctx.register_command.call_args.args[1]

        def bind(message_id="adm-1", *, internal=False, is_bot=False, chat_type="dm",
                 user_id=desk_actor, actor_id=desk_actor, chat_id=sid, cron_session=""):
            src = SessionSource(platform=Platform.LOCAL, chat_id=chat_id, user_id=user_id,
                                chat_type=chat_type, is_bot=is_bot)
            evt = MessageEvent(text="Manage reminders", source=src, message_id=message_id, internal=internal)
            return set_session_vars(
                platform="local", chat_id=chat_id, chat_type=chat_type,
                user_id=user_id, actor_id=actor_id, session_key=desk_key,
                session_id=sid, message_id="", cron_session=cron_session, turn_event=evt,
            )

        def fake_import(plugin_id, module_name):
            self.assertEqual((plugin_id, module_name), ("astakos-memory", "batch_confirmation"))
            return batch_confirmation

        with patch("hermes_constants.get_hermes_home", return_value=self.home), \
                patch("plugins.memory.import_provider_module", side_effect=fake_import):
            tokens = bind("adm-1")
            try:
                provider.on_turn_start(1, "Schedule and manage my reminders.", author_id=desk_actor,
                                       platform="local", session_id=sid, caller_gsk=desk_key)
                # 1. bridge_view sees shared, hides telegram-only.
                viewed = json.loads(tools["bridge_view"]({}))
                ids = {r["id"] for r in viewed["followups"]}
                self.assertIn(shared_id, ids)
                self.assertNotIn(scoped_id, ids)
                self.assertEqual(json.loads(tools["bridge_view"]({"id": scoped_id}))["status"], "not_found")
                # 2. bridge_create succeeds with manual_override, preserves telegram delivery channel.
                created = json.loads(tools["bridge_create"]({
                    "fact_id": manual_fact["id"], "title": "Desktop manual",
                    "trigger_kind": "waiting_external", "next_eval_at": "2027-01-01T10:00:00+00:00",
                    "manual_override": True,
                }))
                self.assertEqual(created["status"], "created", created)
                # 3. astakos_schedule_reminder -> bridge_confirm_schedule in same turn.
                sched = json.loads(provider.handle_tool_call(
                    "astakos_schedule_reminder",
                    {"action": "create", "content": "Shared desktop schedule", "title": "Desk sched",
                     "delay_seconds": 3600},
                    caller_gsk=desk_key, session_id=sid, platform="local", author_id=desk_actor,
                ))
                self.assertEqual(sched["status"], "committed", sched)
                self.assertEqual(sched["bridge_confirmation"]["tool"], "bridge_confirm_schedule")
                confirmed = json.loads(tools["bridge_confirm_schedule"]({
                    "fact_id": sched["id"], "expected_revision": sched["revision"],
                }))
                self.assertEqual(confirmed["status"], "enrolled", confirmed)
                self.assertEqual(confirmed["delivery_channel"], "telegram")
                # 4. bridge_update, 5. bridge_resolve, 6. bridge_cancel.
                self.assertEqual(json.loads(tools["bridge_update"]({
                    "id": shared_id, "next_eval_at": "2027-01-02T10:00:00+00:00",
                }))["status"], "transitioned")
                self.assertEqual(json.loads(tools["bridge_resolve"]({"id": shared_id}))["status"], "transitioned")
                self.assertEqual(json.loads(tools["bridge_cancel"]({"id": cancel_id}))["status"], "transitioned")
            finally:
                clear_session_vars(tokens)

            # Next turn cannot reuse previous turn's schedule receipt.
            tokens = bind("adm-2")
            try:
                provider.on_turn_start(2, "Next turn", author_id=desk_actor,
                                       platform="local", session_id=sid, caller_gsk=desk_key)
                self.assertEqual(
                    json.loads(tools["bridge_confirm_schedule"]({
                        "fact_id": sched["id"], "expected_revision": sched["revision"],
                    }))["reason"],
                    "same_turn_schedule_commit_required",
                )
            finally:
                clear_session_vars(tokens)

            # Internal local wake fails closed on mutating Bridge tools.
            tokens = bind("adm-int", internal=True)
            try:
                provider.on_turn_start(3, "Internal wake", author_id=desk_actor,
                                       platform="local", session_id=sid, caller_gsk=desk_key)
                self.assertEqual(
                    json.loads(tools["bridge_update"]({
                        "id": created["id"], "next_eval_at": "2027-01-03T10:00:00+00:00",
                    }))["reason"],
                    "ordinary_turn_write_not_authorized",
                )
            finally:
                clear_session_vars(tokens)

            # Bot event and /bridge slash command from Desktop fail closed.
            tokens = bind("adm-bot", is_bot=True)
            try:
                self.assertEqual(json.loads(tools["bridge_view"]({}))["status"], "unauthorized")
            finally:
                clear_session_vars(tokens)
            desktop_src = SessionSource(platform=Platform.LOCAL, chat_id=sid, user_id=desk_actor, chat_type="dm")
            self.assertEqual(
                json.loads(command("status", source=desktop_src, session_key=desk_key))["status"],
                "unauthorized",
            )

        with config.open() as (store, _, _):
            self.assertEqual(store.get_followup(created["id"], ctx=self.owner)["delivery_channel"], "telegram")
            self.assertEqual(store.get_followup(shared_id, ctx=self.owner)["status"], "completed")
            self.assertEqual(store.get_followup(cancel_id, ctx=self.owner)["status"], "cancelled")

    def test_bridge_agent_guard_reads_paired_memory_turn_verdict(self):
        from astakos_followup_bridge import hermes_plugin
        try:
            from astakos_memory import batch_confirmation as policy
        except ImportError:
            self.skipTest("older pinned Memory has no shared turn policy")
        if not hasattr(policy, "publish_turn_policy"):
            self.skipTest("older pinned Memory has no shared turn policy")

        actor = "555000111"
        access = self.owner
        mctx = SimpleNamespace(profile_id=access.profile_id, gateway_session_key=KEY,
                               user_id=access.owner_user_id, session_id="paired-session")
        gateway = ModuleType("gateway.session_context")
        gateway.bound_session_env = lambda key: "200" if key == "HERMES_SESSION_MESSAGE_ID" else ""
        plugins = ModuleType("plugins.memory")
        plugins.import_provider_module = Mock(return_value=policy)
        unresolved = policy.BatchTurn(policy.ReminderReference("", 0, "", unresolved=True), "", 0, "", actor)
        with (patch.dict(sys.modules, {"gateway.session_context": gateway, "plugins.memory": plugins}),
              patch.object(policy, "_host_message_id", return_value="200"),
              patch.object(policy, "_host_session_id", return_value=mctx.session_id)):
            policy.publish_turn_policy(mctx, unresolved, available=True)
            self.assertFalse(hermes_plugin._agent_write_allowed(access))
            policy.publish_turn_policy(mctx, None, available=True)
            self.assertTrue(hermes_plugin._agent_write_allowed(access))
            with patch.object(policy, "_host_message_id", return_value="201"):
                self.assertFalse(hermes_plugin._agent_write_allowed(access))
            with patch.object(policy, "_host_session_id", return_value="new-session"):
                self.assertFalse(hermes_plugin._agent_write_allowed(access))

    def test_whatsapp_paired_turn_verdict_enables_interactive_writes_only(self):
        from astakos_followup_bridge import hermes_plugin
        require_paired = os.environ.get("ASTAKOS_REQUIRE_PAIRED_MEMORY") == "1"
        try:
            from astakos_memory import AstakosMemoryProvider, batch_confirmation as policy
        except ImportError:
            if require_paired:
                self.fail("Paired Memory provider missing")
            self.skipTest("older pinned Memory has no shared turn policy")
        if not hasattr(policy, "host_dm_matches"):
            if require_paired:
                self.fail("Paired Memory missing WhatsApp turn policy support")
            self.skipTest("older pinned Memory has no WhatsApp turn policy")

        wa_actor = "306900000111"
        wa_key = f"agent:main:whatsapp:dm:{wa_actor}"
        (self.home / "astakos_memory" / "owner-links.json").write_text(
            json.dumps({"telegram": {"555000111": "owner_1"}, "whatsapp": {wa_actor: "owner_1"}}),
            encoding="utf-8",
        )
        wa_settings = {**SETTINGS, "channel": "whatsapp", "recipient": wa_actor, "live_delivery_enabled": False}
        with self.assertRaises(SetupNeeded):
            Companion.load(self.home, {**wa_settings, "live_delivery_enabled": True}.get)
        wa_config = Companion.load(self.home, wa_settings.get)
        wa_access = wa_config.interactive_context("whatsapp", "dm", wa_actor, wa_key, wa_actor)
        with wa_config.open() as (store, _, _):
            self.assertEqual(wa_config.live_grant(store), "")

        provider = AstakosMemoryProvider()
        self.addCleanup(provider.shutdown)
        provider.initialize(
            "wa-bridge-session", hermes_home=str(self.home), platform="whatsapp",
            gateway_session_key=wa_key, is_multiplexed=True,
            embedder=_SyntheticEmbedder(), llm_fn=lambda _s, _p: '{"ops": []}',
        )
        env_values = {
            "HERMES_SESSION_PLATFORM": "whatsapp",
            "HERMES_SESSION_KEY": wa_key,
            "HERMES_SESSION_ACTOR_ID": wa_actor,
            "HERMES_SESSION_USER_ID": wa_actor,
            "HERMES_SESSION_CHAT_ID": wa_actor,
            "HERMES_SESSION_CHAT_TYPE": "dm",
            "HERMES_SESSION_ID": "wa-bridge-session",
            "HERMES_SESSION_MESSAGE_ID": "401",
            "HERMES_CRON_SESSION": "",
        }
        gateway = ModuleType("gateway.session_context")
        gateway.bound_session_env = lambda name: env_values.get(name, "")
        plugins = ModuleType("plugins.memory")
        plugins.import_provider_module = Mock(return_value=policy)
        constants = ModuleType("hermes_constants")
        constants.get_hermes_home = lambda: self.home

        ctx = Mock()
        ctx.get_config = wa_settings.get
        with (
            patch.dict(sys.modules, {
                "gateway": ModuleType("gateway"),
                "gateway.session_context": gateway,
                "plugins.memory": plugins,
                "hermes_constants": constants,
            }),
            patch.object(hermes_plugin, "run_tool", return_value={"status": "executed"}) as mutation,
        ):
            hermes_plugin.register(ctx)
            tools = {call.args[0]: call.args[3] for call in ctx.register_tool.call_args_list}

            provider.on_turn_start(
                1, "Cancel follow-up", author_id=wa_actor, platform="whatsapp",
                session_id="wa-bridge-session", caller_gsk=wa_key,
            )
            self.assertTrue(hermes_plugin._agent_write_allowed(wa_access))
            self.assertEqual(json.loads(tools["bridge_cancel"]({"id": "synthetic"}))["status"], "executed")
            self.assertEqual(mutation.call_count, 1)
            self.assertEqual(
                json.loads(tools["bridge_confirm_schedule"]({"fact_id": "synthetic", "expected_revision": 1}))["reason"],
                "same_turn_schedule_commit_required",
            )

            # Negative spoofing / group / cron / unlinked cases must fail closed.
            for label, override_env, author_kwargs, expected in (
                ("spoofed_actor", {}, {"author_id": "306999999999"},
                 {"status": "rejected", "reason": "ordinary_turn_write_not_authorized"}),
                ("group_chat", {"HERMES_SESSION_CHAT_TYPE": "group"}, {"author_id": wa_actor},
                 {"status": "unauthorized"}),
                ("cron_turn", {"HERMES_CRON_SESSION": "1"}, {"author_id": wa_actor},
                 {"status": "unauthorized"}),
            ):
                with self.subTest(case=label):
                    with patch.dict(env_values, override_env):
                        provider.on_turn_start(
                            2, "Negative test", platform="whatsapp",
                            session_id="wa-bridge-session", caller_gsk=wa_key, **author_kwargs,
                        )
                        self.assertFalse(hermes_plugin._agent_write_allowed(wa_access))
                        self.assertEqual(json.loads(tools["bridge_cancel"]({"id": "synthetic"})), expected)

    def test_script_tick_reports_silent_even_on_error_and_never_uses_model_when_idle(self):
        model = Mock()
        with patch("astakos_followup_bridge.hermes_cron.runtime_config", return_value=self.config):
            self.assertEqual(execute("tick", self.home, model=model), {"wakeAgent": False})
            model.assert_not_called()
        stdout = StringIO()
        with (
            patch("astakos_followup_bridge.hermes_cron.execute", side_effect=RuntimeError("private")),
            patch("astakos_followup_bridge.hermes_cron.logging.disable"),
            redirect_stdout(stdout),
        ):
            script_main("tick", str(self.home / "scripts" / "bridge-tick.py"))
        self.assertEqual(json.loads(stdout.getvalue()), {"bridge": "unavailable", "wakeAgent": False})

    def test_windows_venv_overlay_reconciliation_validates_home_and_site_packages(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            base_dir = root / "base_python"
            base_dir.mkdir()
            other_base = root / "other_python"
            other_base.mkdir()
            venv_dir = root / "venv"
            site_dir = venv_dir / "Lib" / "site-packages"
            site_dir.mkdir(parents=True)
            cfg_path = venv_dir / "pyvenv.cfg"
            cfg_path.write_text(f"home = {base_dir}\nuv = 0.13.5\n", encoding="utf-8")

            with (
                patch.object(sys, "platform", "win32"),
                patch.object(sys, "base_prefix", str(base_dir)),
                patch.object(sys, "prefix", str(base_dir)),
                patch.object(sys, "exec_prefix", str(base_dir)),
                patch.object(sys, "path", [str(site_dir)]),
                patch.dict(os.environ, {"VIRTUAL_ENV": str(venv_dir), "HERMES_DISABLE_LAZY_INSTALLS": "0"}, clear=False),
            ):
                self.assertTrue(_reconcile_windows_venv_overlay())
                self.assertEqual(sys.prefix, str(venv_dir))
                self.assertEqual(sys.exec_prefix, str(venv_dir))
                self.assertEqual(os.environ.get("HERMES_DISABLE_LAZY_INSTALLS"), "1")

            # Fail-closed checks for non-matching preconditions
            cases = [
                ("linux", str(base_dir), str(venv_dir), f"home = {base_dir}\n", [str(site_dir)]),
                ("win32", str(root / "already_venv"), str(venv_dir), f"home = {base_dir}\n", [str(site_dir)]),
                ("win32", str(base_dir), "", f"home = {base_dir}\n", [str(site_dir)]),
                ("win32", str(base_dir), "relative_venv", f"home = {base_dir}\n", [str(site_dir)]),
                ("win32", str(base_dir), str(venv_dir), f"home = {other_base}\n", [str(site_dir)]),
                ("win32", str(base_dir), str(venv_dir), f"home = {base_dir}\n", [str(root)]),
            ]
            for plat, init_prefix, v_env, cfg_txt, spath in cases:
                with self.subTest(plat=plat, init_prefix=init_prefix, v_env=v_env):
                    cfg_path.write_text(cfg_txt, encoding="utf-8")
                    with (
                        patch.object(sys, "platform", plat),
                        patch.object(sys, "base_prefix", str(base_dir)),
                        patch.object(sys, "prefix", init_prefix),
                        patch.object(sys, "exec_prefix", init_prefix),
                        patch.object(sys, "path", list(spath)),
                        patch.dict(os.environ, {"VIRTUAL_ENV": v_env}, clear=False),
                    ):
                        self.assertFalse(_reconcile_windows_venv_overlay())
                        self.assertEqual(sys.prefix, init_prefix)

    def test_hermes_model_host_init_system_exit_settles_durably_without_swallowing_cancel(self):
        import builtins

        class ExplicitCancel(BaseException):
            pass

        class RelaunchedExit(SystemExit):
            relaunched = True

        init_exc_holder = {"exc": None}
        complete_exc_holder = {"exc": SystemExit(1)}
        real_import = builtins.__import__

        class FakePluginLlm:
            def __init__(self, plugin_id):
                self.plugin_id = plugin_id

            def complete(self, messages, **_kw):
                raise complete_exc_holder["exc"]

        def fake_load_dotenv(**_kw):
            if init_exc_holder["exc"] is not None:
                raise init_exc_holder["exc"]

        def fake_import(name, globals=None, locals=None, fromlist=(), level=0):
            if name == "agent.plugin_llm" and init_exc_holder.get("import_exc") is not None:
                raise init_exc_holder["import_exc"]
            return real_import(name, globals, locals, fromlist, level)

        agent_mod = ModuleType("agent")
        plugin_llm_mod = ModuleType("agent.plugin_llm")
        plugin_llm_mod.PluginLlm = FakePluginLlm
        cli_mod = ModuleType("hermes_cli")
        env_loader_mod = ModuleType("hermes_cli.env_loader")
        env_loader_mod.load_hermes_dotenv = fake_load_dotenv

        modules = {
            "agent": agent_mod,
            "agent.plugin_llm": plugin_llm_mod,
            "hermes_cli": cli_mod,
            "hermes_cli.env_loader": env_loader_mod,
        }
        with patch.dict(sys.modules, modules):
            # 1. Import-time SystemExit during host bootstrap must raise ProviderInitError without secret leakage
            for imp_err in (SystemExit(1), SystemExit("secret-bearing import")):
                init_exc_holder["import_exc"] = imp_err
                with patch("builtins.__import__", side_effect=fake_import):
                    with self.assertRaises(ProviderInitError) as ctx:
                        hermes_model(self.home, "{}")
                self.assertEqual(str(ctx.exception), "host_runtime_exit")
                self.assertNotIn("secret-bearing", str(ctx.exception))
            init_exc_holder["import_exc"] = None

            # 2. Init-time SystemExit (during dotenv load) also converts to ProviderInitError
            for init_err in (SystemExit(1), SystemExit("secret-bearing init")):
                init_exc_holder["exc"] = init_err
                with self.assertRaises(ProviderInitError) as ctx:
                    hermes_model(self.home, "{}")
                self.assertEqual(str(ctx.exception), "host_runtime_exit")
                self.assertNotIn("secret-bearing", str(ctx.exception))
            init_exc_holder["exc"] = None

            # 3. Complete-time SystemExit (including Windows high non-signal code 255) converts to RuntimeError("provider_runtime_exit")
            with patch.object(sys, "platform", "win32"):
                for comp_err in (SystemExit(1), SystemExit("secret-bearing complete"), SystemExit(255)):
                    complete_exc_holder["exc"] = comp_err
                    with self.assertRaises(RuntimeError) as ctx:
                        hermes_model(self.home, "{}")
                    self.assertNotIsInstance(ctx.exception, ProviderInitError)
                    self.assertEqual(str(ctx.exception), "provider_runtime_exit")
                    self.assertNotIn("secret-bearing", str(ctx.exception))

            # 4. Passthrough signals/cancels preserve exact exception instance and exit code
            for passthrough in (
                KeyboardInterrupt(),
                GeneratorExit(),
                ExplicitCancel("host_stop"),
                SystemExit(0),
                SystemExit(None),
                SystemExit(130),
                SystemExit(143),
                RelaunchedExit(1),
            ):
                with self.subTest(exc=type(passthrough).__name__, code=getattr(passthrough, "code", None)):
                    complete_exc_holder["exc"] = passthrough
                    with self.assertRaises(type(passthrough)) as ctx:
                        hermes_model(self.home, "{}")
                    self.assertIs(ctx.exception, passthrough)
                    if isinstance(passthrough, SystemExit):
                        self.assertEqual(ctx.exception.code, passthrough.code)

            with patch.object(sys, "platform", "linux"):
                sigkill_exit = SystemExit(137)
                complete_exc_holder["exc"] = sigkill_exit
                with self.assertRaises(SystemExit) as ctx:
                    hermes_model(self.home, "{}")
                self.assertIs(ctx.exception, sigkill_exit)
                self.assertEqual(ctx.exception.code, 137)

            # 5. Durable settlement in ReviewQueue.review() for both import-time init and complete-time exits
            _, fid = self.create()
            with self.queue() as queue:
                init_exc_holder["import_exc"] = SystemExit(1)
                with patch("builtins.__import__", side_effect=fake_import):
                    self.assertEqual(queue.review(queue.wake(), lambda data: hermes_model(self.home, data)), "provider_init_failure")
                init_exc_holder["import_exc"] = None
                _, state = queue.read()
                self.assertIsNone(state["batch"])
                item = state["items"][fid]
                self.assertEqual(item["outcome"], "provider_init_failure")
                self.assertEqual(item["failures"], 1)
                self.assertEqual(item["ready"], int(self.now.timestamp()) + 300)
                self.assertEqual(queue.store.get_followup(fid, ctx=self.owner)["sends_count"], 0)
                self.assertEqual(queue.store.get_delivery_attempts(fid, ctx=self.owner), [])
                self.assertEqual(queue.runner.transport.calls, [])

                self.advance(5)
                complete_exc_holder["exc"] = SystemExit(1)
                self.assertEqual(queue.review(queue.wake(), lambda data: hermes_model(self.home, data)), "provider_failure")
                _, state2 = queue.read()
                self.assertIsNone(state2["batch"])
                self.assertEqual(state2["items"][fid]["outcome"], "provider_failure")
                self.assertEqual(state2["items"][fid]["failures"], 2)
                self.assertEqual(queue.runner.transport.calls, [])

    def test_self_contained_plugin_and_scripts_resolve_profile_package_only(self) -> None:
        import importlib.util
        import json
        import shutil
        import subprocess
        import sys
        import tempfile

        repo_root = Path(__file__).resolve().parent.parent
        src_plugin = repo_root / "integration" / "hermes" / "astakos-followup-bridge"
        src_pkg = repo_root / "astakos_followup_bridge"
        src_scripts = repo_root / "integration" / "hermes" / "scripts"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            home = root / "hermes_home"
            plugin_dir = home / "plugins" / "astakos-followup-bridge"
            scripts_dir = home / "scripts"
            plugin_dir.parent.mkdir(parents=True, exist_ok=True)
            scripts_dir.mkdir(parents=True, exist_ok=True)

            shutil.copytree(src_plugin, plugin_dir)
            pkg_dst = plugin_dir / "astakos_followup_bridge"
            pkg_dst.mkdir(parents=True, exist_ok=True)
            for py_file in src_pkg.glob("*.py"):
                shutil.copy2(py_file, pkg_dst / py_file.name)
            for script_name in ("bridge-tick.py", "bridge-wake.py", "bridge-digest.py"):
                shutil.copy2(src_scripts / script_name, scripts_dir / script_name)

            # (a) Directory-plugin load resolves relative package under plugins/<id>/
            import types

            parent_pkg_name = "hermes_plugins"
            mod_name = f"{parent_pkg_name}.astakos_followup_bridge"
            saved_parent = sys.modules.get(parent_pkg_name)
            saved_mods = {
                k: sys.modules.pop(k)
                for k in list(sys.modules)
                if k == mod_name or k.startswith(f"{mod_name}.")
            }
            try:
                if parent_pkg_name not in sys.modules:
                    parent_pkg = types.ModuleType(parent_pkg_name)
                    parent_pkg.__path__ = []
                    sys.modules[parent_pkg_name] = parent_pkg
                spec = importlib.util.spec_from_file_location(
                    mod_name,
                    plugin_dir / "__init__.py",
                    submodule_search_locations=[str(plugin_dir)],
                )
                assert spec is not None and spec.loader is not None
                mod = importlib.util.module_from_spec(spec)
                mod.__path__ = [str(plugin_dir)]
                sys.modules[mod_name] = mod
                spec.loader.exec_module(mod)
                self.assertEqual(
                    mod.register.__module__,
                    f"{mod_name}.astakos_followup_bridge.hermes_plugin",
                )
                self.assertTrue(callable(mod.register))
                loaded_pkg = sys.modules[f"{mod_name}.astakos_followup_bridge"]
                self.assertTrue(
                    Path(loaded_pkg.__file__).resolve().is_relative_to(pkg_dst.resolve())
                )
            finally:
                for k in list(sys.modules):
                    if k == mod_name or k.startswith(f"{mod_name}."):
                        sys.modules.pop(k, None)
                if saved_parent is None:
                    sys.modules.pop(parent_pkg_name, None)
                else:
                    sys.modules[parent_pkg_name] = saved_parent
                sys.modules.update(saved_mods)

            # (b) Scripts resolve astakos_followup_bridge from plugins/<id>/ in python -I
            clean_env = {k: v for k, v in os.environ.items() if k.upper() != "PYTHONPATH"}
            probe_code = (
                "import json, runpy, sys; "
                "ns = runpy.run_path(sys.argv[1], run_name='probe'); "
                "mod = sys.modules['astakos_followup_bridge']; "
                "print(json.dumps({'mod_file': mod.__file__, 'sys_path_0': sys.path[0]}))"
            )
            for script_name in ("bridge-tick.py", "bridge-wake.py", "bridge-digest.py"):
                proc = subprocess.run(
                    [sys.executable, "-I", "-c", probe_code, str(scripts_dir / script_name)],
                    capture_output=True,
                    text=True,
                    env=clean_env,
                    check=True,
                )
                payload = json.loads(proc.stdout.strip().splitlines()[-1])
                self.assertEqual(Path(payload["sys_path_0"]).resolve(), plugin_dir.resolve())
                self.assertTrue(
                    Path(payload["mod_file"]).resolve().is_relative_to(pkg_dst.resolve())
                )

            # (c) Symlink/junction escaping home or plugin root is not admitted onto sys.path
            outside = root / "outside_target"
            outside_pkg = outside / "astakos_followup_bridge"
            outside_pkg.mkdir(parents=True, exist_ok=True)
            (outside_pkg / "__init__.py").write_text("", encoding="utf-8")
            (outside_pkg / "hermes_cron.py").write_text(
                "def script_main(*args, **kwargs):\n    raise AssertionError('outside loaded')\n",
                encoding="utf-8",
            )

            esc_home = root / "escaped_home"
            (esc_home / "plugins").mkdir(parents=True, exist_ok=True)
            (esc_home / "scripts").mkdir(parents=True, exist_ok=True)
            esc_script = esc_home / "scripts" / "bridge-tick.py"
            shutil.copy2(scripts_dir / "bridge-tick.py", esc_script)
            esc_plugin = esc_home / "plugins" / "astakos-followup-bridge"
            linked = False
            try:
                os.symlink(outside, esc_plugin, target_is_directory=True)
                linked = True
            except OSError:
                if os.name == "nt":
                    mk = subprocess.run(
                        ["cmd", "/c", "mklink", "/J", str(esc_plugin), str(outside)],
                        capture_output=True,
                        text=True,
                    )
                    linked = mk.returncode == 0

            guard_code = (
                "import pathlib, runpy, sys; "
                "before = list(sys.path); "
                "ns = None\n"
                "try:\n"
                "    ns = runpy.run_path(sys.argv[1], run_name='probe')\n"
                "except ImportError:\n"
                "    pass\n"
                "print('\\n'.join(sys.path))\n"
                "assert not any(pathlib.Path(p).resolve() == pathlib.Path(sys.argv[2]).resolve() "
                "for p in sys.path if p), 'escaped target admitted to sys.path'\n"
                "assert sys.path == before or str(pathlib.Path(sys.argv[2]).resolve()) not in sys.path"
            )
            if linked:
                guard_proc = subprocess.run(
                    [sys.executable, "-I", "-c", guard_code, str(esc_script), str(outside)],
                    capture_output=True,
                    text=True,
                    env=clean_env,
                )
                self.assertEqual(guard_proc.returncode, 0, msg=guard_proc.stderr)
                mod_guard = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-c",
                        "import runpy, sys, pathlib\n"
                        "try:\n"
                        "    runpy.run_path(sys.argv[1], run_name='probe')\n"
                        "except ImportError:\n"
                        "    pass\n"
                        "mod = sys.modules.get('astakos_followup_bridge')\n"
                        "assert mod is None or not pathlib.Path(mod.__file__).resolve().is_relative_to("
                        "pathlib.Path(sys.argv[2]).resolve())",
                        str(esc_script),
                        str(outside),
                    ],
                    capture_output=True,
                    text=True,
                    env=clean_env,
                )
                self.assertEqual(mod_guard.returncode, 0, msg=mod_guard.stderr)

            # Also verify containment guard directly when package subdir itself escapes plugin root
            sub_home = root / "sub_escaped_home"
            sub_plugin = sub_home / "plugins" / "astakos-followup-bridge"
            sub_plugin.mkdir(parents=True, exist_ok=True)
            (sub_home / "scripts").mkdir(parents=True, exist_ok=True)
            sub_script = sub_home / "scripts" / "bridge-tick.py"
            shutil.copy2(scripts_dir / "bridge-tick.py", sub_script)
            sub_pkg_link = sub_plugin / "astakos_followup_bridge"
            sub_linked = False
            try:
                os.symlink(outside_pkg, sub_pkg_link, target_is_directory=True)
                sub_linked = True
            except OSError:
                if os.name == "nt":
                    mk2 = subprocess.run(
                        ["cmd", "/c", "mklink", "/J", str(sub_pkg_link), str(outside_pkg)],
                        capture_output=True,
                        text=True,
                    )
                    sub_linked = mk2.returncode == 0
            if sub_linked:
                sub_guard = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-c",
                        "import runpy, sys, pathlib\n"
                        "try:\n"
                        "    runpy.run_path(sys.argv[1], run_name='probe')\n"
                        "except ImportError:\n"
                        "    pass\n"
                        "assert str(pathlib.Path(sys.argv[2]).resolve()) not in "
                        "[str(pathlib.Path(p).resolve()) for p in sys.path if p]\n"
                        "mod = sys.modules.get('astakos_followup_bridge')\n"
                        "assert mod is None or not pathlib.Path(mod.__file__).resolve().is_relative_to("
                        "pathlib.Path(sys.argv[3]).resolve())",
                        str(sub_script),
                        str(sub_plugin),
                        str(outside_pkg),
                    ],
                    capture_output=True,
                    text=True,
                    env=clean_env,
                )
                self.assertEqual(sub_guard.returncode, 0, msg=sub_guard.stderr)

    def test_self_contained_rejects_broken_or_escaped_profile_and_shadows_stale(self) -> None:
        import importlib.util
        import json
        import shutil
        import subprocess
        import sys
        import tempfile
        import types

        repo_root = Path(__file__).resolve().parent.parent
        src_plugin = repo_root / "integration" / "hermes" / "astakos-followup-bridge"
        src_pkg = repo_root / "astakos_followup_bridge"
        src_scripts = repo_root / "integration" / "hermes" / "scripts"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            stale_root = root / "stale_site_packages"
            stale_pkg = stale_root / "astakos_followup_bridge"
            stale_pkg.mkdir(parents=True, exist_ok=True)
            (stale_pkg / "__init__.py").write_text("", encoding="utf-8")
            (stale_pkg / "hermes_plugin.py").write_text(
                "def register(ctx):\n    return 'stale'\n",
                encoding="utf-8",
            )
            (stale_pkg / "hermes_cron.py").write_text(
                "def script_main(*args, **kwargs):\n    raise AssertionError('stale loaded')\n",
                encoding="utf-8",
            )

            home = root / "hermes_home"
            plugin_dir = home / "plugins" / "astakos-followup-bridge"
            scripts_dir = home / "scripts"
            shutil.copytree(src_plugin, plugin_dir)
            pkg_dst = plugin_dir / "astakos_followup_bridge"
            pkg_dst.mkdir(parents=True, exist_ok=True)
            for py_file in src_pkg.glob("*.py"):
                shutil.copy2(py_file, pkg_dst / py_file.name)
            scripts_dir.mkdir(parents=True, exist_ok=True)
            for script_name in ("bridge-tick.py", "bridge-wake.py", "bridge-digest.py"):
                shutil.copy2(src_scripts / script_name, scripts_dir / script_name)

            # 1. Cron scripts move profile plugin_dir to sys.path[0] even when already after stale_root
            clean_env = {k: v for k, v in os.environ.items() if k.upper() != "PYTHONPATH"}
            shadow_probe = (
                "import json, runpy, sys; "
                "sys.path.insert(0, sys.argv[2]); "
                "sys.path.append(sys.argv[3]); "
                "runpy.run_path(sys.argv[1], run_name='probe'); "
                "mod = sys.modules['astakos_followup_bridge']; "
                "print(json.dumps({'mod_file': mod.__file__, 'sys_path_0': sys.path[0], 'count': sys.path.count(sys.argv[3])}))"
            )
            for script_name in ("bridge-tick.py", "bridge-wake.py", "bridge-digest.py"):
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-c",
                        shadow_probe,
                        str(scripts_dir / script_name),
                        str(stale_root),
                        str(plugin_dir),
                    ],
                    capture_output=True,
                    text=True,
                    env=clean_env,
                    check=True,
                )
                payload = json.loads(proc.stdout.strip().splitlines()[-1])
                self.assertEqual(Path(payload["sys_path_0"]).resolve(), plugin_dir.resolve())
                self.assertEqual(payload["count"], 1)
                self.assertTrue(
                    Path(payload["mod_file"]).resolve().is_relative_to(pkg_dst.resolve())
                )

            preloaded = shadow_probe.replace(
                "sys.path.append(sys.argv[3]); ",
                "import astakos_followup_bridge.hermes_cron; sys.path.append(sys.argv[3]); ",
            )
            for script_name in ("bridge-tick.py", "bridge-wake.py", "bridge-digest.py"):
                args = [sys.executable, "-I", "-c", preloaded, str(scripts_dir / script_name),
                        str(stale_root), str(plugin_dir)]
                proc = subprocess.run(args, capture_output=True, text=True, env=clean_env, check=True)
                loaded = json.loads(proc.stdout.strip().splitlines()[-1])
                self.assertTrue(Path(loaded["mod_file"]).resolve().is_relative_to(pkg_dst.resolve()))

            cycle = pkg_dst / "cycle"
            dangling = pkg_dst / "dangling.py"
            for link, dest in ((cycle, cycle.name), (dangling, "missing.py")):
                try:
                    link.symlink_to(dest)
                except OSError:
                    continue
                try:
                    proc = subprocess.run(
                        [sys.executable, "-I", str(scripts_dir / "bridge-tick.py")],
                        capture_output=True, text=True, env=clean_env, check=True,
                    )
                    self.assertEqual(json.loads(proc.stdout), {"bridge": "unavailable", "wakeAgent": False})
                finally:
                    link.unlink()

            # 2. Broken profile-local package raises ImportError instead of falling back to stale_root
            broken_home = root / "broken_home"
            broken_plugin = broken_home / "plugins" / "astakos-followup-bridge"
            shutil.copytree(src_plugin, broken_plugin)
            broken_pkg = broken_plugin / "astakos_followup_bridge"
            broken_pkg.mkdir(parents=True, exist_ok=True)
            (broken_pkg / "__init__.py").write_text("", encoding="utf-8")
            (broken_pkg / "hermes_plugin.py").write_text(
                "raise ImportError('missing_transitive_dep')\n",
                encoding="utf-8",
            )
            broken_check = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    "import importlib.util, sys, types; "
                    "sys.path.insert(0, sys.argv[2]); "
                    "ns = types.ModuleType('hermes_plugins'); ns.__path__ = []; sys.modules['hermes_plugins'] = ns; "
                    "spec = importlib.util.spec_from_file_location('hermes_plugins.astakos_followup_bridge', sys.argv[1], submodule_search_locations=[sys.argv[3]]); "
                    "mod = importlib.util.module_from_spec(spec); mod.__path__ = [sys.argv[3]]; "
                    "sys.modules['hermes_plugins.astakos_followup_bridge'] = mod; "
                    "spec.loader.exec_module(mod)",
                    str(broken_plugin / "__init__.py"),
                    str(stale_root),
                    str(broken_plugin),
                ],
                capture_output=True,
                text=True,
                env=clean_env,
            )
            self.assertNotEqual(broken_check.returncode, 0)
            self.assertIn("missing_transitive_dep", broken_check.stderr)

            # 3. Escaping entry inside astakos_followup_bridge/ is rejected by both __init__.py and scripts
            outside = root / "outside_mod_target"
            outside.mkdir(parents=True, exist_ok=True)
            outside_file = outside / "hermes_cron.py"
            outside_file.write_text("def script_main(*a, **k): pass\n", encoding="utf-8")

            esc_mod_home = root / "esc_mod_home"
            esc_mod_plugin = esc_mod_home / "plugins" / "astakos-followup-bridge"
            shutil.copytree(src_plugin, esc_mod_plugin)
            esc_mod_pkg = esc_mod_plugin / "astakos_followup_bridge"
            esc_mod_pkg.mkdir(parents=True, exist_ok=True)
            for py_file in src_pkg.glob("*.py"):
                shutil.copy2(py_file, esc_mod_pkg / py_file.name)
            (esc_mod_home / "scripts").mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_scripts / "bridge-tick.py", esc_mod_home / "scripts" / "bridge-tick.py")

            linked_inner = False
            nested_escape = esc_mod_pkg / "escaped_subdir"
            try:
                os.symlink(outside, nested_escape, target_is_directory=True)
                linked_inner = True
            except OSError:
                if os.name == "nt":
                    mk = subprocess.run(
                        ["cmd", "/c", "mklink", "/J", str(nested_escape), str(outside)],
                        capture_output=True,
                        text=True,
                    )
                    linked_inner = mk.returncode == 0
            if linked_inner:
                script_esc = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-c",
                        "import runpy, sys; sys.path.insert(0, sys.argv[2]); runpy.run_path(sys.argv[1], run_name='probe')",
                        str(esc_mod_home / "scripts" / "bridge-tick.py"),
                        str(stale_root),
                    ],
                    capture_output=True,
                    text=True,
                    env=clean_env,
                )
                self.assertNotEqual(script_esc.returncode, 0)
                self.assertIn("unsafe profile package path", script_esc.stderr)

                plugin_esc = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-c",
                        "import importlib.util, sys, types; "
                        "sys.path.insert(0, sys.argv[2]); "
                        "ns = types.ModuleType('hermes_plugins'); ns.__path__ = []; sys.modules['hermes_plugins'] = ns; "
                        "spec = importlib.util.spec_from_file_location('hermes_plugins.astakos_followup_bridge', sys.argv[1], submodule_search_locations=[sys.argv[3]]); "
                        "mod = importlib.util.module_from_spec(spec); mod.__path__ = [sys.argv[3]]; "
                        "sys.modules['hermes_plugins.astakos_followup_bridge'] = mod; "
                        "spec.loader.exec_module(mod)",
                        str(esc_mod_plugin / "__init__.py"),
                        str(stale_root),
                        str(esc_mod_plugin),
                    ],
                    capture_output=True,
                    text=True,
                    env=clean_env,
                )
                self.assertNotEqual(plugin_esc.returncode, 0)
                self.assertIn("unsafe profile package path", plugin_esc.stderr)


@unittest.skipUnless(os.environ.get("BRIDGE_TEST_HERMES") == "1", "requires the actual Hermes interpreter")
class HermesRuntimeTests(unittest.TestCase):
    def test_native_whatsapp_jid_requires_exact_linked_dm_and_paired_turn(self):
        from astakos_memory import AstakosMemoryProvider, batch_confirmation
        from gateway.config import Platform
        from gateway.platforms.event import MessageEvent
        from gateway.session import SessionSource, build_session_key
        from gateway.session_context import clear_session_vars, set_session_vars
        from hermes_constants import set_hermes_home_override, reset_hermes_home_override

        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary).resolve()
            token = set_hermes_home_override(home)
            self.addCleanup(reset_hermes_home_override, token)
            (home / "astakos_memory").mkdir()
            number = "306900000111"
            jid = number + "@s.whatsapp.net"
            (home / "astakos_memory" / "owner-links.json").write_text(
                canonical({"whatsapp": {jid: "owner_1", number + "@lid": "owner_2"}}), encoding="utf-8",
            )
            settings = {**SETTINGS, "channel": "whatsapp", "recipient": jid}
            config = Companion.load(home, settings.get)
            source = SessionSource(platform=Platform.WHATSAPP, chat_type="dm", chat_id=jid, user_id=jid)
            key = build_session_key(source)
            self.assertEqual(key, f"agent:main:whatsapp:dm:{number}")
            self.assertEqual(config.interactive_context("whatsapp", "dm", jid, key, jid, source=source).owner_user_id,
                             "owner_1")
            provider = AstakosMemoryProvider()
            try:
                provider.initialize("wa-jid-session", hermes_home=str(home), platform="whatsapp",
                                    gateway_session_key=key, is_multiplexed=True,
                                    embedder=_SyntheticEmbedder(), llm_fn=lambda _s, _p: '{"ops": []}')
                plugin = Mock()
                plugin.get_config = settings.get
                with (patch("plugins.memory.import_provider_module", return_value=batch_confirmation),
                      patch("astakos_followup_bridge.hermes_plugin.run_tool", return_value={"status": "executed"}) as mutate):
                    register(plugin)
                    cancel = next(call.args[3] for call in plugin.register_tool.call_args_list
                                  if call.args[0] == "bridge_cancel")
                    for actor, chat, kind, event_id, outcome in (
                        (jid, jid, "dm", "200", "executed"),
                        (number + "@lid", jid, "dm", "200", "unauthorized"),
                        (jid, number + "@lid", "dm", "200", "unauthorized"),
                        (jid, jid, "group", "200", "unauthorized"),
                        (jid, jid, "dm", "201", "unauthorized"),
                    ):
                        with self.subTest(actor=actor, chat=chat, kind=kind, event_id=event_id):
                            event = MessageEvent(text="Synthetic reply", source=source, message_id=event_id)
                            tokens = set_session_vars(platform="whatsapp", chat_id=chat, chat_type=kind,
                                                      user_id=actor, actor_id=actor, message_id="200",
                                                      session_id="wa-jid-session", session_key=key, turn_event=event)
                            try:
                                provider.on_turn_start(1, event.text, author_id=actor, platform="whatsapp",
                                                       session_id="wa-jid-session", caller_gsk=key)
                                self.assertEqual(json.loads(cancel({"id": "synthetic"}))["status"], outcome)
                            finally:
                                clear_session_vars(tokens)
                    mutate.assert_called_once()
            finally:
                provider.shutdown()

    def test_discovery_registry_command_and_paused_job_on_real_hermes(self):
        from cron.jobs import list_jobs
        from cron.monitor import hash_monitor_output
        from gateway.config import Platform
        from gateway.session import SessionSource, build_session_key
        from gateway.session_context import clear_session_vars, set_session_vars
        from hermes_cli.plugin_command_dispatch import invoke_plugin_command
        from hermes_cli.plugins import PluginManager
        from hermes_constants import set_hermes_home_override, reset_hermes_home_override
        from tools.registry import registry
        import yaml

        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary).resolve()
            token = set_hermes_home_override(home)
            self.addCleanup(reset_hermes_home_override, token)
            artifacts = Path(__file__).resolve().parents[1] / "integration" / "hermes"
            shutil.copytree(artifacts / PLUGIN_ID, home / "plugins" / PLUGIN_ID)
            shutil.copytree(artifacts / "scripts", home / "scripts")
            settings = {**SETTINGS, "timezone": "Asia/Tokyo", "language": "en-US", "date_format": "mdy"}
            (home / "config.yaml").write_text(yaml.safe_dump({
                "plugins": {"enabled": [PLUGIN_ID], "entries": {PLUGIN_ID: {"settings": settings}}},
            }), encoding="utf-8")
            (home / "astakos_memory").mkdir()
            (home / "astakos_memory" / "owner-links.json").write_text(
                canonical({"telegram": {"555000111": "owner_1"}}), encoding="utf-8",
            )
            profile = Companion.load(home, settings.get)
            self.assertEqual((profile.language, profile.date_format), ("en-us", "mdy"))
            memory = AstakosStore(home / "astakos_memory" / "astakos_memory.db", _SyntheticEmbedder(),
                                  profile_id=profile.profile_id)
            memory.close()
            manager = PluginManager(scope_key=profile.profile_id, owner_home=home)
            manager.discover_and_load()
            self.assertEqual([item["name"] for item in manager.list_plugins() if item["name"] == PLUGIN_ID],
                             [PLUGIN_ID])
            self.assertFalse((home / "plugin-data" / PLUGIN_ID / "bridge.db").exists())
            source = SessionSource(
                platform=Platform.TELEGRAM, chat_type="dm", user_id="555000111", chat_id="555000111",
            )
            key = build_session_key(source)
            self.assertEqual(key, KEY)
            tokens = set_session_vars(
                platform="telegram", chat_type="dm", chat_id="555000111", user_id="555000111", session_key=key,
            )
            try:
                result = registry.dispatch("bridge_view", {}, scope=manager.scope_key)
            finally:
                clear_session_vars(tokens)
            self.assertEqual(json.loads(result), {"followups": []})
            command = manager._plugin_commands["bridge"]["handler"]
            self.assertEqual(json.loads(invoke_plugin_command(
                command, "status", source=source, session_key=key,
            ))["mode"], "shadow")
            signal = execute("wake", home)
            self.assertEqual(hash_monitor_output(signal), hash_monitor_output(execute("wake", home)))
            job_id = provision(home)
            with self.assertRaises(SetupNeeded):
                provision(home)
            [job] = [row for row in list_jobs(include_disabled=True) if row["id"] == job_id]
            self.assertEqual(job["name"], JOB_NAME)
            self.assertFalse(job["enabled"])
            self.assertTrue(job["no_agent"])
            self.assertEqual(job["timezone"], "Asia/Tokyo")
            self.assertEqual((job["deliver"], job["failure_deliver"]), ("local", "local"))

            # Stage source on the isolated script path in lieu of installing into the live venv.
            source_package = artifacts.parents[1] / "astakos_followup_bridge"
            shutil.copytree(source_package, home / "scripts" / source_package.name)
            from cron.scheduler import SILENT_MARKER, _run_no_agent_job
            from cron.scheduler_script import _run_job_script
            with patch.dict(os.environ, {"HERMES_HOME": str(home)}):
                ran, output = _run_job_script(job["script"])
                self.assertTrue(ran, output)
                self.assertEqual(json.loads(output), {"bridge": "shadow", "wakeAgent": False})
                ok, _, final, error = _run_no_agent_job(job, job_id, JOB_NAME, None)
            self.assertTrue(ok, error)
            self.assertEqual(final, SILENT_MARKER)

    def test_native_model_facade_passes_no_tools_or_route_overrides(self):
        from astakos_followup_bridge.hermes_cron import hermes_model
        from hermes_constants import set_hermes_home_override, reset_hermes_home_override

        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary).resolve()
            token = set_hermes_home_override(home)
            try:
                response = SimpleNamespace(
                    model="synthetic", choices=[SimpleNamespace(message=SimpleNamespace(content="{}"))],
                )
                with (
                    patch("hermes_cli.env_loader.load_hermes_dotenv") as load_env,
                    patch("agent.auxiliary_client.call_llm", return_value=response) as llm,
                ):
                    self.assertEqual(hermes_model(home, '{"followups":[]}'), "{}")
                self.assertEqual(load_env.call_args.kwargs["hermes_home"], home)
                self.assertIsNone(llm.call_args.kwargs["provider"])
                self.assertIsNone(llm.call_args.kwargs["model"])
                self.assertNotIn("tools", llm.call_args.kwargs)
            finally:
                reset_hermes_home_override(token)

    def test_windows_cron_overlay_reconciles_before_hermes_bootstrap_import(self):
        if sys.platform != "win32":
            self.skipTest("Windows cron overlay test")

        import subprocess
        from cron.scheduler_script import _script_argv
        from hermes_constants import reset_hermes_home_override, set_hermes_home_override
        from terminal_backends.local import build_subprocess_env

        repo_root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary).resolve()
            (home / "scripts").mkdir(parents=True)
            dummy_script = home / "scripts" / "probe_bridge.py"
            dummy_script.write_text("print('ok')\n", encoding="utf-8")

            token = set_hermes_home_override(home)
            try:
                argv, env_overlay, err = _script_argv(dummy_script)
                if err is None and "VIRTUAL_ENV" not in env_overlay:
                    with patch("hermes_cli._launchers.resolve_store_python", return_value=None):
                        argv, env_overlay, err = _script_argv(dummy_script)
            finally:
                reset_hermes_home_override(token)
            self.assertIsNone(err)
            assert argv is not None

            env = build_subprocess_env(strip_launch_profile=True)
            env.update(env_overlay)
            # Prepend working tree so the subprocess imports the repo's patched astakos_followup_bridge
            env["PYTHONPATH"] = os.pathsep.join([str(repo_root), env.get("PYTHONPATH", "")])

            site_packages = next(
                (Path(item) for item in env_overlay.get("PYTHONPATH", "").split(os.pathsep)
                 if Path(item).name == "site-packages"),
                None,
            )

            def run_probe(reconcile: bool) -> subprocess.CompletedProcess[str]:
                probe = f"""
import os, site, sys
sp = {str(site_packages)!r}
if sp and sp != 'None':
    site.addsitedir(sp)
if {reconcile!r}:
    from astakos_followup_bridge.hermes_cron import _reconcile_windows_venv_overlay
    ok = _reconcile_windows_venv_overlay()
    assert ok is True, 'expected True'
    assert sys.prefix != sys.base_prefix
    assert os.environ.get('HERMES_DISABLE_LAZY_INSTALLS') == '1'
from unittest.mock import patch

def guarded_activation(*args, **kwargs):
    if sys.prefix == sys.base_prefix or os.environ.get("HERMES_DISABLE_LAZY_INSTALLS") != "1":
        raise RuntimeError("synthetic unsafe bootstrap overlay")

with (
    patch("pm.environments.activate_dependencies", side_effect=guarded_activation) as activation,
    patch("hermes_cli._early_recovery.recover_if_needed"),
    patch("hermes_cli.venv_sync.prepare_launch", return_value=None),
):
    import agent.process_bootstrap as pb
    assert callable(pb.build_keepalive_http_client)
    activation.assert_called_once()
print('PROBE_OK')
"""
                return subprocess.run(
                    [argv[0], "-c", probe], env=env, capture_output=True, text=True, timeout=30,
                )

            without = run_probe(reconcile=False)
            self.assertNotEqual(without.returncode, 0, without.stdout + without.stderr)
            self.assertIn("synthetic unsafe bootstrap overlay", without.stderr)

            with_fix = run_probe(reconcile=True)
            self.assertEqual(with_fix.returncode, 0, with_fix.stdout + with_fix.stderr)
            self.assertIn("PROBE_OK", with_fix.stdout)
