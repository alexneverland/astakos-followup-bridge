"""M5 integration coverage with isolated Bridge/Astakos databases and no provider calls."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock, patch

from astakos_followup_bridge import BridgeStore
from astakos_followup_bridge.candidates import CandidateProcessor, current_grant, scope_key
from astakos_followup_bridge.companion import Companion
from astakos_followup_bridge.hermes_cron import execute
from astakos_followup_bridge.hermes_plugin import run_command
from astakos_followup_bridge.review import ReviewQueue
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
            self.assertEqual(queue.wake(record_comparison=True), "held cooling")
            self.assertEqual(queue.wake(record_comparison=True), "held cooling")
            self.assertEqual(queue.digest()["autonomous_snapshot"]["held_item_ticks"], 1)
            self.assertEqual(queue.digest()["autonomous_snapshot"]["cooldown_comparison"],
                             {"held_due": 1, "checked": 1, "otherwise_eligible": 1})
            self.assertEqual(runner.transport.calls, [])
        self.assertEqual(path.read_bytes(), before)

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
