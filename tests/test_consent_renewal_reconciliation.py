"""Regression tests for bounded consent-renewal grant reconciliation in Bridge M5."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
import os
import tempfile
import unittest

from astakos_followup_bridge.candidates import CandidateProcessor, current_grant
from astakos_followup_bridge.hermes_plugin import run_command
from astakos_followup_bridge.review import ReviewQueue
from tests.test_m5_candidates import SETTINGS, SyntheticProfile


class ConsentRenewalReconciliationTests(unittest.TestCase):
    def _make_profile(self, *, settings_override=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        settings = {
            **SETTINGS,
            "automatic_recheck_hours": {"outcome_checkin": 12, "task": 12},
            "automatic_post_event_outcome_checkin": True,
            "automatic_adaptive_outcome_checkin": False,
            "show_notification_details": True,
            "show_notification_questions": True,
        }
        if settings_override:
            settings.update(settings_override)
        p = SyntheticProfile(tmp.name, settings=settings)
        self.addCleanup(p.memory.close)
        return p

    def _create_enrolled_outcome_checkin(self, p, *, key="dinner-2026-12-31"):
        p.enable()
        p.now = datetime(2026, 12, 31, 15, 31, tzinfo=timezone.utc)
        fid = p.add(
            f"event.{key}",
            {
                "followup_v1": {
                    "category": "outcome_checkin",
                    "status": "committed",
                    "responsibility": "owner",
                    "episode_key": key,
                    "notification_title": "Dinner",
                    "start_at": "2026-12-31",
                }
            },
        )
        p.now = datetime(2027, 1, 1, 10, 0, tzinfo=timezone.utc)
        p.tick()
        rows = [r for r in p.rows() if r["root_fact_id"] == fid]
        self.assertEqual(len(rows), 1)
        return fid, rows[0]

    def test_renewal_reconciles_active_enrolled_followup_preserving_identity_schedule_and_budget(self):
        p = self._make_profile()
        fid, before = self._create_enrolled_outcome_checkin(p)
        old_grant = before["condition"]["bridge_m5_grant"]
        self.assertEqual(before["status"], "active")
        self.assertEqual(before["sends_count"], 0)
        self.assertEqual(before["max_sends"], 1)

        # Rotate policy epoch twice without creating any new Memory revision.
        p.config = replace(p.config, automatic_adaptive_outcome_checkin=True)
        p.enable("enroll")
        p.config = replace(p.config, automatic=replace(p.config.automatic, recheck_hours={**p.config.automatic.recheck_hours, "task": 24}))
        p.enable("enroll")
        p.now = datetime(2027, 1, 1, 10, 5, tzinfo=timezone.utc)
        p.tick()

        with p.open() as (worker, store, reconciler, runner):
            new_grant = current_grant(p.config, store)
            self.assertNotEqual(new_grant, old_grant)
            scoped = replace(worker.ctx, scheduled_review_only=True, candidate_grant=new_grant)
            visible = store.list_followups(ctx=scoped, statuses=("active",))
            self.assertEqual(len(visible), 1)
            after = visible[0]
            self.assertEqual(after["id"], before["id"])
            self.assertEqual(after["bound_fact_id"], fid)
            self.assertEqual(after["bound_revision"], before["bound_revision"])
            self.assertEqual(after["next_eval_at_utc"], before["next_eval_at_utc"])
            self.assertEqual(after["deadline_utc"], before["deadline_utc"])
            self.assertEqual(after["sends_count"], 0)
            self.assertEqual(after["max_sends"], 1)
            self.assertEqual(after["condition"]["bridge_m5_grant"], new_grant)
            self.assertTrue(after["condition"].get("bridge_m4_review"))

            case = store._conn.execute(
                "SELECT decision, reason, policy_epoch FROM candidate_cases WHERE followup_id=?",
                (after["id"],),
            ).fetchone()
            self.assertEqual(case["decision"], "enrolled")
            self.assertEqual(case["reason"], "grant_reconciled")
            self.assertEqual(case["policy_epoch"], 3)

            ev = store._conn.execute(
                "SELECT event_type, detail_json FROM followup_events WHERE followup_id=? AND event_type='CANDIDATE_GRANT_RECONCILED'",
                (after["id"],),
            ).fetchone()
            self.assertIsNotNone(ev)
            self.assertEqual(json.loads(ev["detail_json"]).get("reason"), "consent_epoch_renewed")

            # Confirm ReviewQueue sees it after renewal.
            q = ReviewQueue(p.config, worker.ctx, store, reconciler, runner, lambda: p.now)
            self.assertIn(after["id"], q.rows())

    def test_downgrade_to_create_strips_m4_enrollment_flag(self):
        p = self._make_profile()
        _, before = self._create_enrolled_outcome_checkin(p)
        old_grant = before["condition"]["bridge_m5_grant"]

        p.enable("create")
        p.now = datetime(2027, 1, 1, 10, 5, tzinfo=timezone.utc)
        p.tick()

        with p.open() as (worker, store, reconciler, runner):
            new_grant = current_grant(p.config, store)
            self.assertNotEqual(new_grant, old_grant)
            row = store._conn.execute(
                "SELECT status, condition_json FROM followups WHERE id=?",
                (before["id"],),
            ).fetchone()
            cond = json.loads(row["condition_json"])
            self.assertEqual(row["status"], "active")
            self.assertEqual(cond["bridge_m5_grant"], new_grant)
            self.assertNotIn("bridge_m4_review", cond)
            case = store._conn.execute(
                "SELECT decision, reason FROM candidate_cases WHERE followup_id=?",
                (before["id"],),
            ).fetchone()
            self.assertEqual(case["decision"], "accepted")
            self.assertEqual(case["reason"], "grant_reconciled")

    def test_revoked_consent_and_disabled_feature_fail_closed(self):
        p = self._make_profile()
        _, before = self._create_enrolled_outcome_checkin(p)
        old_grant = before["condition"]["bridge_m5_grant"]

        # auto off (revoked): tick must do nothing and grant stays old.
        with p.open(interactive=True) as (_, store, reconciler, runner):
            run_command("auto off", p.config, p.owner, store, reconciler, runner)
        p.now = datetime(2027, 1, 1, 10, 5, tzinfo=timezone.utc)
        self.assertEqual(p.tick(), 0)
        with p.open() as (worker, store, reconciler, runner):
            self.assertEqual(current_grant(p.config, store), "")
            row = store._conn.execute("SELECT condition_json FROM followups WHERE id=?", (before["id"],)).fetchone()
            self.assertEqual(json.loads(row["condition_json"])["bridge_m5_grant"], old_grant)

        # Re-enable with outcome_checkin policy disabled: must NOT renew grant.
        p.config = replace(
            p.config,
            automatic=replace(p.config.automatic, recheck_hours={"task": 12}),
        )
        p.enable("enroll")
        p.tick()
        with p.open() as (worker, store, reconciler, runner):
            new_grant = current_grant(p.config, store)
            row = store._conn.execute("SELECT condition_json FROM followups WHERE id=?", (before["id"],)).fetchone()
            self.assertEqual(json.loads(row["condition_json"])["bridge_m5_grant"], old_grant)
            scoped = replace(worker.ctx, scheduled_review_only=True, candidate_grant=new_grant)
            self.assertEqual(store.list_followups(ctx=scoped, statuses=("active",)), [])

    def test_include_unscoped_revoked_fails_closed(self):
        p = self._make_profile()
        _, before = self._create_enrolled_outcome_checkin(p)
        old_grant = before["condition"]["bridge_m5_grant"]

        p.config = replace(
            p.config,
            automatic=replace(p.config.automatic, include_unscoped=False),
        )
        p.enable("enroll")
        p.now = datetime(2027, 1, 1, 10, 5, tzinfo=timezone.utc)
        p.tick()

        with p.open() as (worker, store, reconciler, runner):
            row = store._conn.execute("SELECT condition_json FROM followups WHERE id=?", (before["id"],)).fetchone()
            self.assertEqual(json.loads(row["condition_json"])["bridge_m5_grant"], old_grant)

    def test_cancelled_suppressed_and_uncertain_sent_are_never_reactivated_or_renewed(self):
        p = self._make_profile()
        _, fu_cancel = self._create_enrolled_outcome_checkin(p, key="dinner-cancel")
        _, fu_uncertain = self._create_enrolled_outcome_checkin(p, key="dinner-uncertain")
        old_grant = fu_cancel["condition"]["bridge_m5_grant"]

        with p.open() as (worker, store, reconciler, runner):
            store._conn.execute(
                "UPDATE followups SET status='cancelled', close_reason='owner_cancelled' WHERE id=?",
                (fu_cancel["id"],),
            )
            store._conn.execute(
                "UPDATE followups SET status='uncertain_sent' WHERE id=?",
                (fu_uncertain["id"],),
            )
            store._conn.commit()

        p.config = replace(p.config, automatic_adaptive_outcome_checkin=True)
        p.enable("enroll")
        p.now = datetime(2027, 1, 1, 10, 5, tzinfo=timezone.utc)
        p.tick()

        with p.open() as (worker, store, reconciler, runner):
            rc = store._conn.execute("SELECT status, condition_json FROM followups WHERE id=?", (fu_cancel["id"],)).fetchone()
            ru = store._conn.execute("SELECT status, condition_json FROM followups WHERE id=?", (fu_uncertain["id"],)).fetchone()
            self.assertEqual(rc["status"], "cancelled")
            self.assertEqual(json.loads(rc["condition_json"])["bridge_m5_grant"], old_grant)
            self.assertEqual(ru["status"], "uncertain_sent")
            self.assertEqual(json.loads(ru["condition_json"])["bridge_m5_grant"], old_grant)

    def test_active_lease_defers_and_retries_on_next_tick(self):
        p = self._make_profile()
        _, before = self._create_enrolled_outcome_checkin(p)
        old_grant = before["condition"]["bridge_m5_grant"]

        p.config = replace(p.config, automatic_adaptive_outcome_checkin=True)
        p.enable("enroll")
        p.now = datetime(2027, 1, 1, 10, 5, tzinfo=timezone.utc)
        lease_until = (p.now + timedelta(minutes=10)).isoformat()
        with p.open() as (worker, store, reconciler, runner):
            store._conn.execute(
                "UPDATE followups SET lease_owner='w1', lease_until_utc=? WHERE id=?",
                (lease_until, before["id"]),
            )
            store._conn.commit()

        p.tick()
        with p.open() as (worker, store, reconciler, runner):
            row = store._conn.execute("SELECT condition_json FROM followups WHERE id=?", (before["id"],)).fetchone()
            self.assertEqual(json.loads(row["condition_json"])["bridge_m5_grant"], old_grant)
            # Clear lease and verify next tick reconciles cleanly.
            store._conn.execute(
                "UPDATE followups SET lease_owner=NULL, lease_until_utc=NULL WHERE id=?",
                (before["id"],),
            )
            store._conn.commit()

        p.now = p.now + timedelta(minutes=1)
        p.tick()
        with p.open() as (worker, store, reconciler, runner):
            new_grant = current_grant(p.config, store)
            row = store._conn.execute("SELECT condition_json FROM followups WHERE id=?", (before["id"],)).fetchone()
            self.assertEqual(json.loads(row["condition_json"])["bridge_m5_grant"], new_grant)

    def test_revoked_source_fact_cancels_stale_epoch_managed_followup(self):
        p = self._make_profile()
        if not hasattr(p.memory, "revoke_fact"):
            if os.environ.get("ASTAKOS_REQUIRE_PAIRED_MEMORY") == "1":
                self.fail("Paired Memory must provide revoke_fact()")
            self.skipTest("offline Memory fixture predates revoke_fact()")
        fid, before = self._create_enrolled_outcome_checkin(p)

        # Rotate epoch without running grant reconciliation first, then revoke source fact.
        p.config = replace(p.config, automatic_adaptive_outcome_checkin=True)
        p.enable("enroll")
        p.memory.revoke_fact(fid, ctx=p.memory_scope, now=p.now)
        p.now = datetime(2027, 1, 1, 10, 5, tzinfo=timezone.utc)
        p.tick()

        with p.open() as (worker, store, reconciler, runner):
            row = store._conn.execute("SELECT status, close_reason FROM followups WHERE id=?", (before["id"],)).fetchone()
            self.assertEqual(row["status"], "cancelled")
            self.assertEqual(row["close_reason"], "bound_fact_revoked")

    def test_grant_reconcile_rejects_schedule_tampering(self):
        p = self._make_profile()
        _, before = self._create_enrolled_outcome_checkin(p)
        with p.open() as (worker, store, reconciler, runner):
            grant = before["condition"]["bridge_m5_grant"]
            ctx = replace(worker.ctx, scheduled_review_only=True, candidate_grant=grant)
            with store._conn:
                with self.assertRaises(RuntimeError):
                    store.transition_status(
                        before["id"],
                        "active",
                        ctx=ctx,
                        actor="m5_policy",
                        expected_status="active",
                        event_type="CANDIDATE_GRANT_RECONCILED",
                        condition={**before["condition"], "bridge_m5_grant": "new-grant"},
                        next_eval_at_utc="2027-01-02T10:00:00+00:00",
                        _candidate_transaction=store._conn,
                    )
                with self.assertRaises(RuntimeError):
                    store.transition_status(
                        before["id"],
                        "active",
                        ctx=ctx,
                        actor="m5_policy",
                        expected_status="active",
                        event_type="CANDIDATE_GRANT_RECONCILED",
                        condition={**before["condition"], "bridge_m5_grant": "new-grant", "category": "task"},
                        _candidate_transaction=store._conn,
                    )


if __name__ == "__main__":
    unittest.main()
