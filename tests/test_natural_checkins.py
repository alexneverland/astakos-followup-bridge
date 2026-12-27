"""Outcome check-ins are distinct from scheduled reminders."""

from datetime import datetime, timedelta, timezone
import unittest

from astakos_followup_bridge.candidate_rules import classify, project_structure


class NaturalCheckinTests(unittest.TestCase):
    now = datetime(2026, 12, 27, 8, tzinfo=timezone.utc)

    def decision(self, *, hours=12, envelope=None, now=None, structured_fields=None, **fact_fields):
        body = {"category": "outcome_checkin", "status": "pending", "responsibility": "owner",
                "episode_key": "workshop_outcome"}
        body.update(envelope or {})
        fact = {
            "verification_state": "user_confirmed", "visibility": "user_private", "observed_at": self.now.isoformat(),
            "structured": project_structure({**(structured_fields or {}), "followup_v1": body}), **fact_fields,
        }
        return classify(fact, {} if hours is None else {"outcome_checkin": hours}, now or self.now)

    def test_outcome_checkin_after_event_is_not_a_pre_event_reminder(self):
        decision = self.decision(envelope={
            "start_at": "2026-12-28T15:00:00+00:00", "end_at": "2026-12-28T17:00:00+00:00",
        })
        self.assertEqual(decision.status, "eligible")
        self.assertEqual(decision.next_at, "2026-12-29T05:00:00+00:00")
        self.assertEqual(decision.reason, "outcome_checkin")
        self.assertEqual(decision.schedule_policy, "policy_recheck")
        self.assertIsNone(decision.deadline)

    def test_date_only_uses_local_end_of_last_event_day(self):
        decision = self.decision(hours=1, envelope={
            "start_at": "2026-12-28", "end_at": "2026-12-29", "timezone": "Europe/Athens",
        })
        self.assertEqual(decision.next_at, "2026-12-29T23:00:00+00:00")
        self.assertEqual(decision.event_policy_expiry, "2026-12-31T23:00:00+00:00")
        other_zone = self.decision(hours=1, envelope={"start_at": "2026-12-28"},
                                   structured_fields={"timezone": "America/Los_Angeles"})
        self.assertEqual(other_zone.next_at, "2026-12-29T09:00:00+00:00")

    def test_undated_opt_in_expiry_and_resolution(self):
        self.assertEqual(self.decision(hours=None).reason, "outcome_checkin_policy_disabled")
        self.assertEqual(self.decision().next_at, "2026-12-27T20:00:00+00:00")
        stale = self.decision(now=self.now + timedelta(hours=60))
        self.assertEqual((stale.status, stale.reason), ("stale", "checkin_window_passed"))
        for status in ("completed", "ολοκληρώθηκε", "oloklirothike"):
            with self.subTest(status=status):
                self.assertEqual(self.decision(hours=None, envelope={"status": status}).status, "resolved")

    def test_deny_ambiguous_source_and_explicit_reminders(self):
        for fields in ({"responsibility": "agent"}, {"episode_key": ""}, {"hypothetical": True},
                       {"check_at": "2026-12-28T08:00:00Z"}, {"start_at": []},
                       {"start_at": "2026-12-28T08:00:00Z"}, {"start_at": "2026-12-28", "timezone": "bad"}):
            with self.subTest(fields=fields):
                self.assertNotEqual(self.decision(envelope=fields).status, "eligible")
        self.assertEqual(self.decision(verification_state="assistant_inferred").reason, "unconfirmed")
        self.assertEqual(self.decision(visibility="global").reason, "invalid_outcome_checkin")
