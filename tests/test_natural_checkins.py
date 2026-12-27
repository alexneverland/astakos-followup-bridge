"""Outcome check-ins are distinct from scheduled reminders."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from astakos_followup_bridge.bridge_store import TimezoneDatabaseUnavailableError, normalize_utc_iso
from astakos_followup_bridge.candidate_rules import classify, project_structure
from astakos_followup_bridge.gate import SendGatePolicy, resolve_gate_tzinfo
from astakos_followup_bridge.hermes_plugin import run_tool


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

    def test_quiet_hours_and_date_only_follow_profile_timezone(self):
        test_time = datetime(2026, 12, 27, 21, tzinfo=timezone.utc)
        for zone, quiet, local_hour in (
            ("Europe/Athens", True, 23), ("America/New_York", False, 16),
            ("Asia/Tokyo", True, 6), ("UTC", False, 21),
        ):
            with self.subTest(zone=zone):
                self.assertEqual(SendGatePolicy(timezone=zone).is_quiet_hour(test_time), (quiet, local_hour))
        decision = self.decision(hours=1, envelope={"start_at": "2026-12-28"},
                                 structured_fields={"timezone": "Asia/Tokyo"})
        self.assertEqual(decision.next_at, "2026-12-28T16:00:00+00:00")

    def test_manual_schedule_uses_profile_zone_and_rejects_dst_ambiguity(self):
        config = SimpleNamespace(gate_policy=SendGatePolicy(timezone="America/New_York"))
        store = Mock()
        store.get_followup.return_value = {"status": "active", "state_version": 1}
        store.has_pending_restore_divergence.return_value = False
        store.transition_status.return_value = {"status": "transitioned"}
        for value, expected in (
            ("2027-01-05T09:00", "2027-01-05T14:00:00+00:00"),
            ("2027-01-05T09:00+09:00", "2027-01-05T00:00:00+00:00"),
        ):
            with self.subTest(value=value):
                result = run_tool("update", {"id": "test-item", "next_eval_at": value}, config, None, store, None)
                self.assertEqual(result["status"], "transitioned")
                self.assertEqual(store.transition_status.call_args.kwargs["next_eval_at_utc"], expected)
        store.transition_status.reset_mock()
        for value in ("2027-03-14T02:30", "2027-11-07T01:30"):
            result = run_tool("update", {"id": "test-item", "next_eval_at": value}, config, None, store, None)
            self.assertEqual(result, {"status": "utc_offset_required"})
        store.transition_status.assert_not_called()
        early = normalize_utc_iso("2027-11-07T01:30-04:00")
        late = normalize_utc_iso("2027-11-07T01:30-05:00")
        self.assertEqual(early, "2027-11-07T05:30:00+00:00")
        self.assertEqual(late, "2027-11-07T06:30:00+00:00")

    def test_without_tzdata_use_utc_or_explicit_offsets(self):
        with patch("astakos_followup_bridge.bridge_store._tzdb_available", return_value=False):
            self.assertIs(resolve_gate_tzinfo("UTC"), timezone.utc)
            self.assertEqual(normalize_utc_iso("2027-01-05T09:00", tz_name="UTC"), "2027-01-05T09:00:00+00:00")
            for zone in ("Europe/Athens", "America/New_York", "Asia/Tokyo"):
                with self.subTest(zone=zone):
                    with self.assertRaises(TimezoneDatabaseUnavailableError):
                        resolve_gate_tzinfo(zone)
                    self.assertEqual(normalize_utc_iso("2027-01-05T09:00+09:00", tz_name=zone),
                                     "2027-01-05T00:00:00+00:00")
