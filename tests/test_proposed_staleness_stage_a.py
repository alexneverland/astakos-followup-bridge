"""Stage A tests for Bridge stale proposed candidate expiry and time-based re-evaluation."""

from __future__ import annotations

from datetime import datetime, timezone
import unittest

from astakos_followup_bridge.candidate_rules import classify
from astakos_followup_bridge.candidates import CHANGE_ACTIONS


class TestProposedStalenessStageA(unittest.TestCase):
    def test_past_date_only_start_and_check_at_becomes_stale_not_clarify_time(self):
        fact = {
            "id": "fact-past-reply",
            "status": "active",
            "revision": 1,
            "verification_state": "user_confirmed",
            "visibility": "user_private",
            "observed_at": "2026-12-12T10:00:00+00:00",
            "valid_from": "2026-12-12T10:00:00+00:00",
            "valid_until": None,
            "structured": {
                "followup_v1": {
                    "category": "reply",
                    "status": "waiting_for_reply",
                    "episode_key": "reply-2026-12-13",
                    "start_at": "2026-12-13",
                    "check_at": "2026-12-13",
                }
            },
            "markers": [],
            "source_veto": False,
        }
        now = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
        decision = classify(fact, {"reply": 48}, now)
        self.assertEqual(decision.status, "stale")
        self.assertEqual(decision.reason, "time_passed")

    def test_future_date_only_start_and_check_at_stays_clarify_time(self):
        fact = {
            "id": "fact-future-reply",
            "status": "active",
            "revision": 1,
            "verification_state": "user_confirmed",
            "visibility": "user_private",
            "observed_at": "2026-12-30T10:00:00+00:00",
            "valid_from": "2026-12-30T10:00:00+00:00",
            "valid_until": None,
            "structured": {
                "followup_v1": {
                    "category": "reply",
                    "status": "waiting_for_reply",
                    "episode_key": "reply-2027-01-05",
                    "start_at": "2027-01-05",
                    "check_at": "2027-01-05",
                }
            },
            "markers": [],
            "source_veto": False,
        }
        now = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
        decision = classify(fact, {"reply": 48}, now)
        self.assertEqual(decision.status, "proposed")
        self.assertEqual(decision.reason, "clarify_time")

    def test_past_single_date_only_check_at_becomes_stale(self):
        fact = {
            "id": "fact-past-single-check",
            "status": "active",
            "revision": 1,
            "verification_state": "user_confirmed",
            "visibility": "user_private",
            "observed_at": "2026-12-10T10:00:00+00:00",
            "valid_from": "2026-12-10T10:00:00+00:00",
            "valid_until": None,
            "structured": {
                "followup_v1": {
                    "category": "task",
                    "status": "pending",
                    "episode_key": "task-2026-12-12",
                    "check_at": "2026-12-12",
                }
            },
            "markers": [],
            "source_veto": False,
        }
        now = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
        decision = classify(fact, {"task": 24}, now)
        self.assertEqual(decision.status, "stale")
        self.assertEqual(decision.reason, "time_passed")

    def test_change_actions_include_lifecycle_actions(self):
        self.assertIn("ARCHIVE_UNCONFIRMED", CHANGE_ACTIONS)
        self.assertIn("DEDUP_SUPERSEDE", CHANGE_ACTIONS)


if __name__ == "__main__":
    unittest.main()
