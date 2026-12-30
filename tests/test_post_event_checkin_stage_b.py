"""Stage B tests for Bridge opt-in post-event outcome_checkin and consent fingerprint stability."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import tempfile
import unittest

from astakos_followup_bridge.candidate_rules import OUTCOME_CHECKIN, classify
from astakos_followup_bridge.candidates import AutomaticPolicy, _signature
from astakos_followup_bridge.companion import Companion
from astakos_followup_bridge.gate import SendGatePolicy


class TestPostEventCheckinStageB(unittest.TestCase):
    def _make_past_event_fact(self, *, visibility="user_private", responsibility="owner", start_at="2026-12-29"):
        return {
            "id": "fact-past-event",
            "status": "active",
            "revision": 1,
            "verification_state": "user_confirmed",
            "visibility": visibility,
            "observed_at": "2026-12-28T22:00:00+00:00",
            "valid_from": "2026-12-28T22:00:00+00:00",
            "valid_until": None,
            "structured": {
                "followup_v1": {
                    "category": "commitment",
                    "status": "scheduled",
                    "responsibility": responsibility,
                    "episode_key": "ep-past-event-2026-12-29",
                    "start_at": start_at,
                }
            },
            "markers": [],
            "source_veto": False,
        }

    def test_opt_in_post_event_checkin_disabled_by_default(self):
        fact = self._make_past_event_fact()
        # 2026-12-30T23:00Z is past 2026-12-29 end (2026-12-29T22:00Z EET) + 24h (2026-12-30T22:00Z).
        now = datetime(2026, 12, 30, 23, 0, tzinfo=timezone.utc)
        hours = {"commitment": 24, OUTCOME_CHECKIN: 24}
        d_default = classify(fact, hours, now, post_event_outcome_checkin=False)
        self.assertEqual(d_default.status, "stale")
        self.assertEqual(d_default.reason, "time_passed")

    def test_opt_in_post_event_checkin_eligible_when_enabled_and_within_window(self):
        fact = self._make_past_event_fact()
        now = datetime(2026, 12, 30, 23, 0, tzinfo=timezone.utc)
        hours = {"commitment": 24, OUTCOME_CHECKIN: 24}
        d_optin = classify(fact, hours, now, post_event_outcome_checkin=True)
        self.assertEqual(d_optin.status, "eligible")
        self.assertEqual(d_optin.category, OUTCOME_CHECKIN)

    def test_opt_in_post_event_checkin_rejects_agent_and_non_private(self):
        now = datetime(2026, 12, 30, 23, 0, tzinfo=timezone.utc)
        hours = {"commitment": 24, OUTCOME_CHECKIN: 24}
        f_agent = self._make_past_event_fact(responsibility="agent")
        self.assertEqual(classify(f_agent, hours, now, post_event_outcome_checkin=True).status, "rejected")
        f_global = self._make_past_event_fact(visibility="global")
        self.assertEqual(classify(f_global, hours, now, post_event_outcome_checkin=True).status, "stale")

    def test_consent_fingerprint_unchanged_when_false_and_changes_when_true(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            auto = AutomaticPolicy(ceiling=3, include_unscoped=True, recheck_hours={"commitment": 24, OUTCOME_CHECKIN: 24})
            c_off = Companion(
                home=home, owner="o1", channel="telegram", recipient="123", language="el",
                cron_enabled=True, automatic=auto, gate_policy=SendGatePolicy(),
                live_delivery_enabled=True, continuous_delivery_enabled=True,
                show_notification_details=True, show_notification_questions=True,
                automatic_post_event_outcome_checkin=False,
            )
            c_on = Companion(
                home=home, owner="o1", channel="telegram", recipient="123", language="el",
                cron_enabled=True, automatic=auto, gate_policy=SendGatePolicy(),
                live_delivery_enabled=True, continuous_delivery_enabled=True,
                show_notification_details=True, show_notification_questions=True,
                automatic_post_event_outcome_checkin=True,
            )
            # m5_policy signature changes ONLY when opted in.
            self.assertNotEqual(_signature(c_off), _signature(c_on))
            # m6_live policy fingerprint changes ONLY when opted in.
            self.assertNotEqual(c_off._live_policy(), c_on._live_policy())
            # AutomaticPolicy repr stays byte-identical (no new field added to AutomaticPolicy!).
            self.assertEqual(repr(c_off.automatic), repr(c_on.automatic))


if __name__ == "__main__":
    unittest.main()
