"""Synthetic owner responsibility gates; no real delivery."""
from datetime import datetime, timezone
import unittest
from astakos_followup_bridge.candidate_rules import classify, project_structure, owner_checkin_allowed

class ResponsibilityTests(unittest.TestCase):
    def test_legacy_and_explicit_owner_allowed(self):
        for fields in ({},{"responsibility":"owner"}):
            self.assertTrue(owner_checkin_allowed({"followup_v1":fields}))

    def test_agent_unknown_and_malformed_projection_fail_closed(self):
        for value in ("agent", "unknown", None, [], {}, True, "OWNER", "x"*200):
            raw = {"followup_v1":{"category":"task","status":"scheduled","episode_key":"job","responsibility":value}}
            self.assertFalse(owner_checkin_allowed(raw))
            self.assertFalse(owner_checkin_allowed(project_structure(raw)))
            fact = {"structured":project_structure(raw),"verification_state":"user_confirmed",
                    "markers":[], "observed_at":"2026-12-11T08:00:00+00:00"}
            decision = classify(fact, {"task":24}, datetime(2026,12,11,9,tzinfo=timezone.utc))
            self.assertEqual((decision.status,decision.reason),("rejected","not_owner_responsibility"))

    def test_terminal_resolution_remains_allowed(self):
        raw={"followup_v1":{"category":"task","status":"completed","episode_key":"job","responsibility":"agent"}}
        fact={"structured":project_structure(raw),"verification_state":"user_confirmed","markers":[]}
        decision=classify(fact,{"task":24},datetime(2026,12,11,9,tzinfo=timezone.utc))
        self.assertEqual((decision.status,decision.reason),("resolved","confirmed_completion"))
