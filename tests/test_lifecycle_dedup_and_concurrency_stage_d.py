"""Stage D Bridge tests: suppression & lifetime send-budget preservation across duplicate lineage."""

from __future__ import annotations

from datetime import datetime, timezone
import unittest

from astakos_followup_bridge.candidate_rules import classify, project_structure


class TestDedupLineageSuppressionStageD(unittest.TestCase):
    def test_notification_suppressed_flag_blocks_enrollment_and_preserves_lineage_keys(self):
        raw_sv = {
            "followup_v1": {
                "category": "task",
                "status": "pending",
                "responsibility": "owner",
                "episode_key": "ep-new-dup",
                "notification_suppressed": True,
                "dedup_lineage_episode_keys": ["ep-old-dup", "ep-new-dup"],
            }
        }
        projected = project_structure(raw_sv)
        self.assertTrue(projected["followup_v1"]["notification_suppressed"])
        self.assertEqual(
            projected["followup_v1"]["dedup_lineage_episode_keys"],
            ["ep-old-dup", "ep-new-dup"],
        )
        fact = {
            "id": "fact-suppressed-lineage",
            "status": "active",
            "revision": 2,
            "verification_state": "user_confirmed",
            "visibility": "user_private",
            "observed_at": "2026-12-30T10:00:00+00:00",
            "valid_from": "2026-12-30T10:00:00+00:00",
            "valid_until": None,
            "structured": projected,
            "markers": [],
            "source_veto": False,
        }
        dec = classify(fact, {"task": 24}, datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc))
        self.assertEqual(dec.status, "resolved")
        self.assertEqual(dec.reason, "owner_suppressed")


if __name__ == "__main__":
    unittest.main()
