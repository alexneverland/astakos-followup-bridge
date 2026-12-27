"""Outcome check-ins are distinct from scheduled reminders."""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

from astakos_followup_bridge.candidate_rules import classify, project_structure
from astakos_followup_bridge.gate import AutonomousCoexistenceReader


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

    def test_autonomous_reader_distinguishes_absent_disabled_active_and_corrupt(self):
        job = {
            "id": "1", "name": "proactive follow-ups", "enabled": True,
            "state": "scheduled", "script": "followup-digest.py", "monitor_script": "followup-wake.py",
        }
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            db = home / "plugin-data" / "hermes-autonomous" / "followups.db"
            # Absent DB
            self.assertEqual(AutonomousCoexistenceReader(db, home=home).read_snapshot().status, "absent")
            # Create valid DB with one active subject
            db.parent.mkdir(parents=True, exist_ok=True)
            with closing(sqlite3.connect(db)) as conn:
                conn.execute("CREATE TABLE followups (subject TEXT, status TEXT)")
                conn.execute("INSERT INTO followups VALUES ('Workshop outcome', 'active')")
                conn.commit()
            # No config.yaml / jobs.json -> unknown, keeps reading DB
            self.assertEqual(AutonomousCoexistenceReader(db, home=home).read_snapshot().status, "ok")
            # Disabled via deny-list
            (home / "config.yaml").write_text("plugins:\n  disabled:\n    - hermes-autonomous\n", encoding="utf-8")
            self.assertEqual(AutonomousCoexistenceReader(db, home=home).read_snapshot().status, "disabled")
            # Disabled via allow-list omission
            (home / "config.yaml").write_text("plugins:\n  enabled:\n    - astakos-memory\n", encoding="utf-8")
            self.assertEqual(AutonomousCoexistenceReader(db, home=home).read_snapshot().status, "disabled")
            # Active cron overrides disabled plugin config (fail-safe)
            cron_dir = home / "cron"
            cron_dir.mkdir(exist_ok=True)
            (cron_dir / "jobs.json").write_text(json.dumps({"jobs": [job]}), encoding="utf-8")
            self.assertEqual(AutonomousCoexistenceReader(db, home=home).read_snapshot().status, "ok")
            # Paused cron disables even when plugin enabled
            (home / "config.yaml").write_text("plugins:\n  enabled:\n    - hermes-autonomous\n", encoding="utf-8")
            (cron_dir / "jobs.json").write_text(json.dumps({"jobs": [{**job, "enabled": False, "state": "paused"}]}), encoding="utf-8")
            self.assertEqual(AutonomousCoexistenceReader(db, home=home).read_snapshot().status, "disabled")
            # Corrupt jobs.json fails safe
            (cron_dir / "jobs.json").write_text("{bad json", encoding="utf-8")
            self.assertEqual(AutonomousCoexistenceReader(db, home=home).read_snapshot().status, "ok")
            # Active + corrupt DB -> read_error
            (cron_dir / "jobs.json").write_text(json.dumps({"jobs": [job]}), encoding="utf-8")
            db.write_bytes(b"corrupt")
            self.assertEqual(AutonomousCoexistenceReader(db, home=home).read_snapshot().status, "read_error")

    def test_plugins_config_fallback_works_without_yaml_or_hermes_cli(self):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            db = home / "plugin-data" / "hermes-autonomous" / "followups.db"
            db.parent.mkdir(parents=True, exist_ok=True)
            with closing(sqlite3.connect(db)) as conn:
                conn.execute("CREATE TABLE followups (subject TEXT, status TEXT)")
                conn.execute("INSERT INTO followups VALUES ('Workshop outcome', 'active')")
                conn.commit()
            reader = AutonomousCoexistenceReader(db, home=home)
            with patch.dict(sys.modules, {"yaml": None, "hermes_cli": None, "hermes_cli.config": None}):
                for text, expected in (
                    ("model: demo\nplugins:\n  disabled:\n    - hermes-autonomous\n", "disabled"),
                    ("plugins:\n  enabled: [astakos-memory] # allow-list\n", "disabled"),
                    ("plugins:\n  enabled:\n    - \"hermes-autonomous\"\n  disabled: ['hermes-autonomous']\n", "disabled"),
                    ("plugins:\n  enabled: []\n", "disabled"),
                    ("plugins:\n  enabled:\n    - hermes-autonomous\n", "ok"),
                    ("plugins:\n  disabled:\n    - hermes-autonomous\n  disabled:\n    - other\n", "ok"),
                    ("plugins: &a {disabled: [hermes-autonomous]}\n", "ok"),
                    ("plugins:\n  disabled: [123]\n", "ok"),
                    ("plugins:\n  disabled: [\"hermes-autonomous\n", "ok"),
                    ("plugins:\n  disabled:\n    - 'unclosed\n", "ok"),
                ):
                    with self.subTest(text=text):
                        (home / "config.yaml").write_text(text, encoding="utf-8")
                        self.assertEqual(reader.read_snapshot().status, expected)
