"""Stage B tests for Bridge opt-in post-event outcome_checkin and consent fingerprint stability."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import tempfile
import unittest

from astakos_followup_bridge.authz_bridge import BridgeAccessContext
from astakos_followup_bridge.bridge_store import BridgeStore
from astakos_followup_bridge.candidate_rules import CLASSIFIER_VERSION, OUTCOME_CHECKIN, classify
from astakos_followup_bridge.candidates import AutomaticPolicy, CandidateProcessor, _signature, scope_key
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

    def test_clock_driven_proposed_reclassifies_to_outcome_checkin_at_same_revision(self):
        import json as _json
        from hashlib import sha256
        from astakos_followup_bridge.authz_bridge import CandidateReadScope
        from astakos_followup_bridge.candidates import _write_state

        raw_sv = {
            "followup_v1": {
                "category": "commitment",
                "status": "scheduled",
                "responsibility": "owner",
                "episode_key": "ep-clock-reclass",
                "start_at": "2026-12-29",
            }
        }
        sv_json = _json.dumps(raw_sv, sort_keys=True, separators=(",", ":"))
        sv_sha = sha256(sv_json.encode("utf-8")).hexdigest()
        content_text = "Evening meeting on 2026-12-29."
        fact = {
            "id": "fact-clock-reclass",
            "profile_id": "test-profile",
            "owner_user_id": "o1",
            "status": "active",
            "revision": 1,
            "verification_state": "user_confirmed",
            "visibility": "user_private",
            "applicable_channel": None,
            "observed_at": "2026-12-28T22:00:00+00:00",
            "valid_from": "2026-12-28T22:00:00+00:00",
            "valid_until": None,
            "structured": raw_sv,
            "structured_value": raw_sv,
            "structured_value_json": sv_json,
            "structured_sha256": sv_sha,
            "content": content_text,
            "content_sha256": sha256(content_text.encode("utf-8")).hexdigest(),
            "markers": [],
            "source_veto": False,
            "parents": [],
            "children": [],
        }

        class _FakeMemory:
            def get_candidate_fact(self, scope, fact_id, allow_unscoped_lineage=False):
                return dict(fact) if fact_id == fact["id"] else None

            def get_authorized_fact(self, fact_id, ctx, **kwargs):
                return dict(fact) if fact_id == fact["id"] else None

            def candidate_changes(self, scope, cursor, limit=1):
                return (0, 0, "anchor"), [], False

        now = datetime(2026, 12, 30, 23, 0, tzinfo=timezone.utc)
        auto = AutomaticPolicy(
            ceiling=3, include_unscoped=True,
            recheck_hours={"commitment": 24, OUTCOME_CHECKIN: 24},
        )
        fake_mem = _FakeMemory()
        for opt_in in (True, False):
            with tempfile.TemporaryDirectory() as tmp:
                home = Path(tmp)
                prof = "test-profile"
                mem_dir = home / "astakos_memory"
                mem_dir.mkdir(parents=True, exist_ok=True)
                (mem_dir / "owner-links.json").write_text(
                    _json.dumps({"desktop": {"d1": "o1"}, "telegram": {"123": "o1"}}),
                    encoding="utf-8",
                )
                br_store = BridgeStore(home / "bridge.db", astakos_client=fake_mem)
                try:
                    config = Companion(
                        home=home.resolve(), owner="o1", channel="telegram", recipient="123",
                        language="en", cron_enabled=True, automatic=auto, gate_policy=SendGatePolicy(),
                        automatic_post_event_outcome_checkin=opt_in,
                    )
                    ctx = BridgeAccessContext(
                        profile_id=prof, owner_user_id="o1", verified_channel="telegram",
                        origin_channel="telegram", gateway_session_key="agent:main:telegram:dm:123",
                        is_multiplexed=True, scheduled_review_only=True, candidate_grant="g1",
                    )
                    proc = CandidateProcessor(config, ctx, br_store, fake_mem, clock=lambda: now)
                    scope_id = scope_key(config)
                    with br_store._lock:
                        conn = br_store._conn
                        state = {
                            "level": 3, "epoch": 1, "grant": "g1", "signature": _signature(config),
                            "cursor": 0, "sequence": 0, "anchor": "anchor", "sweep": "",
                        }
                        _write_state(conn, proc.key, state)
                        scope = CandidateReadScope(ctx, "g1", True, verified_recipient="telegram:123")
                        # Current-classifier proposed case at SAME revision 1 (no Memory mutation).
                        conn.execute(
                            """INSERT INTO candidate_cases
                               (id,scope,case_key,source_fact_id,source_revision,semantic,category,trigger_kind,
                                decision,reason,classifier,schedule_policy,next_eval_at,deadline,policy_epoch,
                                followup_id,created_at,updated_at)
                               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                            ("case-1", scope_id, "ck-clock-1", fact["id"], 1, "scheduled", "commitment",
                             "scheduled_recheck", "proposed", "clarify_time", CLASSIFIER_VERSION,
                             "event_policy_recheck", None, None, 1, None,
                             "2026-12-28T22:00:00+00:00", "2026-12-28T22:00:00+00:00"),
                        )
                        # Suppressed case and wrong-epoch case must NOT be reclassified.
                        conn.execute(
                            """INSERT INTO candidate_cases
                               (id,scope,case_key,source_fact_id,source_revision,semantic,category,trigger_kind,
                                decision,reason,classifier,schedule_policy,next_eval_at,deadline,policy_epoch,
                                followup_id,created_at,updated_at)
                               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                            ("case-old-epoch", scope_id, "ck-old-ep", fact["id"], 1, "scheduled", "commitment",
                             "scheduled_recheck", "proposed", "clarify_time", CLASSIFIER_VERSION,
                             "event_policy_recheck", None, None, 0, None,
                             "2026-12-28T22:00:00+00:00", "2026-12-28T22:00:00+00:00"),
                        )
                        conn.execute(
                            """INSERT INTO candidate_cases
                               (id,scope,case_key,source_fact_id,source_revision,semantic,category,trigger_kind,
                                decision,reason,classifier,schedule_policy,next_eval_at,deadline,policy_epoch,
                                followup_id,created_at,updated_at)
                               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                            ("case-sup", scope_id, "ck-sup", fact["id"], 1, "scheduled", "commitment",
                             "scheduled_recheck", "suppressed", "owner_cancelled", CLASSIFIER_VERSION,
                             "event_policy_recheck", None, None, 1, None,
                             "2026-12-28T22:00:00+00:00", "2026-12-28T22:00:00+00:00"),
                        )
                        conn.commit()
                        conn.execute("BEGIN IMMEDIATE")
                        proc._sweep_proposed_staleness(conn, scope, state, now)
                        conn.commit()
                        c1 = conn.execute("SELECT decision, reason, category, followup_id FROM candidate_cases WHERE id='case-1'").fetchone()
                        c_old = conn.execute("SELECT decision, reason, category, followup_id FROM candidate_cases WHERE id='case-old-epoch'").fetchone()
                        c_sup = conn.execute("SELECT decision, reason, category, followup_id FROM candidate_cases WHERE id='case-sup'").fetchone()
                    if opt_in:
                        self.assertEqual(c1["category"], OUTCOME_CHECKIN)
                        self.assertIn(c1["decision"], {"enrolled", "accepted"})
                        self.assertTrue(c1["followup_id"])
                        # Wrong-epoch case stays proposed (policy-epoch fence preserved).
                        self.assertEqual(c_old["decision"], "proposed")
                        self.assertIsNone(c_old["followup_id"])
                    else:
                        self.assertEqual(c1["decision"], "stale")
                        self.assertEqual(c1["reason"], "time_passed")
                    # Suppressed case untouched either way.
                    self.assertEqual(c_sup["decision"], "suppressed")
                    self.assertEqual(c_sup["reason"], "owner_cancelled")
                finally:
                    br_store.close()


if __name__ == "__main__":
    unittest.main()
