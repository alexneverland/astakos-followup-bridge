"""Targeted regression tests for adaptive outcome_checkin scheduling in Follow-up Bridge."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import math
from pathlib import Path
import tempfile
import unittest

from astakos_followup_bridge.authz_bridge import BridgeAccessContext, CandidateReadScope
from astakos_followup_bridge.bridge_store import BridgeStore
from astakos_followup_bridge.candidate_rules import (
    CHECKIN_DELAY_HOURS_MAX,
    CHECKIN_DELAY_HOURS_MIN,
    OUTCOME_CHECKIN,
    classify,
    project_structure,
    valid_checkin_delay_hours,
)
from astakos_followup_bridge.candidates import AutomaticPolicy, CandidateProcessor, _signature, _write_state, scope_key
from astakos_followup_bridge.companion import Companion
from astakos_followup_bridge.gate import SendGate, SendGatePolicy


def _make_checkin_fact(
    *,
    fact_id="f-adapt-1",
    revision=1,
    observed_at="2027-01-10T08:00:00+00:00",
    valid_until=None,
    envelope=None,
    structured_extra=None,
    parents=None,
    children=None,
):
    body = {
        "category": OUTCOME_CHECKIN,
        "status": "pending",
        "responsibility": "owner",
        "episode_key": "ep_adaptive_test",
    }
    body.update(envelope or {})
    raw_sv = {**(structured_extra or {}), "followup_v1": body}
    projected = project_structure(raw_sv)
    sv_json = json.dumps(raw_sv, sort_keys=True, separators=(",", ":"))
    content = "Synthetic event for adaptive check-in test."
    return {
        "id": fact_id,
        "profile_id": "test-profile",
        "owner_user_id": "o1",
        "status": "active",
        "revision": revision,
        "verification_state": "user_confirmed",
        "visibility": "user_private",
        "applicable_channel": None,
        "observed_at": observed_at,
        "valid_from": observed_at,
        "valid_until": valid_until,
        "structured": projected,
        "structured_value": raw_sv,
        "structured_value_json": sv_json,
        "structured_sha256": sha256(sv_json.encode("utf-8")).hexdigest(),
        "content": content,
        "content_sha256": sha256(content.encode("utf-8")).hexdigest(),
        "markers": [],
        "source_veto": False,
        "parents": list(parents or ()),
        "children": list(children or ()),
    }


class TestAdaptiveOutcomeCheckinBridge(unittest.TestCase):
    def test_valid_and_invalid_delay_values_and_fallback_to_12h(self):
        self.assertEqual((CHECKIN_DELAY_HOURS_MIN, CHECKIN_DELAY_HOURS_MAX), (1, 48))
        for ok, exp in ((1, 1), (3, 3), (48, 48), (12.0, 12)):
            self.assertEqual(valid_checkin_delay_hours(ok), exp)
        for bad in (None, True, False, 0, -1, 49, 2.5, math.nan, math.inf, "3"):
            self.assertIsNone(valid_checkin_delay_hours(bad))

        now = datetime(2027, 1, 10, 8, 0, tzinfo=timezone.utc)
        hours = {OUTCOME_CHECKIN: 12}

        # Exact end time + valid adaptive delay (3h) when opted in
        f_valid = _make_checkin_fact(envelope={
            "start_at": "2027-01-10T15:00:00+00:00",
            "end_at": "2027-01-10T17:00:00+00:00",
            "checkin_delay_hours": 3,
        })
        dec_on = classify(f_valid, hours, now, adaptive_outcome_checkin=True)
        self.assertEqual(dec_on.status, "eligible")
        self.assertEqual(dec_on.next_at, "2027-01-10T20:00:00+00:00")

        # When opt-in is OFF, ignores checkin_delay_hours and uses default 12h
        dec_off = classify(f_valid, hours, now, adaptive_outcome_checkin=False)
        self.assertEqual(dec_off.status, "eligible")
        self.assertEqual(dec_off.next_at, "2027-01-11T05:00:00+00:00")

        # Invalid or missing delay falls back cleanly to configured 12h
        for bad in (0, 49, True, "5", None):
            env = {
                "start_at": "2027-01-10T15:00:00+00:00",
                "end_at": "2027-01-10T17:00:00+00:00",
            }
            if bad is not None:
                env["checkin_delay_hours"] = bad
            f_bad = _make_checkin_fact(envelope=env)
            dec = classify(f_bad, hours, now, adaptive_outcome_checkin=True)
            self.assertEqual(dec.status, "eligible")
            self.assertEqual(dec.next_at, "2027-01-11T05:00:00+00:00")

        # Never notifies before event ends (minimum 1h after end_at)
        f_min = _make_checkin_fact(envelope={
            "start_at": "2027-01-10T15:00:00+00:00",
            "end_at": "2027-01-10T17:00:00+00:00",
            "checkin_delay_hours": 1,
        })
        dec_min = classify(f_min, hours, now, adaptive_outcome_checkin=True)
        self.assertGreater(datetime.fromisoformat(dec_min.next_at), datetime(2027, 1, 10, 17, 0, tzinfo=timezone.utc))

        # Policy disabled remains disabled even with valid checkin_delay_hours
        dec_disabled = classify(f_valid, {}, now, adaptive_outcome_checkin=True)
        self.assertEqual((dec_disabled.status, dec_disabled.reason), ("proposed", "outcome_checkin_policy_disabled"))

    def test_date_only_and_dst_transitions_and_quiet_hours_enforcement(self):
        hours = {OUTCOME_CHECKIN: 12}
        gate_policy = SendGatePolicy(timezone="Europe/Athens", quiet_start_hour=23, quiet_end_hour=8)

        # Spring-forward DST in Europe/Athens: 2027-03-28 (03:00 -> 04:00, UTC+2 -> UTC+3)
        # Date-only 2027-03-27 ends at 2027-03-28 00:00 EET = 2027-03-27T22:00:00Z.
        # +12h = 2027-03-28T10:00:00Z (13:00 EEST). +3h = 2027-03-28T01:00:00Z (04:00 EEST, quiet hour).
        now_spring = datetime(2027, 3, 27, 10, 0, tzinfo=timezone.utc)
        f_spring = _make_checkin_fact(
            observed_at=now_spring.isoformat(),
            envelope={"start_at": "2027-03-27", "timezone": "Europe/Athens", "checkin_delay_hours": 3},
        )
        dec_spring = classify(f_spring, hours, now_spring, gate_policy=gate_policy, adaptive_outcome_checkin=True)
        self.assertEqual(dec_spring.status, "eligible")
        self.assertEqual(dec_spring.next_at, "2027-03-28T01:00:00+00:00")
        # Quiet hour check at 01:00 UTC = 04:00 EEST -> True (held_night by SendGate)
        self.assertEqual(gate_policy.is_quiet_hour(datetime.fromisoformat(dec_spring.next_at)), (True, 4))

        # Fall-back DST in Europe/Athens: 2027-10-31 (04:00 -> 03:00, UTC+3 -> UTC+2)
        # Date-only 2027-10-30 ends at 2027-10-31 00:00 EEST = 2027-10-30T21:00:00Z.
        # +13h = 2027-10-31T10:00:00Z (12:00 EET, non-quiet).
        now_fall = datetime(2027, 10, 30, 10, 0, tzinfo=timezone.utc)
        f_fall = _make_checkin_fact(
            observed_at=now_fall.isoformat(),
            envelope={"start_at": "2027-10-30", "timezone": "Europe/Athens", "checkin_delay_hours": 13},
        )
        dec_fall = classify(f_fall, hours, now_fall, gate_policy=gate_policy, adaptive_outcome_checkin=True)
        self.assertEqual(dec_fall.status, "eligible")
        self.assertEqual(dec_fall.next_at, "2027-10-31T10:00:00+00:00")
        self.assertEqual(gate_policy.is_quiet_hour(datetime.fromisoformat(dec_fall.next_at)), (False, 12))

    def test_consent_fingerprint_requires_opt_in_and_preserves_default_compatibility(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            auto = AutomaticPolicy(ceiling=3, include_unscoped=True, recheck_hours={OUTCOME_CHECKIN: 12})
            c_off = Companion(
                home=home, owner="o1", channel="telegram", recipient="123", language="el",
                cron_enabled=True, automatic=auto, gate_policy=SendGatePolicy(),
                live_delivery_enabled=True, continuous_delivery_enabled=True,
                show_notification_details=True, show_notification_questions=True,
                automatic_adaptive_outcome_checkin=False,
            )
            c_on = Companion(
                home=home, owner="o1", channel="telegram", recipient="123", language="el",
                cron_enabled=True, automatic=auto, gate_policy=SendGatePolicy(),
                live_delivery_enabled=True, continuous_delivery_enabled=True,
                show_notification_details=True, show_notification_questions=True,
                automatic_adaptive_outcome_checkin=True,
            )
            self.assertNotEqual(_signature(c_off), _signature(c_on))
            self.assertNotEqual(c_off._live_policy(), c_on._live_policy())
            self.assertEqual(repr(c_off.automatic), repr(c_on.automatic))

    def test_revision_rebinds_without_duplicates_and_preserves_suppression_and_budget(self):
        now = datetime(2027, 1, 10, 8, 0, tzinfo=timezone.utc)
        f1 = _make_checkin_fact(
            fact_id="f-rev-1", revision=1,
            envelope={
                "start_at": "2027-01-10T15:00:00+00:00",
                "end_at": "2027-01-10T17:00:00+00:00",
                "checkin_delay_hours": 12,
            },
        )
        f2 = _make_checkin_fact(
            fact_id="f-rev-2", revision=2, parents=["f-rev-1"],
            envelope={
                "start_at": "2027-01-10T15:00:00+00:00",
                "end_at": "2027-01-10T17:00:00+00:00",
                "checkin_delay_hours": 3,
            },
        )
        f3_sup = _make_checkin_fact(
            fact_id="f-rev-3", revision=3, parents=["f-rev-2"],
            envelope={
                "start_at": "2027-01-10T15:00:00+00:00",
                "end_at": "2027-01-10T17:00:00+00:00",
                "checkin_delay_hours": 2,
                "notification_suppressed": True,
            },
        )
        facts = {"f-rev-1": f1, "f-rev-2": f2, "f-rev-3": f3_sup}

        class _FakeMemory:
            def get_candidate_fact(self, scope, fact_id, allow_unscoped_lineage=False):
                return dict(facts[fact_id]) if fact_id in facts else None

            def get_authorized_fact(self, fact_id, ctx, **kwargs):
                return dict(facts[fact_id]) if fact_id in facts else None

            def candidate_changes(self, scope, cursor, limit=1):
                return (0, 0, "anchor"), [], False

        fake_mem = _FakeMemory()
        auto = AutomaticPolicy(ceiling=3, include_unscoped=True, recheck_hours={OUTCOME_CHECKIN: 12})
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            mem_dir = home / "astakos_memory"
            mem_dir.mkdir(parents=True, exist_ok=True)
            (mem_dir / "owner-links.json").write_text(
                json.dumps({"desktop": {"d1": "o1"}, "telegram": {"123": "o1"}}), encoding="utf-8",
            )
            br_store = BridgeStore(home / "bridge.db", astakos_client=fake_mem)
            try:
                config = Companion(
                    home=home.resolve(), owner="o1", channel="telegram", recipient="123",
                    language="el", cron_enabled=True, automatic=auto,
                    gate_policy=SendGatePolicy(timezone="Europe/Athens"),
                    automatic_adaptive_outcome_checkin=True,
                )
                for item in facts.values():
                    item["profile_id"] = config.profile_id
                ctx = BridgeAccessContext(
                    profile_id=config.profile_id, owner_user_id="o1", verified_channel="telegram",
                    origin_channel="telegram", gateway_session_key="agent:main:telegram:dm:123",
                    is_multiplexed=True, scheduled_review_only=True, candidate_grant="g1",
                )
                proc = CandidateProcessor(config, ctx, br_store, fake_mem, clock=lambda: now)
                scope = CandidateReadScope(ctx, "g1", True, verified_recipient="telegram:123")
                state = {
                    "level": 3, "epoch": 1, "grant": "g1", "signature": _signature(config),
                    "cursor": 0, "sequence": 0, "anchor": "anchor", "sweep": "",
                }
                with br_store._lock:
                    conn = br_store._conn
                    _write_state(conn, proc.key, state)
                    conn.commit()

                    # Rev 1 enrolled with 12h delay -> 2027-01-11T05:00:00+00:00
                    conn.execute("BEGIN IMMEDIATE")
                    proc._consider(conn, scope, state, None, f1, now)
                    conn.commit()
                    fus = conn.execute("SELECT * FROM followups").fetchall()
                    self.assertEqual(len(fus), 1)
                    self.assertEqual(fus[0]["next_eval_at_utc"], "2027-01-11T05:00:00+00:00")
                    self.assertEqual((fus[0]["sends_count"], fus[0]["max_sends"]), (0, 1))

                    # Mark f1 superseded and revise to f2 (3h delay -> 2027-01-10T20:00:00+00:00)
                    f1["status"] = "superseded"
                    f1["children"] = ["f-rev-2"]
                    conn.execute("BEGIN IMMEDIATE")
                    proc._consider(conn, scope, state, None, f2, now)
                    conn.commit()
                    fus = conn.execute("SELECT * FROM followups").fetchall()
                    self.assertEqual(len(fus), 1)
                    self.assertEqual(fus[0]["bound_fact_id"], "f-rev-2")
                    self.assertEqual(fus[0]["next_eval_at_utc"], "2027-01-10T20:00:00+00:00")
                    self.assertEqual((fus[0]["sends_count"], fus[0]["max_sends"]), (0, 1))

                    # Quiet-hour SendGate check: if next_eval_at is during quiet hours, gate holds it
                    gate = SendGate(br_store, policy=SendGatePolicy(timezone="Europe/Athens", quiet_start_hour=23, quiet_end_hour=8))
                    fu_row = br_store.get_followup(fus[0]["id"], ctx=ctx)
                    # 2027-01-10T21:30Z = 23:30 EET (quiet hour) -> held_night
                    verdict_night = gate.evaluate_followup(fu_row, ctx=ctx, now=datetime(2027, 1, 10, 21, 30, tzinfo=timezone.utc))
                    self.assertEqual(verdict_night.decision, "held_night")
                    # 2027-01-10T19:00Z (before due 20:00Z) -> not_due (never before due/end)
                    verdict_early = gate.evaluate_followup(fu_row, ctx=ctx, now=datetime(2027, 1, 10, 19, 0, tzinfo=timezone.utc))
                    self.assertEqual(verdict_early.decision, "not_due")
                    # 2027-01-10T20:05Z = 22:05 EET (after due, outside quiet hours) -> eligible
                    verdict_ok = gate.evaluate_followup(fu_row, ctx=ctx, now=datetime(2027, 1, 10, 20, 5, tzinfo=timezone.utc))
                    self.assertEqual(verdict_ok.decision, "eligible")

                    # Exhausted delivery budget (1/1) must NEVER be reset or rearmed by a later delay revision
                    conn.execute(
                        "UPDATE followups SET sends_count = 1, last_sent_at_utc = ?, last_sent_fact_id = ?, last_sent_revision = 2, last_sent_msg_id = 'msg-1' WHERE id = ?",
                        ("2027-01-10T20:05:00+00:00", "f-rev-2", fus[0]["id"]),
                    )
                    conn.commit()
                    f2b = _make_checkin_fact(
                        fact_id="f-rev-2b", revision=3, parents=["f-rev-2"],
                        envelope={
                            "start_at": "2027-01-10T15:00:00+00:00",
                            "end_at": "2027-01-10T17:00:00+00:00",
                            "checkin_delay_hours": 6,
                        },
                    )
                    f2b["profile_id"] = config.profile_id
                    facts["f-rev-2b"] = f2b
                    f2["status"] = "superseded"
                    f2["children"] = ["f-rev-2b"]
                    conn.execute("BEGIN IMMEDIATE")
                    proc._consider(conn, scope, state, None, f2b, datetime(2027, 1, 10, 20, 10, tzinfo=timezone.utc))
                    conn.commit()
                    fus_after_budget = conn.execute("SELECT * FROM followups").fetchall()
                    self.assertEqual(len(fus_after_budget), 1)
                    self.assertEqual((fus_after_budget[0]["sends_count"], fus_after_budget[0]["max_sends"]), (1, 1))
                    fu_exhausted = br_store.get_followup(fus_after_budget[0]["id"], ctx=ctx)
                    verdict_max = gate.evaluate_followup(fu_exhausted, ctx=ctx, now=datetime(2027, 1, 11, 10, 0, tzinfo=timezone.utc))
                    self.assertEqual(verdict_max.decision, "max_sends_reached")

                    # Suppression on rev 4 closes/suppresses and a later rev 5 must NOT revive it
                    f3_sup["revision"] = 4
                    f3_sup["parents"] = ["f-rev-2b"]
                    f2b["status"] = "superseded"
                    f2b["children"] = ["f-rev-3"]
                    conn.execute("BEGIN IMMEDIATE")
                    proc._consider(conn, scope, state, None, f3_sup, datetime(2027, 1, 10, 20, 15, tzinfo=timezone.utc))
                    conn.commit()
                    fu_closed = conn.execute("SELECT * FROM followups WHERE id=?", (fus[0]["id"],)).fetchone()
                    self.assertEqual(fu_closed["status"], "cancelled")

                    f4_revive = _make_checkin_fact(
                        fact_id="f-rev-4", revision=5, parents=["f-rev-3"],
                        envelope={
                            "start_at": "2027-01-10T15:00:00+00:00",
                            "end_at": "2027-01-10T17:00:00+00:00",
                            "checkin_delay_hours": 1,
                        },
                    )
                    f4_revive["profile_id"] = config.profile_id
                    facts["f-rev-4"] = f4_revive
                    f3_sup["status"] = "superseded"
                    f3_sup["children"] = ["f-rev-4"]
                    conn.execute("BEGIN IMMEDIATE")
                    proc._consider(conn, scope, state, None, f4_revive, datetime(2027, 1, 10, 20, 20, tzinfo=timezone.utc))
                    conn.commit()
                    fus_final = conn.execute("SELECT * FROM followups").fetchall()
                    self.assertEqual(len(fus_final), 1)
                    self.assertEqual(fus_final[0]["status"], "cancelled")
            finally:
                br_store.close()

    def test_explicit_user_schedule_takes_priority_and_post_event_adaptive_delay_works(self):
        hours = {"commitment": 24, OUTCOME_CHECKIN: 12}
        gate_policy = SendGatePolicy(timezone="Europe/Athens")
        now = datetime(2027, 1, 10, 8, 0, tzinfo=timezone.utc)

        # Explicit check_at on a commitment wins over checkin_delay_hours (explicit user timing priority)
        f_explicit = _make_checkin_fact(
            observed_at=now.isoformat(),
            envelope={
                "category": "commitment",
                "status": "scheduled",
                "start_at": "2027-01-12",
                "check_at": "2027-01-11T16:00:00+00:00",
                "checkin_delay_hours": 2,
            },
        )
        dec_exp = classify(f_explicit, hours, now, gate_policy=gate_policy, adaptive_outcome_checkin=True)
        self.assertEqual((dec_exp.status, dec_exp.reason, dec_exp.schedule_policy), ("eligible", "explicit_schedule", "explicit"))
        self.assertEqual(dec_exp.next_at, "2027-01-11T16:00:00+00:00")

        # Post-event outcome_checkin on past date-only commitment honors adaptive delay when both flags enabled
        now_past = datetime(2027, 1, 13, 6, 0, tzinfo=timezone.utc)
        f_post = _make_checkin_fact(
            observed_at="2027-01-10T08:00:00+00:00",
            envelope={
                "category": "commitment",
                "status": "scheduled",
                "start_at": "2027-01-12",
                "timezone": "Europe/Athens",
                "checkin_delay_hours": 10,
            },
        )
        # End of 2027-01-12 Athens = 2027-01-12T22:00:00Z. +10h = 2027-01-13T08:00:00Z (10:00 EET).
        dec_post = classify(
            f_post, hours, now_past, gate_policy=gate_policy,
            post_event_outcome_checkin=True, adaptive_outcome_checkin=True,
        )
        self.assertEqual((dec_post.status, dec_post.category), ("eligible", OUTCOME_CHECKIN))
        self.assertEqual(dec_post.next_at, "2027-01-13T08:00:00+00:00")


if __name__ == "__main__":
    unittest.main()
