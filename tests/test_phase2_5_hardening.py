"""Phase 2.5 Follow-up Bridge hardening regressions (Red -> Green)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest

from astakos_followup_bridge import (
    AstakosReadOnlyClient,
    BridgeAccessContext,
    BridgeStore,
    Reconciler,
    SendGate,
    SendGatePolicy,
    canonical_profile_id,
)
from astakos_followup_bridge.bridge_store import utc_now
from astakos_followup_bridge.candidate_rules import confirmed_recheck_anchor, confirmed_reschedule_anchor
from astakos_followup_bridge.candidates import AutomaticPolicy, CandidateProcessor, LEVELS
from astakos_followup_bridge.companion import Companion
from astakos_followup_bridge.delivery import DeliveryRunner, PreSendVerifier, RecipientAuthorizer
from astakos_followup_bridge.renderer import NotificationRenderer

from tests.test_lifecycle_reliability import _create_astakos_db, _insert_fact


def _set_fact_field(db_path: Path, fact_id: str, **fields: object) -> None:
    if not fields:
        return
    cols = ", ".join(f"{k} = ?" for k in fields)
    vals = list(fields.values()) + [fact_id]
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(f"UPDATE facts SET {cols} WHERE id = ?", vals)
        conn.commit()
    finally:
        conn.close()


def _append_log(db_path: Path, profile_id: str, action: str, target_id: str, ts: str, slot_key: str = "") -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "INSERT INTO curator_log (ts, profile_id, session_id, action, target_id, slot_key, reason, source) "
            "VALUES (?, ?, '', ?, ?, ?, '', 'tool')",
            (ts, profile_id, action, target_id, slot_key),
        )
        conn.execute(
            "UPDATE schema_meta SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT) WHERE key = 'mutation_seq'"
        )
        conn.commit()
    finally:
        conn.close()


def _make_companion(home: Path, owner: str = "owner_1", recipient: str = "123456789") -> Companion:
    mem_dir = home / "astakos_memory"
    mem_dir.mkdir(parents=True, exist_ok=True)
    (mem_dir / "owner-links.json").write_text(
        json.dumps({"telegram": {recipient: owner}, "desktop": {"desk-1": owner}, "local": {"desk-1": owner}}),
        encoding="utf-8",
    )
    auto = AutomaticPolicy(
        ceiling=LEVELS["enroll"],
        include_unscoped=True,
        recheck_hours={"delivery": 24, "appointment": 24, "reply": 24},
    )
    return Companion(
        home=home.resolve(),
        owner=owner,
        channel="telegram",
        recipient=recipient,
        language="en",
        cron_enabled=True,
        automatic=auto,
        gate_policy=SendGatePolicy(timezone="UTC", quiet_start_hour=0, quiet_end_hour=0, cooldown_minutes=0),
        live_delivery_enabled=False,
        continuous_delivery_enabled=False,
        show_notification_details=True,
        show_notification_questions=True,
    )


class TestPhase25BridgeHardeningOffline(unittest.TestCase):
    def _setup_env(self, td: str):
        home = Path(td)
        config = _make_companion(home)
        astakos_db = home / "astakos_memory" / "astakos_memory.db"
        bridge_db = home / "plugin-data" / "astakos-followup-bridge" / "bridge.db"
        _create_astakos_db(astakos_db)
        ctx = BridgeAccessContext(
            profile_id=config.profile_id,
            owner_user_id=config.owner,
            verified_channel="telegram",
            origin_channel="telegram",
            gateway_session_key="agent:default:telegram:dm:123456789",
        )
        return home, config, astakos_db, bridge_db, ctx

    def test_b1a_revoked_fact_cancels_managed_followup_and_revokes_candidate(self) -> None:
        t0 = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as td:
            _, config, astakos_db, bridge_db, ctx = self._setup_env(td)
            env = {
                "followup_v1": {
                    "category": "delivery",
                    "status": "scheduled",
                    "responsibility": "owner",
                    "episode_key": "pkg-revoke-1",
                    "check_at": utc_now(t0 + timedelta(hours=2)),
                }
            }
            with AstakosReadOnlyClient(astakos_db) as mem, BridgeStore(bridge_db, astakos_client=mem) as store:
                proc = CandidateProcessor(config, ctx, store, mem, clock=lambda: t0)
                self.assertEqual(proc.set_policy(LEVELS["enroll"])["status"], "enabled")
                _insert_fact(
                    astakos_db,
                    fact_id="f_rev_1",
                    profile_id=config.profile_id,
                    structured_value=env,
                    content="Synthetic package check",
                    created_at=utc_now(t0),
                    observed_at=utc_now(t0),
                    log_action="ADD",
                )
                proc.tick()
                rows = store.list_followups(ctx=ctx, channel="telegram")
                self.assertEqual(len(rows), 1)
                fid = rows[0]["id"]
                self.assertEqual(rows[0]["status"], "active")

                # Revoke in Memory (status='revoked', action='REVOKE')
                t1 = t0 + timedelta(minutes=5)
                _set_fact_field(astakos_db, "f_rev_1", status="revoked", revision=2, updated_at=utc_now(t1))
                _append_log(astakos_db, config.profile_id, "REVOKE", "f_rev_1", utc_now(t1), "tournament.dinos_kouis")

                proc2 = CandidateProcessor(config, ctx, store, mem, clock=lambda: t1)
                proc2.tick()

                fu_after = store.get_followup(fid, ctx=ctx, channel="telegram")
                self.assertEqual(fu_after["status"], "cancelled")
                self.assertEqual(fu_after["close_reason"], "bound_fact_revoked")
                diag = proc2.diagnostics()
                self.assertEqual(diag["decisions"].get("revoked"), 1)

    def test_b1b_fast_revoke_then_restore_cancels_pre_revocation_followup_only(self) -> None:
        t0 = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as td:
            _, config, astakos_db, bridge_db, ctx = self._setup_env(td)
            env = {
                "followup_v1": {
                    "category": "delivery",
                    "status": "scheduled",
                    "responsibility": "owner",
                    "episode_key": "pkg-rev-rest",
                    "check_at": utc_now(t0 + timedelta(hours=3)),
                }
            }
            with AstakosReadOnlyClient(astakos_db) as mem, BridgeStore(bridge_db, astakos_client=mem) as store:
                proc = CandidateProcessor(config, ctx, store, mem, clock=lambda: t0)
                proc.set_policy(LEVELS["enroll"])
                _insert_fact(
                    astakos_db,
                    fact_id="f_rr",
                    profile_id=config.profile_id,
                    structured_value=env,
                    content="Synthetic delivery rr",
                    created_at=utc_now(t0),
                    observed_at=utc_now(t0),
                    log_action="ADD",
                )
                proc.tick()
                fid_old = store.list_followups(ctx=ctx, channel="telegram")[0]["id"]

                # Fast REVOKE -> RESTORE within one poll window
                t_rev = t0 + timedelta(minutes=1)
                t_res = t0 + timedelta(minutes=2)
                _set_fact_field(astakos_db, "f_rr", status="revoked", revision=2, updated_at=utc_now(t_rev))
                _append_log(astakos_db, config.profile_id, "REVOKE", "f_rr", utc_now(t_rev))
                _set_fact_field(astakos_db, "f_rr", status="active", revision=3, updated_at=utc_now(t_res))
                _append_log(astakos_db, config.profile_id, "RESTORE", "f_rr", utc_now(t_res))

                # CandidateProcessor path cancels old managed follow-up and revokes case
                proc2 = CandidateProcessor(config, ctx, store, mem, clock=lambda: t_res + timedelta(minutes=1))
                proc2.tick()
                self.assertEqual(store.get_followup(fid_old, ctx=ctx)["status"], "cancelled")

                # Reconciler path also cancels a pre-revocation manual follow-up on REVOKE->RESTORE
                _insert_fact(
                    astakos_db,
                    fact_id="f_rr_man",
                    profile_id=config.profile_id,
                    structured_value={},
                    content="Manual fact rr",
                    created_at=utc_now(t0),
                    observed_at=utc_now(t0),
                    log_action="ADD",
                )
                reconciler = Reconciler(store, mem)
                reconciler.reconcile(ctx=ctx, now=t0 + timedelta(seconds=10))
                cr_old = store.create_followup(
                    ctx=ctx,
                    fact_id="f_rr_man",
                    title="Old manual before revoke",
                    trigger_kind="scheduled_recheck",
                    next_eval_at=utc_now(t0 + timedelta(hours=4)),
                    delivery_channel="telegram",
                    actor="owner",
                    now=t0 + timedelta(seconds=30),
                )
                self.assertEqual(cr_old["status"], "created")
                _set_fact_field(astakos_db, "f_rr_man", status="revoked", revision=2, updated_at=utc_now(t_rev))
                _append_log(astakos_db, config.profile_id, "REVOKE", "f_rr_man", utc_now(t_rev))
                _set_fact_field(astakos_db, "f_rr_man", status="active", revision=3, updated_at=utc_now(t_res))
                _append_log(astakos_db, config.profile_id, "RESTORE", "f_rr_man", utc_now(t_res))

                # Positive control: brand-new manual follow-up created AFTER RESTORE must survive
                _insert_fact(
                    astakos_db,
                    fact_id="f_rr_new",
                    profile_id=config.profile_id,
                    structured_value={},
                    content="Post-restore fact",
                    created_at=utc_now(t_res + timedelta(seconds=5)),
                    observed_at=utc_now(t_res + timedelta(seconds=5)),
                    log_action="ADD",
                )
                _append_log(astakos_db, config.profile_id, "REVOKE", "f_rr_new", utc_now(t_rev))
                _append_log(astakos_db, config.profile_id, "RESTORE", "f_rr_new", utc_now(t_res))
                cr_new = store.create_followup(
                    ctx=ctx,
                    fact_id="f_rr_new",
                    title="New manual after restore",
                    trigger_kind="scheduled_recheck",
                    next_eval_at=utc_now(t_res + timedelta(hours=4)),
                    delivery_channel="telegram",
                    actor="owner",
                    now=t_res + timedelta(seconds=30),
                )
                self.assertEqual(cr_new["status"], "created")

                reconciler.reconcile(ctx=ctx, now=t_res + timedelta(minutes=2))
                old_after = store.get_followup(cr_old["id"], ctx=ctx)
                new_after = store.get_followup(cr_new["id"], ctx=ctx)
                self.assertEqual(old_after["status"], "cancelled")
                self.assertEqual(old_after["close_reason"], "bound_fact_revoked_then_restored")
                self.assertEqual(new_after["status"], "active")

    def test_b1c_and_b1d_revoked_dependency_and_superseded_replacement(self) -> None:
        t0 = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as td:
            _, config, astakos_db, bridge_db, ctx = self._setup_env(td)
            with AstakosReadOnlyClient(astakos_db) as mem, BridgeStore(bridge_db, astakos_client=mem) as store:
                _insert_fact(astakos_db, fact_id="f_main_dep", profile_id=config.profile_id, content="Main task", created_at=utc_now(t0))
                _insert_fact(
                    astakos_db,
                    fact_id="f_dep",
                    profile_id=config.profile_id,
                    structured_value={"gate": "pending"},
                    content="Dependency fact",
                    created_at=utc_now(t0),
                )
                cr_dep = store.create_followup(
                    ctx=ctx,
                    fact_id="f_main_dep",
                    title="Blocked on dep",
                    trigger_kind="dependency_gate",
                    next_eval_at=utc_now(t0 + timedelta(hours=2)),
                    dependency_fact_id="f_dep",
                    condition={"dependency": {"field_path": "gate", "value_type": "status", "op": "eq", "target": "ready"}},
                    delivery_channel="telegram",
                    actor="owner",
                    now=t0,
                )
                self.assertEqual(cr_dep["status"], "created")
                # Force blocked status to test dependency reconciliation
                store.transition_status(cr_dep["id"], "blocked", ctx=ctx, actor="owner", now=t0)

                # B1c: direct revocation of dependency fact moves blocked -> needs_recheck
                _set_fact_field(astakos_db, "f_dep", status="revoked", revision=2, updated_at=utc_now(t0 + timedelta(minutes=5)))
                reconciler = Reconciler(store, mem)
                reconciler.reconcile(ctx=ctx, now=t0 + timedelta(minutes=6))
                self.assertEqual(store.get_followup(cr_dep["id"], ctx=ctx)["status"], "needs_recheck")

                # B1d: superseded replacement revoked emits FACT_REVOKED / replacement_fact_revoked
                _insert_fact(astakos_db, fact_id="f_sup_old", profile_id=config.profile_id, content="Old item", created_at=utc_now(t0))
                cr_sup = store.create_followup(
                    ctx=ctx,
                    fact_id="f_sup_old",
                    title="Superseded check",
                    trigger_kind="scheduled_recheck",
                    next_eval_at=utc_now(t0 + timedelta(hours=3)),
                    delivery_channel="telegram",
                    actor="owner",
                    now=t0,
                )
                _set_fact_field(
                    astakos_db,
                    "f_sup_old",
                    status="superseded",
                    superseded_by="f_sup_new",
                    superseded_by_ids_json=json.dumps(["f_sup_new"]),
                    revision=1,
                )
                _insert_fact(
                    astakos_db,
                    fact_id="f_sup_new",
                    profile_id=config.profile_id,
                    content="New revoked item",
                    status="revoked",
                    revision=2,
                    created_at=utc_now(t0 + timedelta(minutes=4)),
                )
                reconciler.reconcile(ctx=ctx, now=t0 + timedelta(minutes=6))
                sup_after = store.get_followup(cr_sup["id"], ctx=ctx)
                self.assertEqual(sup_after["status"], "cancelled")
                self.assertEqual(sup_after["close_reason"], "replacement_fact_revoked")
                evs = store.get_events(cr_sup["id"], ctx=ctx)
                self.assertEqual(evs[-1]["event_type"], "FACT_REVOKED")

    def test_b2_feedback_helpful_promotes_unconfirmed_and_outdated_archives(self) -> None:
        t0 = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as td:
            _, config, astakos_db, bridge_db, ctx = self._setup_env(td)
            env = {
                "followup_v1": {
                    "category": "delivery",
                    "status": "scheduled",
                    "responsibility": "owner",
                    "episode_key": "pkg-fb-helpful",
                    "check_at": utc_now(t0 + timedelta(hours=2)),
                }
            }
            with AstakosReadOnlyClient(astakos_db) as mem, BridgeStore(bridge_db, astakos_client=mem) as store:
                proc = CandidateProcessor(config, ctx, store, mem, clock=lambda: t0)
                proc.set_policy(LEVELS["enroll"])
                _insert_fact(
                    astakos_db,
                    fact_id="f_fb_1",
                    profile_id=config.profile_id,
                    structured_value=env,
                    content="Unconfirmed delivery",
                    created_at=utc_now(t0),
                    observed_at=utc_now(t0),
                    log_action="ADD",
                )
                _set_fact_field(astakos_db, "f_fb_1", verification_state="assistant_inferred")
                proc.tick()
                self.assertEqual(store.list_followups(ctx=ctx, channel="telegram"), [])
                self.assertEqual(proc.diagnostics()["rejections"].get("unconfirmed"), 1)

                # Phase 2.3 FEEDBACK_HELPFUL promotes to user_confirmed and increments revision
                t1 = t0 + timedelta(minutes=5)
                _set_fact_field(astakos_db, "f_fb_1", verification_state="user_confirmed", revision=2, updated_at=utc_now(t1))
                _append_log(astakos_db, config.profile_id, "FEEDBACK_HELPFUL", "f_fb_1", utc_now(t1))
                proc2 = CandidateProcessor(config, ctx, store, mem, clock=lambda: t1)
                proc2.tick()
                rows = store.list_followups(ctx=ctx, channel="telegram")
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["status"], "active")

                # Phase 2.3 FEEDBACK_OUTDATED archives fact and expires follow-up
                t2 = t0 + timedelta(minutes=10)
                _set_fact_field(astakos_db, "f_fb_1", status="archived", revision=3, valid_until=utc_now(t2), updated_at=utc_now(t2))
                _append_log(astakos_db, config.profile_id, "FEEDBACK_OUTDATED", "f_fb_1", utc_now(t2))
                proc3 = CandidateProcessor(config, ctx, store, mem, clock=lambda: t2)
                proc3.tick()
                self.assertEqual(proc3.diagnostics()["decisions"].get("revoked"), 1)
                Reconciler(store, mem).reconcile(ctx=ctx, now=t2)
                self.assertEqual(store.get_followup(rows[0]["id"], ctx=ctx)["status"], "expired")

    def test_b3_delayed_replay_observed_at_cannot_rearm_recheck_or_reschedule(self) -> None:
        sent_at = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
        now = sent_at + timedelta(minutes=20)
        due = sent_at + timedelta(hours=3)
        bound = {
            "last_sent_fact_id": "f_orig",
            "last_sent_revision": 1,
            "last_sent_at_utc": (sent_at + timedelta(seconds=10)).isoformat(),
        }
        old_env = {"category": "delivery", "status": "scheduled", "episode_key": "ep-replay", "responsibility": "owner", "check_at": (sent_at + timedelta(minutes=1)).isoformat()}
        new_env_check = {**old_env, "check_at": due.isoformat()}
        old_env_resch = {"category": "appointment", "status": "scheduled", "episode_key": "ep-resch", "responsibility": "owner", "requires_preparation": True, "start_at": (sent_at + timedelta(hours=5)).isoformat()}
        new_env_resch = {**old_env_resch, "start_at": (sent_at + timedelta(hours=9)).isoformat()}

        def mk(fid, rev, status, env, obs, created, parents, children):
            return {
                "id": fid,
                "revision": rev,
                "status": status,
                "verification_state": "user_confirmed",
                "observed_at": obs.isoformat(),
                "created_at": created.isoformat(),
                "structured": {"followup_v1": env},
                "parents": parents,
                "children": children,
            }

        # Pre-delivery turn delayed and replayed after send (observed_at < sent_at <= created_at)
        stale_obs = sent_at - timedelta(minutes=5)
        replayed_created = sent_at + timedelta(minutes=10)

        p1 = mk("f_orig", 1, "superseded", old_env, sent_at - timedelta(hours=1), sent_at - timedelta(hours=1), [], ["f_new"])
        c1 = mk("f_new", 2, "active", new_env_check, stale_obs, replayed_created, ["f_orig"], [])
        self.assertIsNone(
            confirmed_recheck_anchor(c1, bound, now, {"f_orig": p1}.get, attempt_started_at=sent_at.isoformat())
        )

        # Fresh post-delivery observation succeeds
        c1_ok = {**c1, "observed_at": (sent_at + timedelta(minutes=2)).isoformat()}
        self.assertEqual(
            confirmed_recheck_anchor(c1_ok, bound, now, {"f_orig": p1}.get, attempt_started_at=sent_at.isoformat()),
            due,
        )

        p2 = mk("f_orig", 1, "superseded", old_env_resch, sent_at - timedelta(hours=1), sent_at - timedelta(hours=1), [], ["f_new2"])
        c2 = mk("f_new2", 2, "active", new_env_resch, stale_obs, replayed_created, ["f_orig"], [])
        self.assertIsNone(
            confirmed_reschedule_anchor(c2, bound, now, {"f_orig": p2}.get, attempt_started_at=sent_at.isoformat())
        )

    def test_codex_alias_revoke_same_tick_add_revoke_restore_and_post_restore_rev_drift(self) -> None:
        t0 = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as td:
            _, config, astakos_db, bridge_db, ctx = self._setup_env(td)
            env_shared = {
                "followup_v1": {
                    "category": "delivery",
                    "status": "scheduled",
                    "responsibility": "owner",
                    "episode_key": "shared-alias-ep",
                    "check_at": utc_now(t0 + timedelta(hours=3)),
                }
            }
            with AstakosReadOnlyClient(astakos_db) as mem, BridgeStore(bridge_db, astakos_client=mem) as store:
                proc = CandidateProcessor(config, ctx, store, mem, clock=lambda: t0)
                proc.set_policy(LEVELS["enroll"])

                # 1. P1: Revoking an episode-dedup alias must NOT cancel the still-active source follow-up.
                _insert_fact(
                    astakos_db, fact_id="f_src", profile_id=config.profile_id,
                    structured_value=env_shared, content="Original source delivery",
                    created_at=utc_now(t0), observed_at=utc_now(t0), log_action="ADD",
                )
                proc.tick()
                fid_src = store.list_followups(ctx=ctx, channel="telegram")[0]["id"]

                t1 = t0 + timedelta(minutes=1)
                _insert_fact(
                    astakos_db, fact_id="f_alias", profile_id=config.profile_id,
                    slot_key="other.slot",
                    structured_value=env_shared, content="Independent aliased delivery",
                    created_at=utc_now(t1), observed_at=utc_now(t1), log_action="ADD",
                )
                proc1 = CandidateProcessor(config, ctx, store, mem, clock=lambda: t1)
                proc1.tick()
                t2 = t0 + timedelta(minutes=2)
                _set_fact_field(astakos_db, "f_alias", status="revoked", revision=2, updated_at=utc_now(t2))
                _append_log(astakos_db, config.profile_id, "REVOKE", "f_alias", utc_now(t2), "other.slot")
                proc2 = CandidateProcessor(config, ctx, store, mem, clock=lambda: t2)
                proc2.tick()
                self.assertEqual(store.get_followup(fid_src, ctx=ctx)["status"], "active")

                # 2. P2 (candidates.py): ADD + REVOKE + RESTORE arriving before one tick preserves the new follow-up.
                env_accum = {
                    "followup_v1": {
                        "category": "delivery",
                        "status": "scheduled",
                        "responsibility": "owner",
                        "episode_key": "accum-rr-ep",
                        "check_at": utc_now(t0 + timedelta(hours=5)),
                    }
                }
                _insert_fact(
                    astakos_db, fact_id="f_acc", profile_id=config.profile_id,
                    slot_key="acc.slot",
                    structured_value=env_accum, content="Accumulated delivery",
                    revision=3, status="active",
                    created_at=utc_now(t0 + timedelta(minutes=3)),
                    observed_at=utc_now(t0 + timedelta(minutes=3)),
                )
                _append_log(astakos_db, config.profile_id, "ADD", "f_acc", utc_now(t0), "acc.slot")
                _append_log(astakos_db, config.profile_id, "REVOKE", "f_acc", utc_now(t0 + timedelta(minutes=1)), "acc.slot")
                _append_log(astakos_db, config.profile_id, "RESTORE", "f_acc", utc_now(t0 + timedelta(minutes=2)), "acc.slot")
                proc3 = CandidateProcessor(config, ctx, store, mem, clock=lambda: t0 + timedelta(minutes=3))
                proc3.tick()
                acc_rows = [r for r in store.list_followups(ctx=ctx, channel="telegram") if r["bound_fact_id"] == "f_acc"]
                self.assertEqual(len(acc_rows), 1)
                self.assertEqual(acc_rows[0]["status"], "active")

                # 3. P2 (reconciler.py): Post-restore manual follow-up survives unrelated revision bump after old REVOKE.
                _insert_fact(
                    astakos_db, fact_id="f_post_rev", profile_id=config.profile_id,
                    slot_key="post.slot", structured_value={}, content="Post restore manual",
                    revision=3, status="active",
                    created_at=utc_now(t0 + timedelta(minutes=2)),
                    observed_at=utc_now(t0 + timedelta(minutes=2)),
                )
                _append_log(astakos_db, config.profile_id, "REVOKE", "f_post_rev", utc_now(t0 + timedelta(minutes=1)), "post.slot")
                _append_log(astakos_db, config.profile_id, "RESTORE", "f_post_rev", utc_now(t0 + timedelta(minutes=2)), "post.slot")
                cr_post = store.create_followup(
                    ctx=ctx,
                    fact_id="f_post_rev",
                    title="Post-restore manual with later rev bump",
                    trigger_kind="scheduled_recheck",
                    next_eval_at=utc_now(t0 + timedelta(hours=6)),
                    delivery_channel="telegram",
                    actor="owner",
                    now=t0 + timedelta(minutes=3),
                )
                self.assertEqual(cr_post["status"], "created")
                # Unrelated in-place revision bump (e.g., FEEDBACK_HELPFUL) after post-restore creation
                _set_fact_field(astakos_db, "f_post_rev", revision=4, updated_at=utc_now(t0 + timedelta(minutes=4)))
                Reconciler(store, mem).reconcile(ctx=ctx, now=t0 + timedelta(minutes=5))
                post_row = store.get_followup(cr_post["id"], ctx=ctx)
                self.assertEqual(post_row["status"], "needs_recheck")
                self.assertNotEqual(post_row["close_reason"], "bound_fact_revoked_then_restored")


class TestPhase25PairedLiveMemory(unittest.TestCase):
    def setUp(self) -> None:
        import sys
        mem_repo = os.environ.get("ASTAKOS_MEMORY_REPO", "").strip()
        if mem_repo and mem_repo not in sys.path:
            sys.path.insert(0, mem_repo)
        try:
            from astakos_memory.authz import AccessContext
            from astakos_memory.store import AstakosStore
        except Exception as exc:
            if os.environ.get("ASTAKOS_REQUIRE_PAIRED_MEMORY") == "1":
                self.fail(f"Paired astakos-memory unavailable: {exc}")
            self.skipTest("astakos-memory unavailable in offline environment")
        if not hasattr(AstakosStore, "revoke_fact") or not hasattr(AstakosStore, "record_feedback"):
            if os.environ.get("ASTAKOS_REQUIRE_PAIRED_MEMORY") == "1":
                self.fail("Paired astakos-memory missing Phase 1.3B/2.3 APIs")
            self.skipTest("offline Memory fixture predates Phase 1.3B/2.3")
        self.AstakosStore = AstakosStore
        self.AccessContext = AccessContext

    def test_live_revoke_restore_erase_feedback_and_verifier_integration(self) -> None:
        class _DummyEmbedder:
            model_name = "dummy-test"
            dim = 4
            def _vec(self, text: str):
                import hashlib
                h = hashlib.sha256(text.encode("utf-8")).digest()
                raw = [((b / 255.0) * 2.0 - 1.0) for b in h[:4]]
                norm = sum(x * x for x in raw) ** 0.5 or 1.0
                return [x / norm for x in raw]
            def embed_documents(self, texts):
                return [self._vec(t) for t in texts]
            def embed_query(self, text):
                return self._vec(text)
            def encode(self, texts):
                return self.embed_documents(texts)
            def embed_one(self, text):
                return self._vec(text)

        t0 = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            config = _make_companion(home)
            mem_db = home / "astakos_memory" / "astakos_memory.db"
            bridge_db = home / "plugin-data" / "astakos-followup-bridge" / "bridge.db"
            mstore = self.AstakosStore(mem_db, embedder=_DummyEmbedder(), profile_id=config.profile_id)
            try:
                mctx = self.AccessContext(
                    profile_id=config.profile_id,
                    user_id=config.owner,
                    session_id="sess-1",
                    origin_channel="telegram",
                    verified_channel="telegram",
                    gateway_session_key="agent:default:telegram:dm:123456789",
                )
                bctx = BridgeAccessContext(
                    profile_id=config.profile_id,
                    owner_user_id=config.owner,
                    verified_channel="telegram",
                    origin_channel="telegram",
                    gateway_session_key="agent:default:telegram:dm:123456789",
                )
                sv = {
                    "followup_v1": {
                        "category": "delivery",
                        "status": "scheduled",
                        "responsibility": "owner",
                        "episode_key": "live-pkg-1",
                        "check_at": utc_now(t0 + timedelta(hours=1)),
                    }
                }
                add_res = mstore.add_fact(
                    "Parcel arrives tomorrow check.",
                    entity="Parcel",
                    slot_key="followup.parcel",
                    structured_value=sv,
                    visibility="user_private",
                    applicable_channel="telegram",
                    verification_state="assistant_inferred",
                    ctx=mctx,
                    now=t0,
                )
                fid_fact = add_res["id"]

                with AstakosReadOnlyClient(mem_db) as ro_mem, BridgeStore(bridge_db, astakos_client=ro_mem) as bstore:
                    proc = CandidateProcessor(config, bctx, bstore, ro_mem, clock=lambda: t0)
                    proc.set_policy(LEVELS["enroll"])
                    proc.tick()
                    self.assertEqual(bstore.list_followups(ctx=bctx, channel="telegram"), [])

                    # Helpful feedback promotes assistant_inferred -> user_confirmed -> enrolled in Bridge
                    t1 = t0 + timedelta(minutes=2)
                    mstore.record_feedback(fid_fact, "helpful", ctx=mctx, now=t1)
                    proc2 = CandidateProcessor(config, bctx, bstore, ro_mem, clock=lambda: t1)
                    proc2.tick()
                    fus = bstore.list_followups(ctx=bctx, channel="telegram")
                    self.assertEqual(len(fus), 1)
                    fid_fu = fus[0]["id"]

                    # Revoke blocks PreSendVerifier and cancels follow-up; restore does NOT auto-reactivate
                    t2 = t0 + timedelta(minutes=4)
                    self.assertEqual(mstore.revoke_fact(fid_fact, ctx=mctx, now=t2)["status"], "revoked")
                    verifier = PreSendVerifier(
                        bstore,
                        ro_mem,
                        SendGate(bstore, policy=config.gate_policy),
                        RecipientAuthorizer({(config.owner, "telegram"): f"telegram:{config.recipient}"}),
                    )
                    chk = verifier.verify(fid_fu, ctx=bctx, require_lease=False, now=t0 + timedelta(hours=2))
                    self.assertFalse(chk.ok)
                    self.assertEqual(chk.reason, "fact_not_active:revoked")

                    t3 = t0 + timedelta(minutes=5)
                    self.assertEqual(mstore.restore_fact(fid_fact, ctx=mctx, now=t3)["status"], "restored")
                    proc3 = CandidateProcessor(config, bctx, bstore, ro_mem, clock=lambda: t3)
                    proc3.tick()
                    self.assertEqual(bstore.get_followup(fid_fu, ctx=bctx)["status"], "cancelled")

                    # Erase cancels a second active follow-up cleanly
                    sv2 = {
                        "followup_v1": {
                            "category": "delivery",
                            "status": "scheduled",
                            "responsibility": "owner",
                            "episode_key": "live-pkg-2",
                            "check_at": utc_now(t0 + timedelta(hours=2)),
                        }
                    }
                    f2 = mstore.add_fact(
                        "Second parcel check.",
                        entity="SecondParcel",
                        slot_key="followup.parcel2",
                        structured_value=sv2,
                        visibility="user_private",
                        applicable_channel="telegram",
                        verification_state="user_confirmed",
                        ctx=mctx,
                        now=t3,
                    )["id"]
                    proc3.tick()
                    fus2 = [r for r in bstore.list_followups(ctx=bctx, channel="telegram") if r["bound_fact_id"] == f2]
                    self.assertEqual(len(fus2), 1)
                    self.assertEqual(mstore.erase_fact(f2, ctx=mctx, explicit_confirm=True, now=t3 + timedelta(minutes=1))["status"], "erased")
                    Reconciler(bstore, ro_mem).reconcile(ctx=bctx, now=t3 + timedelta(minutes=2))
                    self.assertEqual(bstore.get_followup(fus2[0]["id"], ctx=bctx)["status"], "cancelled")
            finally:
                mstore.close()


if __name__ == "__main__":
    unittest.main()
