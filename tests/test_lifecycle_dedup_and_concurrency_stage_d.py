"""Stage D Bridge tests: suppression, lifetime send-budget preservation, and concurrent archival safety."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import tempfile
import unittest

import numpy as np

from astakos_followup_bridge.authz_bridge import AstakosReadOnlyClient, BridgeAccessContext
from astakos_followup_bridge.bridge_store import BridgeStore
from astakos_followup_bridge.candidate_rules import classify, project_structure
from astakos_followup_bridge.candidates import AutomaticPolicy, CandidateProcessor, scope_key
from astakos_followup_bridge.companion import Companion
from astakos_followup_bridge.gate import SendGatePolicy
from astakos_followup_bridge.reconciler import Reconciler
from astakos_memory.authz import AccessContext, canonical_profile_id
from astakos_memory.embedder import Embedder
from astakos_memory.store import AstakosStore


class _FakeEmbedder(Embedder):
    model_name = "test-mpnet"
    dim = 4

    def embed_documents(self, texts):
        out = []
        for idx, t in enumerate(texts):
            v = np.array([0.99, 0.1, 0.0, 0.0], dtype=np.float32)
            v[idx % 4] += (len(t) % 11) * 0.01
            out.append(v / np.linalg.norm(v))
        return np.stack(out) if out else np.zeros((0, 4), dtype=np.float32)

    def embed_query(self, text):
        return self.embed_documents([text])[0]


class TestDedupLineageSuppressionStageD(unittest.TestCase):
    def _setup_paired(self, tmp: str):
        home = Path(tmp)
        prof = canonical_profile_id(home)
        owner = "owner-1"
        recip = "999888777"
        mem_dir = home / "astakos_memory"
        mem_dir.mkdir(parents=True, exist_ok=True)
        (mem_dir / "owner-links.json").write_text(
            json.dumps({"desktop": {"desktop-1": owner}, "telegram": {recip: owner}}),
            encoding="utf-8",
        )
        mem_db = mem_dir / "astakos_memory.db"
        mem_store = AstakosStore(mem_db, _FakeEmbedder(), profile_id=prof)
        br_db = home / "plugin-data" / "astakos-followup-bridge" / "bridge.db"
        br_db.parent.mkdir(parents=True, exist_ok=True)
        ro = AstakosReadOnlyClient(mem_db)
        br_store = BridgeStore(br_db, astakos_client=ro)
        auto = AutomaticPolicy(
            ceiling=3,
            include_unscoped=True,
            recheck_hours={"task": 24, "commitment": 24, "appointment": 24, "outcome_checkin": 24},
        )
        config = Companion(
            home=home.resolve(),
            owner=owner,
            channel="telegram",
            recipient=recip,
            language="en",
            cron_enabled=True,
            automatic=auto,
            gate_policy=SendGatePolicy(),
        )
        mem_ctx = AccessContext(profile_id=prof, user_id=owner, verified_channel="desktop", session_id="s1")
        tg_ctx = BridgeAccessContext(
            profile_id=prof, owner_user_id=owner, verified_channel="telegram",
            origin_channel="telegram", gateway_session_key=f"agent:main:telegram:dm:{recip}",
            is_multiplexed=True,
        )
        cron_ctx = config.cron_context()
        return home, config, mem_store, br_store, ro, mem_ctx, tg_ctx, cron_ctx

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
        self.assertNotIn("acknowledged", projected["followup_v1"])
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

    @unittest.skipUnless(
        os.environ.get("ASTAKOS_REQUIRE_LIFECYCLE_TESTS") == "1"
        or hasattr(AstakosStore, "archive_unconfirmed_followup"),
        "requires paired Memory with archive_unconfirmed_followup (astakos-memory PR #71)",
    )
    def test_concurrent_archival_during_bridge_lifecycle_reconciles_without_send(self):
        now = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            home, config, mem_store, br_store, ro, mem_ctx, tg_ctx, cron_ctx = self._setup_paired(tmp)
            try:
                add_res = mem_store.add_fact(
                    "Call the clinic regarding appointment on 2026-12-20.",
                    ctx=mem_ctx,
                    visibility="user_private",
                    verification_state="user_confirmed",
                    structured_value={
                        "followup_v1": {
                            "category": "appointment",
                            "status": "scheduled",
                            "responsibility": "owner",
                            "episode_key": "clinic-arch-race",
                            "start_at": "2027-01-05T10:00:00+02:00",
                        }
                    },
                    now=now,
                )
                fid = add_res["id"]
                fact = mem_store._active_fact_by_id(fid, mem_ctx, now=now)
                created = br_store.create_followup(
                    ctx=tg_ctx,
                    fact_id=fid,
                    astakos_client=ro,
                    title="Clinic appointment",
                    trigger_kind="scheduled_recheck",
                    next_eval_at=(now + timedelta(hours=1)).isoformat(),
                    delivery_channel="telegram",
                    condition={"category": "appointment"},
                    max_sends=1,
                    now=now,
                )
                self.assertEqual(created["status"], "created")
                bf_id = created["id"]

                # Memory archives the commitment concurrently.
                arch = mem_store.archive_unconfirmed_followup(
                    fid, fact["revision"], ctx=mem_ctx,
                    reason_code="past_event_horizon_unconfirmed", bridge_state="untracked",
                    now=now + timedelta(minutes=1),
                )
                self.assertEqual(arch["status"], "archived")

                # Bridge reconciler must NOT leave it active/sendable!
                rec = Reconciler(br_store, ro)
                rep = rec.reconcile(ctx=tg_ctx, now=now + timedelta(minutes=2))
                self.assertEqual(rep.errors, [])
                fu_after = br_store.get_followup(bf_id, ctx=tg_ctx)
                self.assertNotEqual(fu_after["status"], "active")
            finally:
                ro.close()
                br_store.close()
                mem_store.close()

    @unittest.skipUnless(
        os.environ.get("ASTAKOS_REQUIRE_LIFECYCLE_TESTS") == "1"
        or hasattr(AstakosStore, "supersede_duplicate_followup"),
        "requires paired Memory with supersede_duplicate_followup (astakos-memory PR #71)",
    )
    def test_duplicate_lineage_preserves_prior_send_budget_and_owner_suppression(self):
        now = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            home, config, mem_store, br_store, ro, mem_ctx, tg_ctx, cron_ctx = self._setup_paired(tmp)
            try:
                proc_owner = CandidateProcessor(config, tg_ctx, br_store, ro, clock=lambda: now)
                proc_owner.set_policy(3)

                # Episode A: already enrolled & sent once (sends_count=1).
                fa = mem_store.add_fact(
                    "Prepare quarterly report on 2027-01-10.",
                    ctx=mem_ctx,
                    entity="Report",
                    visibility="user_private",
                    verification_state="user_confirmed",
                    structured_value={
                        "followup_v1": {
                            "category": "task",
                            "status": "pending",
                            "responsibility": "owner",
                            "episode_key": "ep-budget-a",
                            "notification_title": "Quarterly report",
                            "start_at": "2027-01-10",
                        }
                    },
                    now=now,
                )["id"]
                proc_cron = CandidateProcessor(config, cron_ctx, br_store, ro, clock=lambda: now + timedelta(minutes=1))
                proc_cron.tick()
                with br_store._lock:
                    ca = br_store._conn.execute("SELECT followup_id FROM candidate_cases WHERE source_fact_id=?", (fa,)).fetchone()
                    self.assertIsNotNone(ca)
                    if ca["followup_id"]:
                        br_store._conn.execute("UPDATE followups SET sends_count = 1 WHERE id = ?", (ca["followup_id"],))
                        br_store._conn.commit()
                    else:
                        # Fallback if policy epoch filtered; insert synthetic prior sent followup matching episode A case_key.
                        created = br_store.create_followup(
                            ctx=tg_ctx,
                            fact_id=fa,
                            astakos_client=ro,
                            title="Quarterly report",
                            trigger_kind="scheduled_recheck",
                            next_eval_at=(now + timedelta(hours=1)).isoformat(),
                            delivery_channel="telegram",
                            condition={"category": "task"},
                            max_sends=1,
                            now=now,
                        )
                        self.assertEqual(created["status"], "created", created)
                        br_store._conn.execute("UPDATE followups SET sends_count = 1 WHERE id = ?", (created["id"],))
                        br_store._conn.execute("UPDATE candidate_cases SET followup_id = ? WHERE source_fact_id = ?", (created["id"], fa))
                        br_store._conn.commit()

                # Episode B: duplicate of A; Memory supersedes A -> B preserving both lineage keys.
                fb = mem_store.add_fact(
                    "Quarterly report preparation for 2027-01-10.",
                    ctx=mem_ctx,
                    entity="Report",
                    visibility="user_private",
                    verification_state="user_confirmed",
                    structured_value={
                        "followup_v1": {
                            "category": "task",
                            "status": "pending",
                            "responsibility": "owner",
                            "episode_key": "ep-budget-b",
                            "notification_title": "Quarterly report",
                            "start_at": "2027-01-10",
                        }
                    },
                    now=now + timedelta(minutes=2),
                )["id"]
                sup = mem_store.supersede_duplicate_followup(
                    fb, 1, fa, 1, ctx=mem_ctx,
                    independent_identity_proof={"kind": "same_session_title_date", "verified": True},
                    now=now + timedelta(minutes=3),
                )
                self.assertEqual(sup["status"], "superseded")
                self.assertIn("ep-budget-a", sup["lineage_episode_keys"])

                # Bridge ticks: Episode B must NOT create a fresh sendable follow-up!
                proc_cron.tick()
                with br_store._lock:
                    fu_rows = br_store._conn.execute("SELECT id, bound_fact_id, sends_count FROM followups").fetchall()
                    cb = br_store._conn.execute("SELECT decision, reason, followup_id FROM candidate_cases WHERE source_fact_id=?", (fb,)).fetchone()
                # Total open/sent followups must not double to 2; Episode B stays suppressed!
                self.assertEqual(len([r for r in fu_rows if r["bound_fact_id"] == fb]), 0)
                if cb is not None:
                    self.assertEqual(cb["decision"], "suppressed")
                    self.assertIn(cb["reason"], {"lineage_budget_exhausted", "owner_cancelled", "owner_suppressed"})
            finally:
                ro.close()
                br_store.close()
                mem_store.close()

    @unittest.skipUnless(
        os.environ.get("ASTAKOS_REQUIRE_LIFECYCLE_TESTS") == "1"
        or hasattr(AstakosStore, "supersede_duplicate_followup"),
        "requires paired Memory with supersede_duplicate_followup (astakos-memory PR #71)",
    )
    def test_suppressed_duplicate_lineage_never_re_enrolls(self):
        now = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            home, config, mem_store, br_store, ro, mem_ctx, tg_ctx, cron_ctx = self._setup_paired(tmp)
            try:
                proc_owner = CandidateProcessor(config, tg_ctx, br_store, ro, clock=lambda: now)
                proc_owner.set_policy(3)

                fa = mem_store.add_fact(
                    "Renew subscription on 2027-01-12.",
                    ctx=mem_ctx, entity="Sub", visibility="user_private", verification_state="user_confirmed",
                    structured_value={
                        "followup_v1": {
                            "category": "task", "status": "pending", "responsibility": "owner",
                            "episode_key": "ep-sup-a", "notification_title": "Renew sub", "start_at": "2027-01-12",
                        }
                    },
                    now=now,
                )["id"]
                proc_cron = CandidateProcessor(config, cron_ctx, br_store, ro, clock=lambda: now + timedelta(minutes=1))
                proc_cron.tick()
                with br_store._lock:
                    prior = br_store._conn.execute(
                        "SELECT id FROM followups WHERE bound_fact_id = ?", (fa,),
                    ).fetchone()
                if prior is None:
                    seeded = br_store.create_followup(
                        ctx=tg_ctx, fact_id=fa, astakos_client=ro, title="Renew sub",
                        trigger_kind="scheduled_recheck", next_eval_at=(now + timedelta(hours=1)).isoformat(),
                        delivery_channel="telegram", condition={"category": "task"}, max_sends=1, now=now,
                    )
                    self.assertEqual(seeded["status"], "created", seeded)
                    prior_id = seeded["id"]
                else:
                    prior_id = prior["id"]
                with br_store._lock:
                    br_store._conn.execute("UPDATE followups SET sends_count = 1 WHERE id = ?", (prior_id,))
                    br_store._conn.execute(
                        "UPDATE candidate_cases SET decision='suppressed', reason='owner_cancelled', followup_id=NULL WHERE source_fact_id=?",
                        (fa,),
                    )
                    br_store._conn.commit()

                fb = mem_store.add_fact(
                    "Subscription renewal on 2027-01-12.",
                    ctx=mem_ctx, entity="Sub", visibility="user_private", verification_state="user_confirmed",
                    structured_value={
                        "followup_v1": {
                            "category": "task", "status": "pending", "responsibility": "owner",
                            "episode_key": "ep-sup-b", "notification_title": "Renew sub", "start_at": "2027-01-12",
                        }
                    },
                    now=now + timedelta(minutes=2),
                )["id"]
                superseded = mem_store.supersede_duplicate_followup(
                    fb, 1, fa, 1, ctx=mem_ctx,
                    independent_identity_proof={"kind": "same_session_title_date", "verified": True},
                    bridge_state={"loser_suppressed": True},
                    now=now + timedelta(minutes=3),
                )
                self.assertEqual(superseded["status"], "superseded")
                winner = mem_store._active_fact_by_id(fb, mem_ctx, now=now + timedelta(minutes=3))
                envelope = winner["structured_value"]["followup_v1"]
                self.assertTrue(envelope["notification_suppressed"])
                if os.environ.get("ASTAKOS_REQUIRE_LIFECYCLE_TESTS") == "1":
                    self.assertNotIn("acknowledged", envelope)

                def counters():
                    with br_store._lock:
                        return [tuple(row) for row in br_store._conn.execute(
                            "SELECT id, sends_count, max_sends FROM followups ORDER BY id"
                        ).fetchall()]

                before = counters()
                self.assertEqual({fid: sent for fid, sent, _ in before}.get(prior_id), 1)
                db_path = br_store.db_path
                br_store.close()
                br_store = BridgeStore(db_path, astakos_client=ro)
                proc_cron = CandidateProcessor(config, cron_ctx, br_store, ro, clock=lambda: now + timedelta(minutes=4))
                proc_cron.tick()
                self.assertEqual(counters(), before)
                with br_store._lock:
                    case = br_store._conn.execute(
                        "SELECT decision, reason, followup_id FROM candidate_cases WHERE source_fact_id=?", (fb,),
                    ).fetchone()
                # A suppressed fact may be filtered before a candidate case is created.
                if case is not None:
                    self.assertEqual(tuple(case), ("suppressed", "owner_suppressed", None))
            finally:
                ro.close()
                br_store.close()
                mem_store.close()

    @unittest.skipUnless(
        os.environ.get("ASTAKOS_REQUIRE_LIFECYCLE_TESTS") == "1"
        or hasattr(AstakosStore, "supersede_duplicate_followup"),
        "requires paired Memory with supersede_duplicate_followup (astakos-memory PR #71)",
    )
    def test_duplicate_lineage_uncertain_sent_and_claimed_attempt_blocks_reenrollment(self):
        now = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            home, config, mem_store, br_store, ro, mem_ctx, tg_ctx, cron_ctx = self._setup_paired(tmp)
            try:
                proc_owner = CandidateProcessor(config, tg_ctx, br_store, ro, clock=lambda: now)
                proc_owner.set_policy(3)

                # Case 1: loser has uncertain_sent with sends_count=0; winner has its own separate case -> suppressed/expired.
                fa = mem_store.add_fact(
                    "Call mechanic on 2027-01-15.",
                    ctx=mem_ctx, entity="Mechanic", visibility="user_private", verification_state="user_confirmed",
                    structured_value={
                        "followup_v1": {
                            "category": "task", "status": "pending", "responsibility": "owner",
                            "episode_key": "ep-unc-a", "notification_title": "Call mechanic", "start_at": "2027-01-15T10:00:00+02:00",
                        }
                    },
                    now=now,
                )["id"]
                fb = mem_store.add_fact(
                    "Phone the mechanic on 2027-01-15.",
                    ctx=mem_ctx, entity="Mechanic", visibility="user_private", verification_state="user_confirmed",
                    structured_value={
                        "followup_v1": {
                            "category": "task", "status": "pending", "responsibility": "owner",
                            "episode_key": "ep-unc-b", "notification_title": "Call mechanic", "start_at": "2027-01-15T10:00:00+02:00",
                        }
                    },
                    now=now + timedelta(minutes=2),
                )["id"]
                proc_cron = CandidateProcessor(config, cron_ctx, br_store, ro, clock=lambda: now + timedelta(minutes=15))
                proc_cron.tick()
                with br_store._lock:
                    ca = br_store._conn.execute("SELECT id, followup_id FROM candidate_cases WHERE source_fact_id=?", (fa,)).fetchone()
                    cb_pre = br_store._conn.execute("SELECT id, followup_id FROM candidate_cases WHERE source_fact_id=?", (fb,)).fetchone()
                    self.assertIsNotNone(ca)
                    self.assertTrue(ca["followup_id"])
                    self.assertTrue(cb_pre["followup_id"])
                    br_store._conn.execute(
                        "UPDATE followups SET status='uncertain_sent', sends_count=0 WHERE id=?",
                        (ca["followup_id"],),
                    )
                    br_store._conn.commit()

                mem_store.supersede_duplicate_followup(
                    fb, 1, fa, 1, ctx=mem_ctx,
                    independent_identity_proof={"kind": "same_session_title_date", "verified": True},
                    now=now + timedelta(minutes=3),
                )
                proc_cron.tick()
                with br_store._lock:
                    cb = br_store._conn.execute("SELECT decision, reason, followup_id FROM candidate_cases WHERE source_fact_id=?", (fb,)).fetchone()
                    fb_fu = br_store._conn.execute("SELECT status, close_reason FROM followups WHERE id=?", (cb_pre["followup_id"],)).fetchone()
                self.assertIsNotNone(cb)
                self.assertEqual(cb["decision"], "suppressed")
                self.assertEqual(cb["reason"], "lineage_uncertain_delivery")
                self.assertEqual(fb_fu["status"], "expired")
                self.assertEqual(fb_fu["close_reason"], "lineage_uncertain_delivery")

                # Case 2: loser is active with a claimed delivery_attempt -> winner suppressed/expired.
                fc = mem_store.add_fact(
                    "Book dentist on 2027-01-18.",
                    ctx=mem_ctx, entity="Dentist", visibility="user_private", verification_state="user_confirmed",
                    structured_value={
                        "followup_v1": {
                            "category": "task", "status": "pending", "responsibility": "owner",
                            "episode_key": "ep-clm-a", "notification_title": "Book dentist", "start_at": "2027-01-18T10:00:00+02:00",
                        }
                    },
                    now=now + timedelta(minutes=4),
                )["id"]
                fd = mem_store.add_fact(
                    "Schedule dentist on 2027-01-18.",
                    ctx=mem_ctx, entity="Dentist", visibility="user_private", verification_state="user_confirmed",
                    structured_value={
                        "followup_v1": {
                            "category": "task", "status": "pending", "responsibility": "owner",
                            "episode_key": "ep-clm-b", "notification_title": "Book dentist", "start_at": "2027-01-18T10:00:00+02:00",
                        }
                    },
                    now=now + timedelta(minutes=5),
                )["id"]
                proc_cron.tick()
                with br_store._lock:
                    cc = br_store._conn.execute("SELECT id, followup_id FROM candidate_cases WHERE source_fact_id=?", (fc,)).fetchone()
                    cd_pre = br_store._conn.execute("SELECT id, followup_id FROM candidate_cases WHERE source_fact_id=?", (fd,)).fetchone()
                    self.assertTrue(cc["followup_id"])
                    self.assertTrue(cd_pre["followup_id"])
                    br_store._conn.execute(
                        """INSERT INTO delivery_attempts
                           (attempt_id, followup_id, idempotency_key, bound_fact_id, bound_revision,
                            target_channel, status, created_at_utc)
                           VALUES (?,?,?,?,?,?,?,?)""",
                        ("att-clm-1", cc["followup_id"], "idem-clm-1", fc, 1, "telegram", "claimed",
                         now.isoformat()),
                    )
                    br_store._conn.commit()

                mem_store.supersede_duplicate_followup(
                    fd, 1, fc, 1, ctx=mem_ctx,
                    independent_identity_proof={"kind": "same_session_title_date", "verified": True},
                    now=now + timedelta(minutes=6),
                )
                proc_cron.tick()
                with br_store._lock:
                    cd = br_store._conn.execute("SELECT decision, reason, followup_id FROM candidate_cases WHERE source_fact_id=?", (fd,)).fetchone()
                    fd_fu = br_store._conn.execute("SELECT status, close_reason FROM followups WHERE id=?", (cd_pre["followup_id"],)).fetchone()
                self.assertIsNotNone(cd)
                self.assertEqual(cd["decision"], "suppressed")
                self.assertEqual(cd["reason"], "lineage_uncertain_delivery")
                self.assertEqual(fd_fu["status"], "expired")
                self.assertEqual(fd_fu["close_reason"], "lineage_uncertain_delivery")

                # Case 3: winner's OWN claimed attempt must NEVER self-suppress.
                fe = mem_store.add_fact(
                    "Pick up glasses on 2027-01-20.",
                    ctx=mem_ctx, entity="Optician", visibility="user_private", verification_state="user_confirmed",
                    structured_value={
                        "followup_v1": {
                            "category": "task", "status": "pending", "responsibility": "owner",
                            "episode_key": "ep-self-a", "notification_title": "Pick up glasses", "start_at": "2027-01-20T10:00:00+02:00",
                        }
                    },
                    now=now + timedelta(minutes=7),
                )["id"]
                ff = mem_store.add_fact(
                    "Collect glasses on 2027-01-20.",
                    ctx=mem_ctx, entity="Optician", visibility="user_private", verification_state="user_confirmed",
                    structured_value={
                        "followup_v1": {
                            "category": "task", "status": "pending", "responsibility": "owner",
                            "episode_key": "ep-self-b", "notification_title": "Pick up glasses", "start_at": "2027-01-20T10:00:00+02:00",
                        }
                    },
                    now=now + timedelta(minutes=8),
                )["id"]
                proc_cron.tick()
                mem_store.supersede_duplicate_followup(
                    ff, 1, fe, 1, ctx=mem_ctx,
                    independent_identity_proof={"kind": "same_session_title_date", "verified": True},
                    now=now + timedelta(minutes=9),
                )
                with br_store._lock:
                    cf = br_store._conn.execute("SELECT followup_id FROM candidate_cases WHERE source_fact_id=?", (ff,)).fetchone()
                    self.assertTrue(cf["followup_id"])
                    br_store._conn.execute(
                        "UPDATE followups SET lease_owner='worker-1', lease_until_utc=? WHERE id=?",
                        ((now + timedelta(hours=1)).isoformat(), cf["followup_id"]),
                    )
                    br_store._conn.execute(
                        """INSERT INTO delivery_attempts
                           (attempt_id, followup_id, idempotency_key, bound_fact_id, bound_revision,
                            target_channel, status, created_at_utc)
                           VALUES (?,?,?,?,?,?,?,?)""",
                        ("att-self-1", cf["followup_id"], "idem-self-1", ff, 1, "telegram", "claimed",
                         now.isoformat()),
                    )
                    br_store._conn.commit()
                # Winner's own in-flight claimed attempt triggers safe rebind deferral (NOT self-suppression).
                with self.assertRaisesRegex(RuntimeError, "candidate_close_deferred"):
                    proc_cron.tick()
                with br_store._lock:
                    cf_after = br_store._conn.execute("SELECT decision, reason, followup_id FROM candidate_cases WHERE source_fact_id=?", (ff,)).fetchone()
                    fu_after = br_store._conn.execute("SELECT status FROM followups WHERE id=?", (cf["followup_id"],)).fetchone()
                self.assertNotEqual(cf_after["reason"], "lineage_uncertain_delivery")
                self.assertEqual(fu_after["status"], "active")
            finally:
                ro.close()
                br_store.close()
                mem_store.close()

    @unittest.skipUnless(
        os.environ.get("ASTAKOS_REQUIRE_LIFECYCLE_TESTS") == "1"
        or hasattr(AstakosStore, "supersede_duplicate_followup"),
        "requires paired Memory with supersede_duplicate_followup (astakos-memory PR #71)",
    )
    def test_duplicate_lineage_budget_expires_already_enrolled_winner(self):
        now = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            home, config, mem_store, br_store, ro, mem_ctx, tg_ctx, cron_ctx = self._setup_paired(tmp)
            try:
                proc_owner = CandidateProcessor(config, tg_ctx, br_store, ro, clock=lambda: now)
                proc_owner.set_policy(3)

                fa = mem_store.add_fact(
                    "Pay annual fee on 2027-01-22.",
                    ctx=mem_ctx, entity="Club", visibility="user_private", verification_state="user_confirmed",
                    structured_value={
                        "followup_v1": {
                            "category": "task", "status": "pending", "responsibility": "owner",
                            "episode_key": "ep-win-a", "notification_title": "Annual fee", "start_at": "2027-01-22T10:00:00+02:00",
                        }
                    },
                    now=now,
                )["id"]
                fb = mem_store.add_fact(
                    "Settle club annual fee on 2027-01-22.",
                    ctx=mem_ctx, entity="Club", visibility="user_private", verification_state="user_confirmed",
                    structured_value={
                        "followup_v1": {
                            "category": "task", "status": "pending", "responsibility": "owner",
                            "episode_key": "ep-win-b", "notification_title": "Annual fee", "start_at": "2027-01-22T10:00:00+02:00",
                        }
                    },
                    now=now + timedelta(minutes=1),
                )["id"]
                # Both episodes get enrolled BEFORE dedup.
                proc_cron = CandidateProcessor(config, cron_ctx, br_store, ro, clock=lambda: now + timedelta(minutes=15))
                proc_cron.tick()
                with br_store._lock:
                    ca = br_store._conn.execute("SELECT followup_id FROM candidate_cases WHERE source_fact_id=?", (fa,)).fetchone()
                    cb = br_store._conn.execute("SELECT followup_id FROM candidate_cases WHERE source_fact_id=?", (fb,)).fetchone()
                    self.assertTrue(ca["followup_id"])
                    self.assertTrue(cb["followup_id"])
                    self.assertNotEqual(ca["followup_id"], cb["followup_id"])
                    # Losing episode A already sent once.
                    br_store._conn.execute("UPDATE followups SET sends_count=1 WHERE id=?", (ca["followup_id"],))
                    br_store._conn.commit()

                # Memory now deduplicates A -> B.
                sup = mem_store.supersede_duplicate_followup(
                    fb, 1, fa, 1, ctx=mem_ctx,
                    independent_identity_proof={"kind": "same_session_title_date", "verified": True},
                    now=now + timedelta(minutes=3),
                )
                self.assertEqual(sup["status"], "superseded")

                proc_cron.tick()
                with br_store._lock:
                    cb_after = br_store._conn.execute("SELECT decision, reason, followup_id FROM candidate_cases WHERE source_fact_id=?", (fb,)).fetchone()
                    fb_fu = br_store._conn.execute("SELECT status, close_reason FROM followups WHERE id=?", (cb["followup_id"],)).fetchone()
                self.assertEqual(cb_after["decision"], "suppressed")
                self.assertEqual(cb_after["reason"], "lineage_budget_exhausted")
                self.assertEqual(fb_fu["status"], "expired")
                self.assertEqual(fb_fu["close_reason"], "lineage_budget_exhausted")
            finally:
                ro.close()
                br_store.close()
                mem_store.close()


if __name__ == "__main__":
    unittest.main()
