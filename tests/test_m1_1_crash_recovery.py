"""Focused M1.1 audit regression tests for crash recovery & lease expiration."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import tempfile
import unittest

from astakos_followup_bridge.authz_bridge import (
    ASTAKOS_SUPPORTED_SCHEMA_VERSION,
    AstakosReadOnlyClient,
    BridgeAccessContext,
    canonical_profile_id,
)
from astakos_followup_bridge.bridge_store import (
    BridgeStore,
    _apply_migration_v1,
    compute_delivery_idempotency_key,
    content_sha256,
)


def _create_astakos_db(db_path: Path) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(
            f"""
            PRAGMA journal_mode=WAL;
            CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            INSERT INTO schema_meta(key, value) VALUES ('schema_version', '{ASTAKOS_SUPPORTED_SCHEMA_VERSION}');
            INSERT INTO schema_meta(key, value) VALUES ('mutation_seq', '1');
            CREATE TABLE facts (
                id TEXT PRIMARY KEY,
                profile_id TEXT NOT NULL DEFAULT '',
                owner_user_id TEXT NOT NULL DEFAULT '',
                visibility TEXT NOT NULL DEFAULT 'global',
                scope TEXT NOT NULL DEFAULT 'global',
                session_id TEXT NOT NULL DEFAULT '',
                applicable_channel TEXT,
                origin_channel TEXT NOT NULL DEFAULT '',
                memory_type TEXT NOT NULL DEFAULT 'fact',
                slot_key TEXT NOT NULL DEFAULT '',
                entity TEXT NOT NULL DEFAULT '',
                entity_id TEXT NOT NULL DEFAULT '',
                attribute TEXT NOT NULL DEFAULT '',
                domain TEXT NOT NULL DEFAULT '',
                structured_value_json TEXT NOT NULL DEFAULT '{{}}',
                content TEXT NOT NULL,
                content_folded TEXT NOT NULL,
                provenance_source TEXT NOT NULL DEFAULT 'curator',
                provenance_ref TEXT NOT NULL DEFAULT '',
                verification_state TEXT NOT NULL DEFAULT 'user_confirmed',
                confidence REAL NOT NULL DEFAULT 0.9,
                importance REAL NOT NULL DEFAULT 0.7,
                status TEXT NOT NULL DEFAULT 'active',
                superseded_by TEXT,
                superseded_by_ids_json TEXT NOT NULL DEFAULT '[]',
                merged_from_json TEXT NOT NULL DEFAULT '[]',
                revision INTEGER NOT NULL DEFAULT 1,
                observed_at TEXT NOT NULL DEFAULT '',
                valid_from TEXT NOT NULL,
                valid_until TEXT,
                relation_type TEXT NOT NULL DEFAULT '',
                state_markers_json TEXT NOT NULL DEFAULT '[]',
                embedding BLOB,
                embed_model TEXT NOT NULL DEFAULT '',
                recall_count INTEGER NOT NULL DEFAULT 0,
                last_recalled_at TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE curator_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                profile_id TEXT NOT NULL DEFAULT '',
                session_id TEXT NOT NULL DEFAULT '',
                action TEXT NOT NULL,
                target_id TEXT,
                slot_key TEXT,
                reason TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT 'curator'
            );
            """
        )
        conn.commit()
    finally:
        conn.close()


def _seed_fact(db_path: Path, profile_id: str, fact_id: str, content: str = "Crash recovery test fact") -> None:
    ts = "2026-12-01T00:00:00+00:00"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            INSERT OR REPLACE INTO facts (
                id, profile_id, owner_user_id, visibility, scope, session_id,
                applicable_channel, origin_channel, memory_type, slot_key,
                content, content_folded, status, revision, observed_at,
                valid_from, valid_until, created_at, updated_at
            ) VALUES (?, ?, 'owner_1', 'user_private', 'global', '', NULL, 'desktop', 'fact', ?, ?, ?, 'active', 1, ?, ?, NULL, ?, ?)
            """,
            (fact_id, profile_id, f"slot.{fact_id}", content, content.lower(), ts, ts, ts, ts),
        )
        conn.commit()
    finally:
        conn.close()


class M11CrashRecoveryAndLeaseExpirationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.profile_dir = self.root / "profile"
        self.profile_dir.mkdir()
        self.profile_id = canonical_profile_id(self.profile_dir)
        self.astakos_db = self.root / "astakos_memory.db"
        self.bridge_db = self.root / "bridge.db"
        _create_astakos_db(self.astakos_db)
        self.ro = AstakosReadOnlyClient(self.astakos_db)
        self.addCleanup(self.ro.close)
        self.store = BridgeStore(self.bridge_db, astakos_client=self.ro)
        self.addCleanup(self.store.close)
        self.now = datetime(2026, 12, 11, 10, 0, tzinfo=timezone.utc)
        self.ctx_tg = BridgeAccessContext(
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            verified_channel="telegram",
            origin_channel="telegram",
            gateway_session_key="agent:main:telegram:dm:111",
        )

    def _create_due(self, fact_id: str, *, offset_minutes: int = 10, max_sends: int = 3) -> str:
        _seed_fact(self.astakos_db, self.profile_id, fact_id)
        res = self.store.create_followup(
            ctx=self.ctx_tg,
            fact_id=fact_id,
            title=f"Follow-up {fact_id}",
            trigger_kind="waiting_external",
            next_eval_at=(self.now - timedelta(minutes=offset_minutes)).isoformat(),
            delivery_channel="telegram",
            max_sends=max_sends,
            now=self.now,
        )
        self.assertEqual(res["status"], "created")
        return res["id"]

    def test_finalize_rejects_expired_lease_without_contending_worker_across_all_outcomes(self) -> None:
        fid = self._create_due("f_exp_no_contender")
        lease = self.store.claim_due_followup(fid, ctx=self.ctx_tg, worker_id="wA", lease_seconds=60, now=self.now)
        self.assertEqual(lease["status"], "claimed")
        att = self.store.claim_delivery_attempt(
            fid,
            ctx=self.ctx_tg,
            worker_id="wA",
            idempotency_key="k_exp_no_contender",
            bound_fact_id="f_exp_no_contender",
            bound_revision=1,
            target_channel="telegram",
            lease_generation=1,
            now=self.now,
        )
        self.assertEqual(att["status"], "claimed")

        # Exactly at boundary (lease_until_utc == now) AND strictly after expiry, with NO other worker
        for check_dt in (self.now + timedelta(seconds=60), self.now + timedelta(seconds=61)):
            for outcome in ("sent", "failed", "refused", "uncertain"):
                kwargs = {"message_id": "msg_exp"} if outcome == "sent" else {"error_code": "late"}
                res = self.store.finalize_delivery_attempt(
                    att["attempt_id"],
                    status=outcome,
                    ctx=self.ctx_tg,
                    worker_id="wA",
                    now=check_dt,
                    **kwargs,
                )
                self.assertEqual(res["status"], "rejected", (check_dt, outcome, res))
                self.assertEqual(res["reason"], "lease_expired", (check_dt, outcome, res))

        # Verify zero mutations occurred on followups or delivery_attempts
        fu = self.store.get_followup(fid, ctx=self.ctx_tg)
        self.assertEqual(fu["status"], "active")
        self.assertEqual(fu["sends_count"], 0)
        self.assertIsNone(fu["last_sent_msg_id"])
        self.assertEqual(fu["lease_owner"], "wA")
        self.assertEqual(fu["lease_generation"], 1)
        attempts = self.store.get_delivery_attempts(fid, ctx=self.ctx_tg)
        self.assertEqual(attempts[0]["status"], "claimed")
        self.assertIsNone(attempts[0]["finished_at_utc"])

    def test_release_lease_enforces_expiry_inflight_and_generation_bump(self) -> None:
        # 1) Cannot release when lease already expired
        fid_exp = self._create_due("f_rel_exp")
        self.store.claim_due_followup(fid_exp, ctx=self.ctx_tg, worker_id="wA", lease_seconds=30, now=self.now)
        rej_exp = self.store.release_lease(
            fid_exp,
            ctx=self.ctx_tg,
            worker_id="wA",
            lease_generation=1,
            now=self.now + timedelta(seconds=31),
        )
        self.assertEqual(rej_exp["status"], "rejected")
        self.assertEqual(rej_exp["reason"], "lease_expired")

        # 2) Cannot release while a 'claimed' delivery_attempt is in flight
        fid_inf = self._create_due("f_rel_inflight")
        self.store.claim_due_followup(fid_inf, ctx=self.ctx_tg, worker_id="wA", lease_seconds=120, now=self.now)
        self.store.claim_delivery_attempt(
            fid_inf,
            ctx=self.ctx_tg,
            worker_id="wA",
            idempotency_key="k_rel_inf",
            bound_fact_id="f_rel_inflight",
            bound_revision=1,
            target_channel="telegram",
            lease_generation=1,
            now=self.now,
        )
        rej_inf = self.store.release_lease(
            fid_inf,
            ctx=self.ctx_tg,
            worker_id="wA",
            lease_generation=1,
            now=self.now + timedelta(seconds=5),
        )
        self.assertEqual(rej_inf["status"], "rejected")
        self.assertEqual(rej_inf["reason"], "delivery_attempt_in_flight")

        # 3) Valid release bumps lease_generation so old generation token cannot be replayed
        fid_ok = self._create_due("f_rel_ok")
        self.store.claim_due_followup(fid_ok, ctx=self.ctx_tg, worker_id="wA", lease_seconds=120, now=self.now)
        rel_ok = self.store.release_lease(
            fid_ok,
            ctx=self.ctx_tg,
            worker_id="wA",
            lease_generation=1,
            now=self.now + timedelta(seconds=5),
        )
        self.assertEqual(rel_ok["status"], "released")
        fu_ok = self.store.get_followup(fid_ok, ctx=self.ctx_tg)
        self.assertIsNone(fu_ok["lease_owner"])
        self.assertEqual(fu_ok["lease_generation"], 2)

        # Replaying old release or re-claiming uses gen=3
        self.assertEqual(
            self.store.release_lease(fid_ok, ctx=self.ctx_tg, worker_id="wA", lease_generation=1, now=self.now + timedelta(seconds=6))["reason"],
            "not_lease_owner",
        )
        reclaim = self.store.claim_due_followup(fid_ok, ctx=self.ctx_tg, worker_id="wB", lease_seconds=60, now=self.now + timedelta(seconds=6))
        self.assertEqual(reclaim["status"], "claimed")
        self.assertEqual(reclaim["lease_generation"], 3)

    def test_claim_next_due_never_starves_healthy_items_behind_crashed_claimed_items(self) -> None:
        # Three earlier-due items crash during 'claimed' delivery_attempt; fourth item is healthy
        crashed_ids = []
        for idx in range(3):
            fact_id = f"f_crashed_{idx}"
            fid = self._create_due(fact_id, offset_minutes=30 - idx)
            crashed_ids.append(fid)
            self.store.claim_due_followup(fid, ctx=self.ctx_tg, worker_id=f"crashed-w{idx}", lease_seconds=30, now=self.now)
            att = self.store.claim_delivery_attempt(
                fid,
                ctx=self.ctx_tg,
                worker_id=f"crashed-w{idx}",
                idempotency_key=f"k_crash_{idx}",
                bound_fact_id=fact_id,
                bound_revision=1,
                target_channel="telegram",
                now=self.now,
            )
            self.assertEqual(att["status"], "claimed", att)

        fid_healthy = self._create_due("f_healthy_last", offset_minutes=5)

        t_recover = self.now + timedelta(seconds=45)
        claimed = self.store.claim_next_due(ctx=self.ctx_tg, worker_id="healthy-wB", lease_seconds=120, now=t_recover)
        self.assertEqual(claimed["status"], "claimed")
        self.assertEqual(claimed["id"], fid_healthy)
        self.assertEqual(claimed["lease_generation"], 1)

        # All 3 crashed items are quarantined to uncertain_sent without duplicate sends
        for fid in crashed_ids:
            fu = self.store.get_followup(fid, ctx=self.ctx_tg)
            self.assertEqual(fu["status"], "uncertain_sent")
            self.assertEqual(fu["sends_count"], 0)
            atts = self.store.get_delivery_attempts(fid, ctx=self.ctx_tg)
            self.assertEqual(len(atts), 1)
            self.assertEqual(atts[0]["status"], "uncertain")
            self.assertEqual(atts[0]["error_code"], "lease_expired_uncertain")
            events = self.store.get_events(fid, ctx=self.ctx_tg)
            self.assertEqual([e["event_type"] for e in events], ["CREATED", "CLAIMED", "SEND_UNCERTAIN"])

        # Subsequent claim_next_due finds none_due (no infinite retry loop on uncertain_sent)
        nxt = self.store.claim_next_due(ctx=self.ctx_tg, worker_id="healthy-wC", lease_seconds=120, now=t_recover + timedelta(minutes=1))
        self.assertEqual(nxt["status"], "none_due")

    def test_valid_delivery_receipt_cannot_be_overwritten_or_lost(self) -> None:
        fid = self._create_due("f_receipt_immutable", max_sends=2)
        self.store.claim_due_followup(fid, ctx=self.ctx_tg, worker_id="wA", lease_seconds=60, now=self.now)
        att = self.store.claim_delivery_attempt(
            fid,
            ctx=self.ctx_tg,
            worker_id="wA",
            idempotency_key="k_rcpt_1",
            bound_fact_id="f_receipt_immutable",
            bound_revision=1,
            target_channel="telegram",
            lease_generation=1,
            now=self.now,
        )
        fin = self.store.finalize_delivery_attempt(
            att["attempt_id"],
            status="sent",
            ctx=self.ctx_tg,
            worker_id="wA",
            lease_generation=1,
            message_id="tg_real_receipt_42",
            summary="Delivered on time",
            now=self.now + timedelta(seconds=10),
        )
        self.assertEqual(fin["status"], "finalized")

        # Foreign worker trying to finalize/overwrite the sent receipt ALWAYS gets attempt_worker_mismatch
        foreign_retry = self.store.finalize_delivery_attempt(
            att["attempt_id"],
            status="failed",
            ctx=self.ctx_tg,
            worker_id="wB",
            error_code="overwrite",
            now=self.now + timedelta(seconds=20),
        )
        self.assertEqual(foreign_retry["status"], "rejected")
        self.assertEqual(foreign_retry["reason"], "attempt_worker_mismatch")

        # Owner retry returns already_finalized without altering receipt
        owner_retry = self.store.finalize_delivery_attempt(
            att["attempt_id"],
            status="failed",
            ctx=self.ctx_tg,
            worker_id="wA",
            error_code="late_false_fail",
            now=self.now + timedelta(seconds=20),
        )
        self.assertEqual(owner_retry["status"], "already_finalized")
        self.assertEqual(owner_retry["attempt_status"], "sent")

        fu = self.store.get_followup(fid, ctx=self.ctx_tg)
        self.assertEqual(fu["sends_count"], 1)
        self.assertEqual(fu["last_sent_msg_id"], "tg_real_receipt_42")
        self.assertEqual(fu["last_sent_summary"], "Delivered on time")

    def test_v1_to_v2_legacy_expired_claimed_attempt_quarantines_safely(self) -> None:
        legacy_db = self.root / "legacy_crash_v1.db"
        now_iso = self.now.isoformat()
        expired_until = (self.now + timedelta(seconds=30)).isoformat()
        raw = sqlite3.connect(str(legacy_db))
        try:
            raw.execute("PRAGMA journal_mode=WAL")
            raw.execute("PRAGMA foreign_keys=ON")
            raw.execute("BEGIN IMMEDIATE")
            _apply_migration_v1(raw, now_iso)
            raw.execute(
                """
                INSERT INTO followups (
                    id, dedup_key, profile_id, owner_user_id, visibility,
                    origin_channel, applicable_channel, delivery_channel,
                    root_fact_id, bound_fact_id, bound_revision, bound_slot_key,
                    bound_content_sha256, title, trigger_kind, condition_json,
                    timezone, next_eval_at_utc, status, lease_owner, lease_until_utc,
                    created_at_utc, updated_at_utc
                ) VALUES (
                    'fu_leg_crash', 'fu:legcrash', ?, 'owner_1', 'user_private',
                    'desktop', NULL, 'telegram',
                    'fact_leg', 'fact_leg', 1, 'slot.leg',
                    ?, 'Legacy crashed attempt', 'waiting_external', '{}',
                    'UTC', ?, 'active', 'crashed_v1_worker', ?, ?, ?
                )
                """,
                (
                    self.profile_id,
                    content_sha256("Legacy crashed fact"),
                    (self.now - timedelta(minutes=5)).isoformat(),
                    expired_until,
                    now_iso,
                    now_iso,
                ),
            )
            raw.execute(
                """
                INSERT INTO delivery_attempts (
                    attempt_id, followup_id, idempotency_key, bound_fact_id,
                    bound_revision, target_channel, status, created_at_utc
                ) VALUES ('att_leg_crash', 'fu_leg_crash', 'dlv:legcrash', 'fact_leg', 1, 'telegram', 'claimed', ?)
                """,
                (now_iso,),
            )
            raw.execute("COMMIT")
        finally:
            raw.close()

        migrated = BridgeStore(legacy_db, astakos_client=self.ro)
        self.addCleanup(migrated.close)
        recovery = migrated.claim_due_followup(
            "fu_leg_crash",
            ctx=self.ctx_tg,
            worker_id="new-v2-worker",
            lease_seconds=60,
            now=self.now + timedelta(seconds=60),
        )
        self.assertEqual(recovery["status"], "not_claimed")
        self.assertEqual(recovery["reason"], "orphaned_attempt_marked_uncertain")
        self.assertEqual(recovery["followup_status"], "uncertain_sent")

        fu = migrated.get_followup("fu_leg_crash", ctx=self.ctx_tg)
        self.assertEqual(fu["status"], "uncertain_sent")
        self.assertEqual(fu["lease_generation"], 1)
        atts = migrated.get_delivery_attempts("fu_leg_crash", ctx=self.ctx_tg)
        self.assertEqual(atts[0]["status"], "uncertain")
        self.assertEqual(atts[0]["error_code"], "lease_expired_uncertain")


if __name__ == "__main__":
    unittest.main()
