"""M1.1 Independent Review regression tests: delivery worker ownership/fencing & Astakos primary fact truth."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from astakos_followup_bridge.authz_bridge import (
    ASTAKOS_SUPPORTED_SCHEMA_VERSION,
    AstakosReadOnlyClient,
    BridgeAccessContext,
    canonical_profile_id,
)
from astakos_followup_bridge.bridge_store import (
    SCHEMA_VERSION,
    BridgeStore,
    _apply_migration_v1,
    compute_delivery_idempotency_key,
    content_sha256,
)

REPO_ROOT = str(Path(__file__).resolve().parent.parent)


def _create_astakos_v3_db(db_path: Path) -> None:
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


def _insert_astakos_fact(
    db_path: Path,
    *,
    fact_id: str,
    profile_id: str,
    owner_user_id: str = "owner_1",
    visibility: str = "user_private",
    scope: str = "global",
    session_id: str = "",
    applicable_channel: str | None = None,
    origin_channel: str = "desktop",
    slot_key: str = "slot.review",
    content: str = "Authoritative Astakos fact content",
    status: str = "active",
    revision: int = 1,
    valid_from: str = "2026-12-01T00:00:00+00:00",
    valid_until: str | None = None,
) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            INSERT OR REPLACE INTO facts (
                id, profile_id, owner_user_id, visibility, scope, session_id,
                applicable_channel, origin_channel, memory_type, slot_key,
                content, content_folded, status, revision, observed_at,
                valid_from, valid_until, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'fact', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                fact_id,
                profile_id,
                owner_user_id,
                visibility,
                scope,
                session_id,
                applicable_channel,
                origin_channel,
                slot_key,
                content,
                content.lower(),
                status,
                revision,
                valid_from,
                valid_from,
                valid_until,
                valid_from,
                valid_from,
            ),
        )
        conn.commit()
    finally:
        conn.close()


class M11ReviewFixesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.profile_dir = self.root / "profile"
        self.profile_dir.mkdir()
        self.profile_id = canonical_profile_id(self.profile_dir)
        self.astakos_db = self.root / "astakos_memory.db"
        self.bridge_db = self.root / "bridge.db"
        _create_astakos_v3_db(self.astakos_db)

        self.now = datetime(2026, 12, 11, 10, 0, tzinfo=timezone.utc)
        self.ctx_desk = BridgeAccessContext(
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            verified_channel="desktop",
            origin_channel="desktop",
            gateway_session_key="agent:main:local:dm:desk1",
        )
        self.ctx_tg = BridgeAccessContext(
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            verified_channel="telegram",
            origin_channel="telegram",
            gateway_session_key="agent:main:telegram:dm:111",
        )

    def _open_store_with_verifier(self) -> tuple[BridgeStore, AstakosReadOnlyClient]:
        ro = AstakosReadOnlyClient(self.astakos_db)
        self.addCleanup(ro.close)
        store = BridgeStore(self.bridge_db, astakos_client=ro)
        self.addCleanup(store.close)
        return store, ro

    def _seed_and_create(
        self,
        store: BridgeStore,
        *,
        fact_id: str = "f_dlv_fix",
        max_sends: int = 3,
    ) -> str:
        _insert_astakos_fact(
            self.astakos_db,
            fact_id=fact_id,
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="user_private",
            applicable_channel=None,
            origin_channel="desktop",
            slot_key=f"slot.{fact_id}",
            content="Follow up on supplier delivery receipt",
            revision=1,
        )
        res = store.create_followup(
            ctx=self.ctx_tg,
            fact_id=fact_id,
            title="Supplier delivery follow-up",
            trigger_kind="waiting_external",
            next_eval_at=(self.now - timedelta(minutes=5)).isoformat(),
            delivery_channel="telegram",
            max_sends=max_sends,
            now=self.now,
        )
        self.assertEqual(res["status"], "created", res)
        return res["id"]

    # -- 1. Delivery attempt worker ownership & lease fencing ----------------

    def test_finalize_requires_valid_non_empty_worker_id(self) -> None:
        store, _ = self._open_store_with_verifier()
        fid = self._seed_and_create(store, fact_id="f_req_wid")

        lease = store.claim_due_followup(fid, ctx=self.ctx_tg, worker_id="wA", lease_seconds=60, now=self.now)
        self.assertEqual(lease["status"], "claimed")
        self.assertEqual(lease["lease_generation"], 1)

        att = store.claim_delivery_attempt(
            fid,
            ctx=self.ctx_tg,
            worker_id="wA",
            idempotency_key="k_req_wid",
            bound_fact_id="f_req_wid",
            bound_revision=1,
            target_channel="telegram",
            lease_generation=lease["lease_generation"],
            now=self.now,
        )
        self.assertEqual(att["status"], "claimed")
        self.assertEqual(att["worker_id"], "wA")
        self.assertEqual(att["lease_generation"], 1)

        # Omitting keyword-only required worker_id raises TypeError
        with self.assertRaises(TypeError):
            store.finalize_delivery_attempt(  # type: ignore[call-arg]
                att["attempt_id"],
                status="sent",
                ctx=self.ctx_tg,
                message_id="msg_omit",
                now=self.now,
            )

        # Explicit None -> missing_worker_id
        rej_none = store.finalize_delivery_attempt(
            att["attempt_id"],
            status="sent",
            ctx=self.ctx_tg,
            worker_id=None,  # type: ignore[arg-type]
            message_id="msg_none",
            now=self.now,
        )
        self.assertEqual(rej_none["status"], "rejected")
        self.assertEqual(rej_none["reason"], "missing_worker_id")

        # Empty / whitespace / secret worker_id -> invalid_worker_id
        for bad_wid in ("", "   ", "\t\n", "sk-proj-abcdefghijklmnopqrstuvwxyz1234"):
            rej_bad = store.finalize_delivery_attempt(
                att["attempt_id"],
                status="sent",
                ctx=self.ctx_tg,
                worker_id=bad_wid,
                message_id="msg_bad",
                now=self.now,
            )
            self.assertEqual(rej_bad["status"], "rejected")
            self.assertEqual(rej_bad["reason"], "invalid_worker_id")

        # Attempt and active lease of wA remain intact
        row = store.get_followup(fid, ctx=self.ctx_tg)
        self.assertEqual(row["lease_owner"], "wA")
        self.assertEqual(row["lease_generation"], 1)
        self.assertEqual(row["sends_count"], 0)

    def test_foreign_worker_cannot_finalize_attempt_active_or_expired(self) -> None:
        store, _ = self._open_store_with_verifier()
        fid = self._seed_and_create(store, fact_id="f_foreign_w")

        lease = store.claim_due_followup(fid, ctx=self.ctx_tg, worker_id="wA", lease_seconds=60, now=self.now)
        att = store.claim_delivery_attempt(
            fid,
            ctx=self.ctx_tg,
            worker_id="wA",
            idempotency_key="k_fw",
            bound_fact_id="f_foreign_w",
            bound_revision=1,
            target_channel="telegram",
            now=self.now,
        )
        self.assertEqual(att["status"], "claimed")

        # Worker B cannot finalize while A's lease is active
        rej_active = store.finalize_delivery_attempt(
            att["attempt_id"],
            status="sent",
            ctx=self.ctx_tg,
            worker_id="wB",
            message_id="msg_b1",
            now=self.now + timedelta(seconds=10),
        )
        self.assertEqual(rej_active["status"], "rejected")
        self.assertEqual(rej_active["reason"], "attempt_worker_mismatch")

        # Worker B STILL cannot finalize A's attempt even after lease expires (before & after crash recovery)
        after_expiry = self.now + timedelta(seconds=65)
        rej_expired = store.finalize_delivery_attempt(
            att["attempt_id"],
            status="sent",
            ctx=self.ctx_tg,
            worker_id="wB",
            message_id="msg_b2",
            now=after_expiry,
        )
        self.assertEqual(rej_expired["status"], "rejected")
        self.assertEqual(rej_expired["reason"], "attempt_worker_mismatch")

        # Worker B triggers crash recovery on orphaned 'claimed' attempt -> quarantined to uncertain_sent
        recovery_res = store.claim_due_followup(fid, ctx=self.ctx_tg, worker_id="wB", lease_seconds=60, now=after_expiry)
        self.assertEqual(recovery_res["status"], "not_claimed")
        self.assertEqual(recovery_res["reason"], "orphaned_attempt_marked_uncertain")
        self.assertEqual(recovery_res["followup_status"], "uncertain_sent")

        # Worker B STILL gets attempt_worker_mismatch (never probes/overwrites A's attempt)
        rej_stolen = store.finalize_delivery_attempt(
            att["attempt_id"],
            status="sent",
            ctx=self.ctx_tg,
            worker_id="wB",
            message_id="msg_b3",
            now=after_expiry,
        )
        self.assertEqual(rej_stolen["status"], "rejected")
        self.assertEqual(rej_stolen["reason"], "attempt_worker_mismatch")

    def test_stale_worker_a_receipt_fenced_when_worker_b_acquires_new_lease(self) -> None:
        store, _ = self._open_store_with_verifier()

        # Case A: Worker A stalls BEFORE delivery attempt; lease expires; Worker B takes gen=2 & delivers
        fid_pre = self._seed_and_create(store, fact_id="f_fence_pre")
        lease_a_pre = store.claim_due_followup(fid_pre, ctx=self.ctx_tg, worker_id="wA", lease_seconds=60, now=self.now)
        self.assertEqual(lease_a_pre["lease_generation"], 1)

        t_after = self.now + timedelta(seconds=61)
        lease_b_pre = store.claim_due_followup(fid_pre, ctx=self.ctx_tg, worker_id="wB", lease_seconds=120, now=t_after)
        self.assertEqual(lease_b_pre["status"], "claimed")
        self.assertEqual(lease_b_pre["worker_id"], "wB")
        self.assertEqual(lease_b_pre["lease_generation"], 2)

        # Stale Worker A cannot claim delivery, release B's lease, or mutate B's attempt
        self.assertEqual(
            store.claim_delivery_attempt(
                fid_pre,
                ctx=self.ctx_tg,
                worker_id="wA",
                idempotency_key="k_stale_pre",
                bound_fact_id="f_fence_pre",
                bound_revision=1,
                target_channel="telegram",
                lease_generation=1,
                now=t_after,
            )["reason"],
            "lease_not_held",
        )
        self.assertEqual(
            store.release_lease(fid_pre, ctx=self.ctx_tg, worker_id="wA", lease_generation=1, now=t_after)["reason"],
            "not_lease_owner",
        )
        att_b = store.claim_delivery_attempt(
            fid_pre,
            ctx=self.ctx_tg,
            worker_id="wB",
            idempotency_key="k_b_pre",
            bound_fact_id="f_fence_pre",
            bound_revision=1,
            target_channel="telegram",
            lease_generation=2,
            now=t_after,
        )
        self.assertEqual(att_b["status"], "claimed")
        self.assertEqual(
            store.finalize_delivery_attempt(
                att_b["attempt_id"],
                status="sent",
                ctx=self.ctx_tg,
                worker_id="wA",
                message_id="tg_spoof",
                now=t_after,
            )["reason"],
            "attempt_worker_mismatch",
        )
        fin_b = store.finalize_delivery_attempt(
            att_b["attempt_id"],
            status="sent",
            ctx=self.ctx_tg,
            worker_id="wB",
            lease_generation=2,
            message_id="tg_b_ok",
            summary="Clean Worker B delivery",
            now=t_after,
        )
        self.assertEqual(fin_b["status"], "finalized")
        fu_pre_after = store.get_followup(fid_pre, ctx=self.ctx_tg)
        self.assertEqual(fu_pre_after["sends_count"], 1)
        self.assertEqual(fu_pre_after["last_sent_msg_id"], "tg_b_ok")

        # Case B: Worker A stalls DURING claimed delivery attempt -> lease expiry blocks finalize & triggers uncertain_sent
        fid = self._seed_and_create(store, fact_id="f_fence")
        lease_a = store.claim_due_followup(fid, ctx=self.ctx_tg, worker_id="wA", lease_seconds=60, now=self.now)
        self.assertEqual(lease_a["lease_generation"], 1)
        att_a = store.claim_delivery_attempt(
            fid,
            ctx=self.ctx_tg,
            worker_id="wA",
            idempotency_key="k_fence_a",
            bound_fact_id="f_fence",
            bound_revision=1,
            target_channel="telegram",
            lease_generation=1,
            now=self.now,
        )
        self.assertEqual(att_a["status"], "claimed")

        # Even before Worker B arrives, expired lease rejects finalize_delivery_attempt without mutation
        rej_exp_own = store.finalize_delivery_attempt(
            att_a["attempt_id"],
            status="sent",
            ctx=self.ctx_tg,
            worker_id="wA",
            message_id="tg_expired_own",
            now=t_after,
        )
        self.assertEqual(rej_exp_own["status"], "rejected")
        self.assertEqual(rej_exp_own["reason"], "lease_expired")

        # When Worker B tries to claim, orphaned claimed attempt is atomically quarantined to uncertain/uncertain_sent
        quarantine_b = store.claim_due_followup(fid, ctx=self.ctx_tg, worker_id="wB", lease_seconds=120, now=t_after)
        self.assertEqual(quarantine_b["status"], "not_claimed")
        self.assertEqual(quarantine_b["reason"], "orphaned_attempt_marked_uncertain")
        self.assertEqual(quarantine_b["followup_status"], "uncertain_sent")

        # Late Worker A returns with receipt -> cannot change follow-up or overwrite uncertain attempt
        late_res = store.finalize_delivery_attempt(
            att_a["attempt_id"],
            status="sent",
            ctx=self.ctx_tg,
            worker_id="wA",
            message_id="tg_late_msg",
            summary="Late receipt from stale wA",
            now=t_after + timedelta(seconds=5),
        )
        self.assertEqual(late_res["status"], "already_finalized")
        self.assertEqual(late_res["attempt_status"], "uncertain")

        fu_after = store.get_followup(fid, ctx=self.ctx_tg)
        self.assertEqual(fu_after["status"], "uncertain_sent")
        self.assertIsNone(fu_after["lease_owner"])
        self.assertEqual(fu_after["lease_generation"], 2)
        self.assertEqual(fu_after["sends_count"], 0)
        self.assertIsNone(fu_after["last_sent_msg_id"])
        attempts = store.get_delivery_attempts(fid, ctx=self.ctx_tg)
        self.assertEqual(len(attempts), 1)
        self.assertEqual(attempts[0]["status"], "uncertain")
        self.assertIsNone(attempts[0]["message_id"])

    def test_reclaim_expired_leases_fences_stale_worker(self) -> None:
        store, _ = self._open_store_with_verifier()
        fid_claimed = self._seed_and_create(store, fact_id="f_reclaim_claimed")
        fid_pre = self._seed_and_create(store, fact_id="f_reclaim_pre")

        # 1) Follow-up with orphaned 'claimed' attempt -> quarantine to uncertain_sent on reclaim
        store.claim_due_followup(fid_claimed, ctx=self.ctx_tg, worker_id="wA", lease_seconds=30, now=self.now)
        att_a = store.claim_delivery_attempt(
            fid_claimed,
            ctx=self.ctx_tg,
            worker_id="wA",
            idempotency_key="k_reclaim",
            bound_fact_id="f_reclaim_claimed",
            bound_revision=1,
            target_channel="telegram",
            now=self.now,
        )
        self.assertEqual(att_a["status"], "claimed")

        # 2) Follow-up with expired lease and NO delivery attempt -> stays active & lease cleared
        store.claim_due_followup(fid_pre, ctx=self.ctx_tg, worker_id="wA", lease_seconds=30, now=self.now)

        reclaim_ts = self.now + timedelta(seconds=31)
        reclaimed = store.reclaim_expired_leases(now=reclaim_ts)
        self.assertEqual(reclaimed, 2)
        # Re-running reclaim is idempotent
        self.assertEqual(store.reclaim_expired_leases(now=reclaim_ts), 0)

        fu_c = store.get_followup(fid_claimed, ctx=self.ctx_tg)
        self.assertEqual(fu_c["status"], "uncertain_sent")
        self.assertEqual(fu_c["lease_generation"], 2)
        self.assertIsNone(fu_c["lease_owner"])

        # Stale wA cannot overwrite quarantined attempt or claim_delivery_attempt again
        late_claimed = store.finalize_delivery_attempt(
            att_a["attempt_id"],
            status="sent",
            ctx=self.ctx_tg,
            worker_id="wA",
            message_id="msg_after_reclaim",
            now=reclaim_ts + timedelta(seconds=1),
        )
        self.assertEqual(late_claimed["status"], "already_finalized")
        self.assertEqual(late_claimed["attempt_status"], "uncertain")

        # Stale wA cannot claim delivery on reclaimed fid_pre with old gen=1; Worker B wins gen=3 (after reclaim bumped to 2)
        self.assertEqual(
            store.claim_delivery_attempt(
                fid_pre,
                ctx=self.ctx_tg,
                worker_id="wA",
                idempotency_key="k_reclaim_pre_stale",
                bound_fact_id="f_reclaim_pre",
                bound_revision=1,
                target_channel="telegram",
                lease_generation=1,
                now=reclaim_ts + timedelta(seconds=1),
            )["reason"],
            "lease_not_held",
        )
        lease_b = store.claim_due_followup(fid_pre, ctx=self.ctx_tg, worker_id="wB", lease_seconds=60, now=reclaim_ts + timedelta(seconds=1))
        self.assertEqual(lease_b["status"], "claimed")
        self.assertEqual(lease_b["lease_generation"], 3)

    def test_uncertain_sent_and_terminal_states_cannot_be_bypassed(self) -> None:
        store, _ = self._open_store_with_verifier()
        fid_unc = self._seed_and_create(store, fact_id="f_uncertain_guard", max_sends=5)
        lease = store.claim_due_followup(fid_unc, ctx=self.ctx_tg, worker_id="wU", lease_seconds=60, now=self.now)
        att = store.claim_delivery_attempt(
            fid_unc,
            ctx=self.ctx_tg,
            worker_id="wU",
            idempotency_key="k_unc_1",
            bound_fact_id="f_uncertain_guard",
            bound_revision=1,
            target_channel="telegram",
            now=self.now,
        )
        fin = store.finalize_delivery_attempt(
            att["attempt_id"],
            status="uncertain",
            ctx=self.ctx_tg,
            worker_id="wU",
            error_code="gateway_timeout",
            now=self.now,
        )
        self.assertEqual(fin["status"], "finalized")
        self.assertEqual(fin["followup_status"], "uncertain_sent")

        # Cannot re-activate uncertain_sent blindly, cannot claim_due_followup or claim_delivery_attempt
        self.assertEqual(
            store.transition_status(fid_unc, "active", ctx=self.ctx_tg, actor="reconciler")["reason"],
            "uncertain_sent_requires_manual_resolution",
        )
        self.assertEqual(
            store.claim_due_followup(fid_unc, ctx=self.ctx_tg, worker_id="wU2", now=self.now + timedelta(minutes=10))["reason"],
            "not_active:uncertain_sent",
        )
        self.assertEqual(
            store.claim_next_due(ctx=self.ctx_tg, worker_id="wU2", now=self.now + timedelta(minutes=10))["status"],
            "none_due",
        )
        self.assertEqual(
            store.claim_delivery_attempt(
                fid_unc,
                ctx=self.ctx_tg,
                worker_id="wU2",
                idempotency_key="k_unc_2",
                bound_fact_id="f_uncertain_guard",
                bound_revision=1,
                target_channel="telegram",
                now=self.now + timedelta(minutes=10),
            )["reason"],
            "followup_not_deliverable:uncertain_sent",
        )

        # Manual completion from uncertain_sent succeeds, then terminal status is immutable
        done = store.transition_status(fid_unc, "completed", ctx=self.ctx_tg, actor="user_tool", reason="confirmed_sent")
        self.assertEqual(done["status"], "transitioned")

        for term_status in ("completed", "cancelled", "expired"):
            fid_t = self._seed_and_create(store, fact_id=f"f_term_{term_status}")
            lease_t = store.claim_due_followup(fid_t, ctx=self.ctx_tg, worker_id="wT", lease_seconds=60, now=self.now)
            att_t = store.claim_delivery_attempt(
                fid_t,
                ctx=self.ctx_tg,
                worker_id="wT",
                idempotency_key=f"k_term_{term_status}",
                bound_fact_id=f"f_term_{term_status}",
                bound_revision=1,
                target_channel="telegram",
                lease_generation=lease_t["lease_generation"],
                now=self.now,
            )
            tr = store.transition_status(fid_t, term_status, ctx=self.ctx_tg, actor="user_tool", now=self.now)
            self.assertEqual(tr["status"], "transitioned")

            # Cannot leave terminal state
            self.assertEqual(
                store.transition_status(fid_t, "active", ctx=self.ctx_tg, actor="rogue")["reason"],
                f"terminal_status_immutable:{term_status}",
            )
            # In-flight attempt cannot finalize after terminal transition
            fin_t = store.finalize_delivery_attempt(
                att_t["attempt_id"],
                status="sent",
                ctx=self.ctx_tg,
                worker_id="wT",
                message_id="msg_after_term",
                now=self.now,
            )
            self.assertEqual(fin_t["reason"], f"followup_terminal_immutable:{term_status}")

    # -- 2. Schema v1 -> v2 migration & rollback -----------------------------

    def test_v1_to_v2_migration_preserves_data_and_rolls_back_on_fault(self) -> None:
        v1_db = self.root / "legacy_v1.db"
        now_iso = self.now.isoformat()
        raw = sqlite3.connect(str(v1_db))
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
                    'fu_v1', 'fu:legacy1', ?, 'owner_1', 'user_private',
                    'desktop', NULL, 'telegram',
                    'fact_v1', 'fact_v1', 1, 'slot.v1',
                    ?, 'Legacy v1 follow-up', 'waiting_external', '{}',
                    'UTC', ?, 'active', 'legacy_worker', ?, ?, ?
                )
                """,
                (
                    self.profile_id,
                    content_sha256("Legacy v1 fact"),
                    (self.now - timedelta(minutes=5)).isoformat(),
                    (self.now + timedelta(minutes=5)).isoformat(),
                    now_iso,
                    now_iso,
                ),
            )
            raw.execute(
                """
                INSERT INTO delivery_attempts (
                    attempt_id, followup_id, idempotency_key, bound_fact_id,
                    bound_revision, target_channel, status, created_at_utc
                ) VALUES ('att_v1', 'fu_v1', 'dlv:v1', 'fact_v1', 1, 'telegram', 'claimed', ?)
                """,
                (now_iso,),
            )
            raw.execute("COMMIT")
        finally:
            raw.close()

        # Crash mid v1 -> v2 migration rolls back cleanly to v1
        def fail_v2(op_name: str) -> None:
            if op_name == "migrate_schema":
                raise RuntimeError("simulated disk failure during v2 upgrade")

        with self.assertRaises(RuntimeError):
            BridgeStore(v1_db, fault_hook=fail_v2)

        chk = sqlite3.connect(str(v1_db))
        try:
            ver = chk.execute("SELECT value FROM cursor_meta WHERE key = 'schema_version'").fetchone()[0]
            self.assertEqual(ver, "1")
            fu_cols = {r[1] for r in chk.execute("PRAGMA table_info(followups)").fetchall()}
            self.assertNotIn("lease_generation", fu_cols)
            self.assertEqual(chk.execute("SELECT COUNT(*) FROM followups WHERE id='fu_v1'").fetchone()[0], 1)
        finally:
            chk.close()

        # Clean reopen upgrades v1 -> v2 atomically and preserves existing rows
        migrated = BridgeStore(v1_db)
        self.addCleanup(migrated.close)
        self.assertEqual(migrated.get_schema_version(), SCHEMA_VERSION)
        self.assertEqual(migrated.quick_check(), "ok")

        fu = migrated.get_followup("fu_v1", ctx=self.ctx_tg)
        self.assertIsNotNone(fu)
        self.assertEqual(fu["title"], "Legacy v1 follow-up")
        self.assertEqual(fu["lease_generation"], 0)

        # Unowned legacy v1 attempt fails closed on finalize (worker_id on attempt is '')
        rej_v1_att = migrated.finalize_delivery_attempt(
            "att_v1",
            status="sent",
            ctx=self.ctx_tg,
            worker_id="legacy_worker",
            message_id="msg_v1",
            now=self.now,
        )
        self.assertEqual(rej_v1_att["status"], "rejected")
        self.assertEqual(rej_v1_att["reason"], "attempt_worker_mismatch")
        migrated.close()

        # Idempotent reopen of v2 DB
        reopened = BridgeStore(v1_db)
        self.addCleanup(reopened.close)
        self.assertEqual(reopened.get_schema_version(), SCHEMA_VERSION)

    # -- 3. Independent subprocess concurrency with lease fencing ------------

    def test_two_subprocesses_race_after_expiry_fence_stale_worker(self) -> None:
        store, _ = self._open_store_with_verifier()
        fid_crashed = self._seed_and_create(store, fact_id="f_subproc_crashed")
        fid_healthy = self._seed_and_create(store, fact_id="f_subproc_healthy")

        lease_a = store.claim_due_followup(fid_crashed, ctx=self.ctx_tg, worker_id="stale-wA", lease_seconds=30, now=self.now)
        self.assertEqual(lease_a["lease_generation"], 1)
        att_a = store.claim_delivery_attempt(
            fid_crashed,
            ctx=self.ctx_tg,
            worker_id="stale-wA",
            idempotency_key="k_sub_a",
            bound_fact_id="f_subproc_crashed",
            bound_revision=1,
            target_channel="telegram",
            lease_generation=1,
            now=self.now,
        )
        self.assertEqual(att_a["status"], "claimed")
        lease_h_a = store.claim_due_followup(fid_healthy, ctx=self.ctx_tg, worker_id="stale-wA", lease_seconds=30, now=self.now)
        self.assertEqual(lease_h_a["lease_generation"], 1)
        store.close()

        import time

        t_expired = self.now + timedelta(seconds=35)
        go_at = time.time() + 0.5
        code = (
            "import json, sys, time\n"
            "from datetime import datetime\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {REPO_ROOT!r})\n"
            "from astakos_followup_bridge import BridgeAccessContext, BridgeStore\n"
            "db_path, prof, wid, go_ts, now_iso = sys.argv[1:6]\n"
            "ctx = BridgeAccessContext(profile_id=prof, owner_user_id='owner_1', verified_channel='telegram')\n"
            "st = BridgeStore(Path(db_path))\n"
            "try:\n"
            "    while time.time() < float(go_ts):\n"
            "        time.sleep(0.005)\n"
            "    res = st.claim_next_due(ctx=ctx, worker_id=wid, lease_seconds=120, now=datetime.fromisoformat(now_iso))\n"
            "    print(json.dumps(res))\n"
            "finally:\n"
            "    st.close()\n"
        )
        p1 = subprocess.Popen(
            [sys.executable, "-c", code, str(self.bridge_db), self.profile_id, "proc-B1", str(go_at), t_expired.isoformat()],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        p2 = subprocess.Popen(
            [sys.executable, "-c", code, str(self.bridge_db), self.profile_id, "proc-B2", str(go_at), t_expired.isoformat()],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        out1, err1 = p1.communicate(timeout=20)
        out2, err2 = p2.communicate(timeout=20)
        self.assertEqual(p1.returncode, 0, err1)
        self.assertEqual(p2.returncode, 0, err2)

        r1 = json.loads(out1.strip())
        r2 = json.loads(out2.strip())
        winners = [r for r in (r1, r2) if r["status"] == "claimed"]
        losers = [r for r in (r1, r2) if r["status"] == "none_due"]
        self.assertEqual(len(winners), 1, (r1, r2))
        self.assertEqual(len(losers), 1, (r1, r2))
        self.assertEqual(winners[0]["id"], fid_healthy)
        self.assertEqual(winners[0]["lease_generation"], 2)

        # Crashed item safely quarantined to uncertain_sent; stale-wA fenced; healthy item owned by winner
        verify_store = BridgeStore(self.bridge_db)
        self.addCleanup(verify_store.close)
        fu_crashed = verify_store.get_followup(fid_crashed, ctx=self.ctx_tg)
        self.assertEqual(fu_crashed["status"], "uncertain_sent")
        self.assertEqual(fu_crashed["sends_count"], 0)
        late = verify_store.finalize_delivery_attempt(
            att_a["attempt_id"],
            status="sent",
            ctx=self.ctx_tg,
            worker_id="stale-wA",
            message_id="tg_late_sub",
            now=t_expired,
        )
        self.assertEqual(late["status"], "already_finalized")
        self.assertEqual(late["attempt_status"], "uncertain")

        fu_healthy = verify_store.get_followup(fid_healthy, ctx=self.ctx_tg)
        self.assertEqual(fu_healthy["lease_owner"], winners[0]["worker_id"])
        self.assertEqual(fu_healthy["lease_generation"], 2)

    # -- 4. Astakos as single source of truth for create_followup ------------

    def test_create_followup_requires_astakos_verifier(self) -> None:
        _insert_astakos_fact(
            self.astakos_db,
            fact_id="f_no_ver",
            profile_id=self.profile_id,
            content="Valid fact in Astakos",
        )
        store_no_ver = BridgeStore(self.bridge_db)
        self.addCleanup(store_no_ver.close)
        rej = store_no_ver.create_followup(
            ctx=self.ctx_tg,
            fact_id="f_no_ver",
            fact={
                "id": "f_no_ver",
                "profile_id": self.profile_id,
                "owner_user_id": "owner_1",
                "visibility": "user_private",
                "applicable_channel": None,
                "status": "active",
                "content": "Valid fact in Astakos",
                "content_sha256": content_sha256("Valid fact in Astakos"),
                "revision": 1,
            },
            title="Blocked without verifier",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-18T10:00:00+00:00",
            delivery_channel="telegram",
            now=self.now,
        )
        self.assertEqual(rej["status"], "rejected")
        self.assertEqual(rej["reason"], "astakos_verifier_required")

    def test_create_followup_rejects_every_forged_caller_fact_field(self) -> None:
        store, _ = self._open_store_with_verifier()
        real_content = "Renew vendor contract #VC-2026"
        real_sha = content_sha256(real_content)
        real_vu = "2026-12-30T23:59:59+00:00"
        _insert_astakos_fact(
            self.astakos_db,
            fact_id="f_real",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="user_private",
            scope="user_private",
            applicable_channel=None,
            origin_channel="desktop",
            slot_key="contract.vc2026",
            content=real_content,
            revision=2,
            valid_until=real_vu,
        )
        truth_dict = {
            "id": "f_real",
            "profile_id": self.profile_id,
            "owner_user_id": "owner_1",
            "visibility": "user_private",
            "applicable_channel": None,
            "origin_channel": "desktop",
            "slot_key": "contract.vc2026",
            "content": real_content,
            "content_sha256": real_sha,
            "revision": 2,
            "status": "active",
            "valid_until": real_vu,
        }

        forged_cases = [
            ("forged visibility", {**truth_dict, "visibility": "global"}, "primary_fact_visibility_mismatch"),
            ("forged applicable_channel", {**truth_dict, "applicable_channel": "telegram"}, "primary_fact_applicable_channel_mismatch"),
            ("forged slot_key", {**truth_dict, "slot_key": "contract.forged"}, "primary_fact_slot_key_mismatch"),
            ("forged origin_channel", {**truth_dict, "origin_channel": "telegram"}, "primary_fact_origin_channel_mismatch"),
            ("forged valid_until", {**truth_dict, "valid_until": "2027-01-15T00:00:00+00:00"}, "primary_fact_valid_until_mismatch"),
            ("forged valid_until None", {**truth_dict, "valid_until": None}, "primary_fact_valid_until_mismatch"),
            ("forged content", {**truth_dict, "content": "Forged text", "content_sha256": content_sha256("Forged text")}, "primary_fact_content_mismatch"),
            ("forged revision", {**truth_dict, "revision": 1}, "primary_fact_revision_mismatch"),
            ("forged hash", {**truth_dict, "content_sha256": "f" * 64}, "content_hash_mismatch"),
        ]
        for label, bad_fact, expected_reason in forged_cases:
            with self.subTest(label=label):
                rej = store.create_followup(
                    ctx=self.ctx_desk,
                    fact=bad_fact,
                    title=f"Reject {label}",
                    trigger_kind="waiting_external",
                    next_eval_at="2026-12-18T10:00:00+00:00",
                    delivery_channel="telegram",
                    now=self.now,
                )
                self.assertEqual(rej["status"], "rejected", (label, rej))
                self.assertEqual(rej["reason"], expected_reason, (label, rej))

        # Desktop-only fact cannot be bound for Telegram delivery even if caller lies applicable_channel=None
        _insert_astakos_fact(
            self.astakos_db,
            fact_id="f_desk_secret",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="user_private",
            applicable_channel="desktop",
            origin_channel="desktop",
            slot_key="desk.only.secret",
            content="Desktop only credential-free note",
            revision=1,
        )
        for caller_ctx in (self.ctx_desk, self.ctx_tg):
            rej_ch = store.create_followup(
                ctx=caller_ctx,
                fact={
                    "id": "f_desk_secret",
                    "profile_id": self.profile_id,
                    "owner_user_id": "owner_1",
                    "visibility": "user_private",
                    "applicable_channel": None,  # caller spoofs channel-neutral
                    "content": "Desktop only credential-free note",
                    "revision": 1,
                },
                title="Desktop fact via Telegram blocked",
                trigger_kind="waiting_external",
                next_eval_at="2026-12-18T10:00:00+00:00",
                delivery_channel="telegram",
                now=self.now,
            )
            self.assertEqual(rej_ch["status"], "rejected")
            self.assertEqual(rej_ch["reason"], "primary_fact_unauthorized")

    def test_create_followup_rejects_missing_forgotten_superseded_archived_expired_purged_and_persists_db_truth(self) -> None:
        store, _ = self._open_store_with_verifier()

        _insert_astakos_fact(
            self.astakos_db,
            fact_id="f_forgotten",
            profile_id=self.profile_id,
            status="forgotten",
            content="Forgotten note",
        )
        _insert_astakos_fact(
            self.astakos_db,
            fact_id="f_superseded",
            profile_id=self.profile_id,
            status="superseded",
            content="Old version note",
        )
        _insert_astakos_fact(
            self.astakos_db,
            fact_id="f_archived",
            profile_id=self.profile_id,
            status="archived",
            content="Archived note",
        )
        _insert_astakos_fact(
            self.astakos_db,
            fact_id="f_expired_vu",
            profile_id=self.profile_id,
            status="active",
            valid_until=(self.now - timedelta(minutes=1)).isoformat(),
            content="Already expired valid_until",
        )
        # Purged fact: exists only in curator_log, absent from facts table
        conn = sqlite3.connect(str(self.astakos_db))
        try:
            conn.execute(
                "INSERT INTO curator_log (ts, profile_id, action, target_id, slot_key) VALUES (?, ?, 'PURGE_FORGOTTEN', 'f_purged', 'slot.purged')",
                (self.now.isoformat(), self.profile_id),
            )
            conn.commit()
        finally:
            conn.close()

        for bad_id in ("f_missing", "f_forgotten", "f_superseded", "f_archived", "f_expired_vu", "f_purged"):
            with self.subTest(bad_id=bad_id):
                rej = store.create_followup(
                    ctx=self.ctx_tg,
                    fact_id=bad_id,
                    title=f"Reject {bad_id}",
                    trigger_kind="waiting_external",
                    next_eval_at="2026-12-18T10:00:00+00:00",
                    delivery_channel="telegram",
                    now=self.now,
                )
                self.assertEqual(rej["status"], "rejected")
                self.assertEqual(rej["reason"], "primary_fact_unauthorized")

        # Authoritative DB metadata copied faithfully even when caller supplies ONLY fact_id & passes different source_channel
        db_content = "Authoritative DB fact text in Astakos"
        db_vu = "2026-12-28T15:30:00+00:00"
        _insert_astakos_fact(
            self.astakos_db,
            fact_id="f_truth_only",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="user_private",
            applicable_channel="desktop",
            origin_channel="desktop",
            slot_key="truth.slot.key",
            content=db_content,
            revision=4,
            valid_until=db_vu,
        )
        created = store.create_followup(
            ctx=self.ctx_desk,
            fact_id="f_truth_only",
            title="Authoritative binding from DB",
            trigger_kind="scheduled_recheck",
            next_eval_at="2026-12-18T10:00:00+00:00",
            delivery_channel="desktop",
            source_channel="telegram",  # should NOT override followups.origin_channel from Astakos DB
            now=self.now,
        )
        self.assertEqual(created["status"], "created", created)
        stored = store.get_followup(created["id"], ctx=self.ctx_desk)
        self.assertIsNotNone(stored)
        self.assertEqual(stored["root_fact_id"], "f_truth_only")
        self.assertEqual(stored["bound_fact_id"], "f_truth_only")
        self.assertEqual(stored["bound_revision"], 4)
        self.assertEqual(stored["bound_content_sha256"], content_sha256(db_content))
        self.assertEqual(stored["bound_slot_key"], "truth.slot.key")
        self.assertEqual(stored["visibility"], "user_private")
        self.assertEqual(stored["applicable_channel"], "desktop")
        self.assertEqual(stored["origin_channel"], "desktop")
        self.assertEqual(stored["bound_valid_until_utc"], db_vu)


if __name__ == "__main__":
    unittest.main()
