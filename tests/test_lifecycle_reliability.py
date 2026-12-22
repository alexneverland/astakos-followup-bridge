"""Follow-up lifecycle reliability regressions (expiry, inactivity cleanup, rechecks, protection)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from astakos_followup_bridge import (
    ASTAKOS_SUPPORTED_SCHEMA_VERSION,
    AstakosReadOnlyClient,
    BridgeAccessContext,
    BridgeStore,
    LifecycleCleanupPolicy,
    Reconciler,
    SendGate,
    SendGatePolicy,
    canonical_profile_id,
)
from astakos_followup_bridge.authz_bridge import CandidateReadScope
from astakos_followup_bridge.bridge_store import utc_now
from astakos_followup_bridge.candidates import AutomaticPolicy, CandidateProcessor, LEVELS
from astakos_followup_bridge.companion import Companion, SetupNeeded
from astakos_followup_bridge.structured_rules import canonical_structured_sha256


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


def _insert_fact(
    db_path: Path,
    *,
    fact_id: str,
    profile_id: str,
    owner_user_id: str = "owner_1",
    visibility: str = "user_private",
    applicable_channel: str | None = None,
    origin_channel: str = "telegram",
    slot_key: str = "tournament.dinos_kouis",
    entity: str = "Alexandros",
    attribute: str = "tournament",
    content: str = "Synthetic tournament attendance on 2026-12-19",
    structured_value: dict | None = None,
    status: str = "active",
    revision: int = 1,
    superseded_by: str | None = None,
    superseded_by_ids: list[str] | None = None,
    valid_from: str = "2026-12-15T10:00:00+00:00",
    valid_until: str | None = None,
    observed_at: str = "2026-12-15T10:00:00+00:00",
    created_at: str = "2026-12-15T10:00:00+00:00",
    updated_at: str | None = None,
    log_action: str | None = None,
) -> None:
    sv_json = json.dumps(structured_value or {}, ensure_ascii=False)
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            INSERT OR REPLACE INTO facts (
                id, profile_id, owner_user_id, visibility, scope, session_id,
                applicable_channel, origin_channel, memory_type, slot_key,
                entity, attribute, structured_value_json,
                content, content_folded, status, superseded_by, superseded_by_ids_json,
                merged_from_json, revision, observed_at, valid_from, valid_until,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'global', '', ?, ?, 'fact', ?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?, ?, ?)
            """,
            (
                fact_id,
                profile_id,
                owner_user_id,
                visibility,
                applicable_channel,
                origin_channel,
                slot_key,
                entity,
                attribute,
                sv_json,
                content,
                content.lower(),
                status,
                superseded_by,
                json.dumps(superseded_by_ids or []),
                revision,
                observed_at,
                valid_from,
                valid_until,
                created_at,
                updated_at or created_at,
            ),
        )
        if log_action:
            conn.execute(
                "INSERT INTO curator_log (ts, profile_id, session_id, action, target_id, slot_key, reason, source) "
                "VALUES (?, ?, '', ?, ?, ?, '', 'curator')",
                (updated_at or created_at, profile_id, log_action, fact_id, slot_key),
            )
            conn.execute(
                "UPDATE schema_meta SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT) WHERE key = 'mutation_seq'"
            )
        conn.commit()
    finally:
        conn.close()


class _MiniMemoryAdapter:
    """Minimal AstakosReadOnlyClient + candidate_changes/get_candidate_fact adapter for synthetic tests."""

    def __init__(self, db_path: Path, client: AstakosReadOnlyClient) -> None:
        self.db_path = db_path
        self.client = client

    def __getattr__(self, name: str):
        return getattr(self.client, name)

    def _row_to_cand(self, row: sqlite3.Row) -> dict:
        sv = json.loads(row["structured_value_json"] or "{}")
        children = json.loads(row["superseded_by_ids_json"] or "[]")
        if not children and row["superseded_by"]:
            children = [row["superseded_by"]]
        parents = []
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            for pr in conn.execute("SELECT id, superseded_by, superseded_by_ids_json FROM facts").fetchall():
                pcs = json.loads(pr["superseded_by_ids_json"] or "[]")
                if not pcs and pr["superseded_by"]:
                    pcs = [pr["superseded_by"]]
                if row["id"] in pcs:
                    parents.append(pr["id"])
        finally:
            conn.close()
        return {
            "id": row["id"],
            "profile_id": row["profile_id"],
            "owner_user_id": row["owner_user_id"],
            "visibility": row["visibility"],
            "scope": row["scope"],
            "applicable_channel": row["applicable_channel"],
            "origin_channel": row["origin_channel"],
            "memory_type": row["memory_type"],
            "relation_type": row["relation_type"],
            "slot_key": row["slot_key"],
            "entity": row["entity"],
            "attribute": row["attribute"],
            "content": row["content"],
            "status": row["status"],
            "revision": int(row["revision"]),
            "verification_state": row["verification_state"],
            "observed_at": row["observed_at"],
            "created_at": row["created_at"],
            "valid_from": row["valid_from"],
            "valid_until": row["valid_until"],
            "structured": sv,
            "structured_sha256": canonical_structured_sha256(sv),
            "markers": json.loads(row["state_markers_json"] or "[]"),
            "parents": sorted(parents),
            "children": children,
            "source_veto": False,
        }

    def candidate_changes(self, scope: CandidateReadScope, cursor: int, limit: int = 50):
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            seq = int(conn.execute("SELECT value FROM schema_meta WHERE key='mutation_seq'").fetchone()["value"])
            max_id_row = conn.execute("SELECT MAX(id) AS mx FROM curator_log").fetchone()
            head_id = int(max_id_row["mx"] or 0)
            head_anchor = ""
            if head_id > 0:
                hr = conn.execute("SELECT ts FROM curator_log WHERE id = ?", (head_id,)).fetchone()
                head_anchor = hr["ts"] if hr else ""
            anchor = ""
            if cursor > 0:
                ar = conn.execute("SELECT ts FROM curator_log WHERE id = ?", (cursor,)).fetchone()
                anchor = ar["ts"] if ar else ""
            rows = conn.execute(
                "SELECT id, action, target_id, ts FROM curator_log WHERE id > ? ORDER BY id LIMIT ?",
                (cursor, limit),
            ).fetchall()
            page = [(int(r["id"]), r["action"], r["target_id"] or "", r["ts"]) for r in rows]
            return (head_id, seq, head_anchor), anchor, page
        finally:
            conn.close()

    def get_candidate_fact(self, scope: CandidateReadScope, fact_id: str, *, allow_unscoped_lineage: bool = False):
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        try:
            row = conn.execute("SELECT * FROM facts WHERE id = ?", (fact_id,)).fetchone()
            if row is None or row["owner_user_id"] != scope.ctx.owner_user_id:
                return None
            app_ch = row["applicable_channel"]
            if app_ch is None and not (scope.include_unscoped or allow_unscoped_lineage):
                return None
            if app_ch is not None and app_ch != scope.ctx.verified_channel:
                return None
            return self._row_to_cand(row)
        finally:
            conn.close()


class TestLifecycleReliability(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name)
        (self.home / "astakos_memory").mkdir(parents=True)
        self.profile_id = canonical_profile_id(self.home)
        self.mem_db = self.home / "astakos_memory" / "astakos_memory.db"
        self.bridge_db = self.home / "bridge.db"
        _create_astakos_db(self.mem_db)
        (self.home / "astakos_memory" / "owner-links.json").write_text(
            json.dumps({"telegram": {"555000111": "owner_1"}}), encoding="utf-8"
        )
        self.astakos = AstakosReadOnlyClient(self.mem_db)
        self.store = BridgeStore(self.bridge_db, astakos_client=self.astakos)
        self.ctx = BridgeAccessContext(
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            origin_channel="telegram",
            verified_channel="telegram",
        )
        self.reconciler = Reconciler(self.store, self.astakos)
        self.gate = SendGate(self.store, policy=SendGatePolicy(timezone="Europe/Athens"))

    def tearDown(self) -> None:
        self.store.close()
        self.astakos.close()
        self._tmp.cleanup()

    def _create_base(
        self,
        fact_id: str,
        *,
        category: str,
        created_at: datetime,
        next_eval_at: datetime,
        deadline: str | None = None,
        event_policy_expiry: str | None = None,
        max_sends: int = 1,
        dependency_followup_id: str | None = None,
        initial_status: str = "active",
        extra_condition: dict | None = None,
        slot_key: str | None = None,
        sv: dict | None = None,
    ) -> str:
        _insert_fact(
            self.mem_db,
            fact_id=fact_id,
            profile_id=self.profile_id,
            slot_key=slot_key or f"slot.{fact_id}",
            structured_value=sv or {"followup_v1": {"category": category, "status": "scheduled"}},
            content=f"Synthetic {category} fact {fact_id}",
            valid_from=utc_now(created_at),
            created_at=utc_now(created_at),
        )
        cond = {"category": category}
        if event_policy_expiry:
            cond["event_policy_expiry"] = event_policy_expiry
        if extra_condition:
            cond.update(extra_condition)
        res = self.store.create_followup(
            ctx=self.ctx,
            fact_id=fact_id,
            title=f"Follow-up {fact_id}",
            trigger_kind="scheduled_recheck",
            next_eval_at=utc_now(next_eval_at),
            deadline=deadline,
            delivery_channel="telegram",
            timezone_name="Europe/Athens",
            condition=cond,
            max_sends=max_sends,
            dependency_followup_id=dependency_followup_id,
            initial_status=initial_status,
            actor="m5_policy",
            astakos_client=self.astakos,
            now=created_at,
        )
        self.assertEqual(res["status"], "created", res)
        return res["id"]

    def _record_sent(
        self, fid: str, fact_id: str, sent_at: datetime,
        *, rev: int = 1, msg_id: str = "tg-msg-101", target_recipient: str = "telegram:555000111",
    ) -> str:
        att_id = f"att-{fid}-{rev}"
        with self.store._lock:
            self.store._conn.execute(
                """INSERT INTO delivery_attempts (
                       attempt_id, followup_id, idempotency_key, bound_fact_id, bound_revision,
                       target_channel, target_recipient, status, message_id, created_at_utc, finished_at_utc
                   ) VALUES (?, ?, ?, ?, ?, 'telegram', ?, 'sent', ?, ?, ?)""",
                (att_id, fid, f"idem-{att_id}", fact_id, rev, target_recipient, msg_id, utc_now(sent_at), utc_now(sent_at)),
            )
            self.store._conn.execute(
                """UPDATE followups
                   SET sends_count = sends_count + 1, last_sent_at_utc = ?, last_sent_fact_id = ?,
                       last_sent_revision = ?, last_sent_msg_id = ?, updated_at_utc = ?
                   WHERE id = ?""",
                (utc_now(sent_at), fact_id, rev, msg_id, utc_now(sent_at), fid),
            )
            self.store._conn.commit()
        return att_id

    def test_event_policy_expiry_persists_without_memory_mutation_after_delivery(self) -> None:
        t0 = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
        t_sent = datetime(2026, 12, 18, 18, 5, tzinfo=timezone.utc)
        t_after = datetime(2026, 12, 19, 8, 0, tzinfo=timezone.utc)
        t_dec22 = datetime(2026, 12, 22, 10, 0, tzinfo=timezone.utc)
        fid = self._create_base(
            "f_tourney_19",
            category="appointment",
            created_at=t0,
            next_eval_at=datetime(2026, 12, 18, 18, 0, tzinfo=timezone.utc),
            event_policy_expiry="2026-12-19T07:30:00+00:00",
            max_sends=1,
            sv={
                "followup_v1": {
                    "category": "appointment",
                    "status": "scheduled",
                    "responsibility": "owner",
                    "episode_key": "dinos_kouis_2026_12_19",
                    "start_at": "2026-12-19",
                    "notification_title": "Tournament at Dinos Kouis",
                }
            },
        )
        self._record_sent(fid, "f_tourney_19", t_sent)
        self.reconciler.reconcile(ctx=self.ctx, now=datetime(2026, 12, 18, 18, 10, tzinfo=timezone.utc))
        row_before = self.store.get_followup(fid, ctx=self.ctx)
        self.assertEqual(row_before["status"], "active")
        self.assertIsNone(row_before["deadline_utc"])

        gate_dec = self.gate.evaluate_followup(row_before, ctx=self.ctx, now=t_after)
        self.assertEqual(gate_dec.decision, "expired")
        self.assertEqual(gate_dec.reason, "event_policy_boundary_passed")

        report = self.reconciler.reconcile(ctx=self.ctx, now=t_after)
        self.assertEqual(report.curator_entries_scanned, 0)
        self.assertEqual(report.errors, [])
        row_after = self.store.get_followup(fid, ctx=self.ctx)
        self.assertEqual(row_after["status"], "expired")
        self.assertEqual(row_after["close_reason"], "event_policy_boundary_passed")
        self.assertEqual(row_after["sends_count"], 1)
        self.assertEqual(row_after["last_sent_msg_id"], "tg-msg-101")
        ev_types = [e["event_type"] for e in self.store.get_events(fid, ctx=self.ctx)]
        self.assertIn("EVENT_POLICY_EXPIRED", ev_types)

        mem_fact = self.astakos.get_authorized_fact("f_tourney_19", self.ctx, delivery_channel="telegram", now=t_dec22)
        self.assertIsNotNone(mem_fact)
        self.assertEqual(mem_fact["status"], "active")

        report2 = self.reconciler.reconcile(ctx=self.ctx, now=t_dec22)
        self.assertEqual(report2.actions, [])
        self.assertEqual(report2.errors, [])

    def test_event_policy_expiry_persists_without_delivery_too(self) -> None:
        t0 = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
        fid = self._create_base(
            "f_unsent_exp",
            category="appointment",
            created_at=t0,
            next_eval_at=datetime(2026, 12, 18, 18, 0, tzinfo=timezone.utc),
            event_policy_expiry="2026-12-19T07:30:00+00:00",
        )
        self.reconciler.reconcile(ctx=self.ctx, now=datetime(2026, 12, 19, 7, 30, tzinfo=timezone.utc))
        row = self.store.get_followup(fid, ctx=self.ctx)
        self.assertEqual(row["status"], "expired")
        self.assertEqual(row["sends_count"], 0)
        self.assertEqual(row["close_reason"], "event_policy_boundary_passed")

    def test_inactivity_cleanup_temporary_7d_and_commitment_30d(self) -> None:
        t0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
        t_eval = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
        tmp_id = self._create_base("f_reply", category="reply", created_at=t0, next_eval_at=t_eval)
        cmt_id = self._create_base("f_commit", category="commitment", created_at=t0, next_eval_at=t_eval)
        fut_id = self._create_base(
            "f_future_eval", category="reply", created_at=t0, next_eval_at=t0 + timedelta(days=45)
        )

        # At day 6: both temporary and commitment stay active
        self.reconciler.reconcile(ctx=self.ctx, now=t_eval + timedelta(days=6))
        self.assertEqual(self.store.get_followup(tmp_id, ctx=self.ctx)["status"], "active")
        self.assertEqual(self.store.get_followup(cmt_id, ctx=self.ctx)["status"], "active")
        self.assertEqual(self.store.get_followup(fut_id, ctx=self.ctx)["status"], "active")

        # At day 8: temporary expires (NOT completed), commitment and future-eval stay active
        self.reconciler.reconcile(ctx=self.ctx, now=t_eval + timedelta(days=8))
        tmp_row = self.store.get_followup(tmp_id, ctx=self.ctx)
        self.assertEqual(tmp_row["status"], "expired")
        self.assertEqual(tmp_row["close_reason"], "stale_temporary_inactive")
        self.assertIn("STALE_INACTIVITY_EXPIRED", [e["event_type"] for e in self.store.get_events(tmp_id, ctx=self.ctx)])
        self.assertEqual(self.store.get_followup(cmt_id, ctx=self.ctx)["status"], "active")
        self.assertEqual(self.store.get_followup(fut_id, ctx=self.ctx)["status"], "active")

        # At day 15: commitment still active
        self.reconciler.reconcile(ctx=self.ctx, now=t_eval + timedelta(days=15))
        self.assertEqual(self.store.get_followup(cmt_id, ctx=self.ctx)["status"], "active")

        # At day 31: commitment expires (NOT completed), future-eval STILL active
        self.reconciler.reconcile(ctx=self.ctx, now=t_eval + timedelta(days=31))
        cmt_row = self.store.get_followup(cmt_id, ctx=self.ctx)
        self.assertEqual(cmt_row["status"], "expired")
        self.assertEqual(cmt_row["close_reason"], "stale_commitment_inactive")
        self.assertEqual(self.store.get_followup(fut_id, ctx=self.ctx)["status"], "active")

        # Underlying Memory facts remain untouched
        self.assertIsNotNone(self.astakos.get_authorized_fact("f_reply", self.ctx, delivery_channel="telegram", now=t_eval + timedelta(days=31)))
        self.assertIsNotNone(self.astakos.get_authorized_fact("f_commit", self.ctx, delivery_channel="telegram", now=t_eval + timedelta(days=31)))

    def test_inactivity_cleanup_policy_configuration_and_validation(self) -> None:
        t0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
        t_eval = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
        fid = self._create_base("f_cfg", category="reply", created_at=t0, next_eval_at=t_eval)
        disabled_rec = Reconciler(self.store, self.astakos, cleanup_policy=LifecycleCleanupPolicy(enabled=False))
        disabled_rec.reconcile(ctx=self.ctx, now=t_eval + timedelta(days=40))
        self.assertEqual(self.store.get_followup(fid, ctx=self.ctx)["status"], "active")

        short_rec = Reconciler(
            self.store, self.astakos, cleanup_policy=LifecycleCleanupPolicy(temporary_inactivity_days=3)
        )
        short_rec.reconcile(ctx=self.ctx, now=t_eval + timedelta(days=4))
        self.assertEqual(self.store.get_followup(fid, ctx=self.ctx)["status"], "expired")

        def bad_reader(key, default=None):
            base = {
                "owner_id": "owner_1",
                "channel": "telegram",
                "recipient": "555000111",
                "temporary_inactivity_days": 999,
            }
            return base.get(key, default)

        with self.assertRaises(SetupNeeded):
            Companion.load(self.home, bad_reader)

    def test_protected_states_never_prematurely_expired(self) -> None:
        t0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
        t_far = t0 + timedelta(days=60)

        # 1. uncertain_sent stays quarantined even past event_policy_expiry and 60d inactivity
        unc_id = self._create_base(
            "f_unc", category="appointment", created_at=t0, next_eval_at=t0 + timedelta(hours=1),
            event_policy_expiry=utc_now(t0 + timedelta(days=1)),
        )
        with self.store._lock:
            self.store._conn.execute("UPDATE followups SET status='uncertain_sent' WHERE id=?", (unc_id,))
            self.store._conn.commit()

        # 2. blocked on open dependency is not expired by inactivity
        dep_target_id = self._create_base(
            "f_dep_open", category="reply", created_at=t0, next_eval_at=t0 + timedelta(days=90),
        )
        blk_id = self._create_base(
            "f_blk", category="reply", created_at=t0, next_eval_at=t0 + timedelta(hours=1),
            dependency_followup_id=dep_target_id, initial_status="blocked",
        )

        # 3. active delivery lease defers event_policy_expiry safely
        lease_id = self._create_base(
            "f_leased", category="appointment", created_at=t0, next_eval_at=t0 + timedelta(hours=1),
            event_policy_expiry=utc_now(t0 + timedelta(days=1)),
        )
        with self.store._lock:
            self.store._conn.execute(
                "UPDATE followups SET lease_owner='w-active', lease_until_utc=? WHERE id=?",
                (utc_now(t_far + timedelta(minutes=5)), lease_id),
            )
            self.store._conn.commit()

        # 4. pending restore-divergence hold blocks expiry
        rest_id = self._create_base(
            "f_restore", category="appointment", created_at=t0, next_eval_at=t0 + timedelta(hours=1),
            event_policy_expiry=utc_now(t0 + timedelta(days=1)),
        )
        self.store.transition_status(
            rest_id, "needs_recheck", ctx=self.ctx, actor="reconciler",
            event_type="ASTAKOS_RESTORE_DETECTED", reason="astakos_backup_restore_divergence", now=t0 + timedelta(hours=2),
        )

        self.reconciler.reconcile(ctx=self.ctx, now=t_far)
        self.assertEqual(self.store.get_followup(unc_id, ctx=self.ctx)["status"], "uncertain_sent")
        self.assertEqual(self.store.get_followup(blk_id, ctx=self.ctx)["status"], "blocked")
        self.assertEqual(self.store.get_followup(lease_id, ctx=self.ctx)["status"], "active")
        self.assertEqual(self.store.get_followup(rest_id, ctx=self.ctx)["status"], "needs_recheck")

    def test_explicit_recheck_after_expired_preserves_history_and_blocks_non_rechecks(self) -> None:
        settings = {
            "owner_id": "owner_1",
            "channel": "telegram",
            "recipient": "555000111",
            "cron_enabled": True,
            "automatic_detection": True,
            "automatic_creation": True,
            "automatic_enrollment": True,
            "automatic_include_unscoped": True,
            "automatic_recheck_hours": {"reply": 48, "commitment": 24, "appointment": 24},
        }
        cfg = Companion.load(self.home, lambda k, d=None: settings.get(k, d))
        interactive_ctx = cfg.interactive_context(
            "telegram", "dm", "555000111", "agent:main:telegram:dm:555000111", "555000111"
        )
        adapter = _MiniMemoryAdapter(self.mem_db, self.astakos)
        now0 = datetime(2026, 12, 10, 9, 0, tzinfo=timezone.utc)
        proc = CandidateProcessor(cfg, interactive_ctx, self.store, adapter, clock=lambda: now0)
        proc.set_policy(LEVELS["enroll"])

        sv1 = {
            "followup_v1": {
                "category": "appointment",
                "status": "scheduled",
                "responsibility": "owner",
                "episode_key": "ep_recheck_exp",
                "start_at": "2026-12-11",
            }
        }
        _insert_fact(
            self.mem_db, fact_id="f_exp_1", profile_id=self.profile_id, slot_key="ep.recheck",
            structured_value=sv1, content="Appointment Dec 11", valid_from=utc_now(now0),
            observed_at=utc_now(now0), created_at=utc_now(now0), log_action="ADD",
        )
        proc.tick()
        fus = self.store.list_followups(ctx=self.ctx)
        self.assertEqual(len(fus), 1)
        old_fu_id = fus[0]["id"]
        self._record_sent(old_fu_id, "f_exp_1", now0 + timedelta(minutes=30), rev=1, msg_id="tg-prev-1")

        # Expire the follow-up on Dec 11 after event_policy_expiry
        t_exp = datetime(2026, 12, 11, 10, 0, tzinfo=timezone.utc)
        self.reconciler.reconcile(ctx=self.ctx, now=t_exp)
        old_row = self.store.get_followup(old_fu_id, ctx=self.ctx)
        self.assertEqual(old_row["status"], "expired")

        # Sweep updates candidate_cases decision from enrolled -> stale
        proc.clock = lambda: t_exp + timedelta(minutes=5)
        proc.tick()
        with self.store._lock:
            case_row = self.store._conn.execute("SELECT decision, reason FROM candidate_cases").fetchone()
        self.assertEqual(case_row["decision"], "stale")

        # True text-only update (same start_at anchor, no check_at) must NOT reopen expired item
        t_upd_no_check = datetime(2026, 12, 11, 11, 0, tzinfo=timezone.utc)
        sv_no_check = {
            "followup_v1": {
                "category": "appointment",
                "status": "scheduled",
                "responsibility": "owner",
                "episode_key": "ep_recheck_exp",
                "start_at": "2026-12-11",
            }
        }
        with closing(sqlite3.connect(str(self.mem_db))) as c:
            c.execute("UPDATE facts SET status='superseded', superseded_by='f_exp_2', superseded_by_ids_json='[\"f_exp_2\"]' WHERE id='f_exp_1'")
            c.commit()
        _insert_fact(
            self.mem_db, fact_id="f_exp_2", profile_id=self.profile_id, slot_key="ep.recheck",
            structured_value=sv_no_check, content="Appointment Dec 11 updated note", revision=2,
            valid_from=utc_now(t_upd_no_check), observed_at=utc_now(t_upd_no_check),
            created_at=utc_now(t_upd_no_check), log_action="UPDATE",
        )
        proc.clock = lambda: t_upd_no_check
        proc.tick()
        self.assertEqual(len(self.store.list_followups(ctx=self.ctx)), 1)
        with self.store._lock:
            case_after_text = self.store._conn.execute("SELECT decision, reason FROM candidate_cases").fetchone()
        self.assertEqual(case_after_text["decision"], "stale")
        self.assertEqual(case_after_text["reason"], "followup_expired")

        # Subsequent explicit owner check_at update naturally recreates a fresh bounded follow-up
        t_recheck = datetime(2026, 12, 12, 9, 0, tzinfo=timezone.utc)
        sv_explicit = {
            "followup_v1": {
                "category": "appointment",
                "status": "scheduled",
                "responsibility": "owner",
                "episode_key": "ep_recheck_exp",
                "start_at": "2026-12-15",
                "check_at": "2026-12-13T09:00:00+00:00",
            }
        }
        with closing(sqlite3.connect(str(self.mem_db))) as c:
            c.execute("UPDATE facts SET status='superseded', superseded_by='f_exp_3', superseded_by_ids_json='[\"f_exp_3\"]' WHERE id='f_exp_2'")
            c.commit()
        _insert_fact(
            self.mem_db, fact_id="f_exp_3", profile_id=self.profile_id, slot_key="ep.recheck",
            structured_value=sv_explicit, content="Owner explicitly asked to recheck on Dec 13", revision=3,
            valid_from=utc_now(t_recheck), observed_at=utc_now(t_recheck),
            created_at=utc_now(t_recheck), log_action="UPDATE",
        )
        proc.clock = lambda: t_recheck
        proc.tick()

        all_fus = self.store.list_followups(ctx=self.ctx)
        self.assertEqual(len(all_fus), 2)
        by_id = {f["id"]: f for f in all_fus}
        self.assertEqual(by_id[old_fu_id]["status"], "expired")
        self.assertEqual(by_id[old_fu_id]["sends_count"], 1)
        self.assertEqual(by_id[old_fu_id]["last_sent_msg_id"], "tg-prev-1")

        new_fu = [f for f in all_fus if f["id"] != old_fu_id][0]
        self.assertEqual(new_fu["status"], "active")
        self.assertEqual(new_fu["max_sends"], 1)
        self.assertEqual(new_fu["sends_count"], 0)
        self.assertEqual(new_fu["bound_fact_id"], "f_exp_3")
        self.assertEqual(new_fu["condition"]["predecessor_followup_id"], old_fu_id)
        self.assertEqual(new_fu["condition"]["prior_lifetime_sends"], 1)

        # Owner-cancelled follow-up MUST NOT be reopened even with explicit check_at
        self.store.transition_status(new_fu["id"], "cancelled", ctx=self.ctx, actor="owner", now=t_recheck)
        t_after_cancel = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)
        sv_after_cancel = {
            "followup_v1": {
                "category": "appointment",
                "status": "scheduled",
                "responsibility": "owner",
                "episode_key": "ep_recheck_exp",
                "start_at": "2026-12-15",
                "check_at": "2026-12-14T09:00:00+00:00",
            }
        }
        with closing(sqlite3.connect(str(self.mem_db))) as c:
            c.execute("UPDATE facts SET status='superseded', superseded_by='f_exp_4', superseded_by_ids_json='[\"f_exp_4\"]' WHERE id='f_exp_3'")
            c.commit()
        _insert_fact(
            self.mem_db, fact_id="f_exp_4", profile_id=self.profile_id, slot_key="ep.recheck",
            structured_value=sv_after_cancel, content="Retry after owner cancel", revision=4,
            valid_from=utc_now(t_after_cancel), observed_at=utc_now(t_after_cancel),
            created_at=utc_now(t_after_cancel), log_action="UPDATE",
        )
        proc.clock = lambda: t_after_cancel
        proc.tick()
        self.assertEqual(len(self.store.list_followups(ctx=self.ctx)), 2)

    def test_explicit_recheck_after_expired_blocked_at_lifetime_ceiling(self) -> None:
        settings = {
            "owner_id": "owner_1",
            "channel": "telegram",
            "recipient": "555000111",
            "cron_enabled": True,
            "automatic_detection": True,
            "automatic_creation": True,
            "automatic_enrollment": True,
            "automatic_include_unscoped": True,
            "automatic_recheck_hours": {"appointment": 24},
        }
        cfg = Companion.load(self.home, lambda k, d=None: settings.get(k, d))
        interactive_ctx = cfg.interactive_context(
            "telegram", "dm", "555000111", "agent:main:telegram:dm:555000111", "555000111"
        )
        adapter = _MiniMemoryAdapter(self.mem_db, self.astakos)
        now0 = datetime(2026, 12, 10, 9, 0, tzinfo=timezone.utc)
        proc = CandidateProcessor(cfg, interactive_ctx, self.store, adapter, clock=lambda: now0)
        proc.set_policy(LEVELS["enroll"])

        sv1 = {
            "followup_v1": {
                "category": "appointment",
                "status": "scheduled",
                "responsibility": "owner",
                "episode_key": "ep_ceiling",
                "start_at": "2026-12-11",
            }
        }
        _insert_fact(
            self.mem_db, fact_id="f_ceil_1", profile_id=self.profile_id, slot_key="ep.ceiling",
            structured_value=sv1, content="Appointment Dec 11", valid_from=utc_now(now0),
            observed_at=utc_now(now0), created_at=utc_now(now0), log_action="ADD",
        )
        proc.tick()
        old_fu = self.store.list_followups(ctx=self.ctx)[0]
        self._record_sent(old_fu["id"], "f_ceil_1", now0 + timedelta(minutes=30), rev=1, msg_id="tg-ceil-1")
        with self.store._lock:
            self.store._conn.execute("UPDATE followups SET sends_count = 10, max_sends = 10 WHERE id = ?", (old_fu["id"],))
            self.store._conn.commit()

        t_exp = datetime(2026, 12, 11, 10, 0, tzinfo=timezone.utc)
        self.reconciler.reconcile(ctx=self.ctx, now=t_exp)
        proc.clock = lambda: t_exp + timedelta(minutes=5)
        proc.tick()

        t_recheck = datetime(2026, 12, 12, 9, 0, tzinfo=timezone.utc)
        sv_explicit = {
            "followup_v1": {
                "category": "appointment",
                "status": "scheduled",
                "responsibility": "owner",
                "episode_key": "ep_ceiling",
                "start_at": "2026-12-15",
                "check_at": "2026-12-13T09:00:00+00:00",
            }
        }
        with closing(sqlite3.connect(str(self.mem_db))) as c:
            c.execute("UPDATE facts SET status='superseded', superseded_by='f_ceil_2', superseded_by_ids_json='[\"f_ceil_2\"]' WHERE id='f_ceil_1'")
            c.commit()
        _insert_fact(
            self.mem_db, fact_id="f_ceil_2", profile_id=self.profile_id, slot_key="ep.ceiling",
            structured_value=sv_explicit, content="Explicit recheck at ceiling", revision=2,
            valid_from=utc_now(t_recheck), observed_at=utc_now(t_recheck),
            created_at=utc_now(t_recheck), log_action="UPDATE",
        )
        proc.clock = lambda: t_recheck
        proc.tick()

        self.assertEqual(len(self.store.list_followups(ctx=self.ctx)), 1)
        with self.store._lock:
            case_row = self.store._conn.execute("SELECT decision, reason FROM candidate_cases").fetchone()
        self.assertEqual(case_row["decision"], "suppressed", dict(case_row))
        self.assertEqual(case_row["reason"], "lifetime_send_limit_reached", dict(case_row))

    def test_finding1_cumulative_lifetime_ceiling_across_generations_and_active_rearm(self) -> None:
        """Gen1 sends 7 and expires; Gen2 sends 1 (total 8) and rearms; total must never exceed 10."""
        settings = {
            "owner_id": "owner_1",
            "channel": "telegram",
            "recipient": "555000111",
            "cron_enabled": True,
            "automatic_detection": True,
            "automatic_creation": True,
            "automatic_enrollment": True,
            "automatic_include_unscoped": True,
            "automatic_recheck_hours": {"appointment": 24},
        }
        cfg = Companion.load(self.home, lambda k, d=None: settings.get(k, d))
        interactive_ctx = cfg.interactive_context(
            "telegram", "dm", "555000111", "agent:main:telegram:dm:555000111", "555000111"
        )
        adapter = _MiniMemoryAdapter(self.mem_db, self.astakos)
        now0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
        proc = CandidateProcessor(cfg, interactive_ctx, self.store, adapter, clock=lambda: now0)
        proc.set_policy(LEVELS["enroll"])

        sv1 = {
            "followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_gen_cap", "start_at": "2026-12-02",
            }
        }
        _insert_fact(
            self.mem_db, fact_id="f_gc_1", profile_id=self.profile_id, slot_key="ep.gencap",
            structured_value=sv1, content="Appt gen1", valid_from=utc_now(now0),
            observed_at=utc_now(now0), created_at=utc_now(now0), log_action="ADD",
        )
        proc.tick()
        gen1 = self.store.list_followups(ctx=self.ctx)[0]
        self._record_sent(gen1["id"], "f_gc_1", now0 + timedelta(minutes=10), rev=1, msg_id="tg-gc-1")
        with self.store._lock:
            self.store._conn.execute(
                "UPDATE followups SET sends_count = 9, max_sends = 9 WHERE id = ?", (gen1["id"],)
            )
            self.store._conn.commit()

        # Expire Gen1 after event_policy_expiry
        t_exp = datetime(2026, 12, 2, 10, 0, tzinfo=timezone.utc)
        self.reconciler.reconcile(ctx=self.ctx, now=t_exp)
        self.assertEqual(self.store.get_followup(gen1["id"], ctx=self.ctx)["status"], "expired")

        # Create Gen2 via explicit owner recheck (cumulative 9 + 1 = 10 allowed)
        t_g2 = datetime(2026, 12, 2, 11, 0, tzinfo=timezone.utc)
        with closing(sqlite3.connect(str(self.mem_db))) as c:
            c.execute("UPDATE facts SET status='superseded', superseded_by='f_gc_2', superseded_by_ids_json='[\"f_gc_2\"]' WHERE id='f_gc_1'")
            c.commit()
        _insert_fact(
            self.mem_db, fact_id="f_gc_2", profile_id=self.profile_id, slot_key="ep.gencap",
            structured_value={"followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_gen_cap", "start_at": "2026-12-10", "check_at": "2026-12-03T09:00:00+00:00",
            }},
            content="Appt gen2 recheck", revision=2, valid_from=utc_now(t_g2),
            observed_at=utc_now(t_g2), created_at=utc_now(t_g2), log_action="UPDATE",
        )
        proc.clock = lambda: t_g2
        proc.tick()
        all_fus = self.store.list_followups(ctx=self.ctx)
        self.assertEqual(len(all_fus), 2)
        gen2 = [f for f in all_fus if f["id"] != gen1["id"]][0]
        self.assertEqual(gen2["max_sends"], 1)

        # Gen2 delivers its 1 send -> cumulative across generations is now 9 + 1 = 10
        t_g2_sent = datetime(2026, 12, 3, 9, 5, tzinfo=timezone.utc)
        self._record_sent(gen2["id"], "f_gc_2", t_g2_sent, rev=2, msg_id="tg-gc-2")

        # Attempt active rearm on Gen2 -> MUST be rejected (cumulative sends == 10)!
        t_rearm = datetime(2026, 12, 3, 10, 0, tzinfo=timezone.utc)
        with closing(sqlite3.connect(str(self.mem_db))) as c:
            c.execute("UPDATE facts SET status='superseded', superseded_by='f_gc_3', superseded_by_ids_json='[\"f_gc_3\"]' WHERE id='f_gc_2'")
            c.commit()
        _insert_fact(
            self.mem_db, fact_id="f_gc_3", profile_id=self.profile_id, slot_key="ep.gencap",
            structured_value={"followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_gen_cap", "start_at": "2026-12-10", "check_at": "2026-12-04T09:00:00+00:00",
            }},
            content="Appt gen2 illegal 11th send", revision=3, valid_from=utc_now(t_rearm),
            observed_at=utc_now(t_rearm), created_at=utc_now(t_rearm), log_action="UPDATE",
        )
        proc.clock = lambda: t_rearm
        proc.tick()
        gen2_after = self.store.get_followup(gen2["id"], ctx=self.ctx)
        self.assertEqual(gen2_after["max_sends"], 1, "active rearm exceeded cumulative lifetime ceiling of 10")

        # Direct BridgeStore.create_followup with predecessor link when cumulative == 10 MUST also reject atomically
        _insert_fact(
            self.mem_db, fact_id="f_gc_4", profile_id=self.profile_id, slot_key="ep.gencap.direct",
            structured_value={"followup_v1": {"category": "appointment", "status": "scheduled"}},
            content="Direct successor attempt", revision=4, valid_from=utc_now(t_rearm),
            observed_at=utc_now(t_rearm), created_at=utc_now(t_rearm),
        )
        direct_res = self.store.create_followup(
            ctx=self.ctx,
            fact_id="f_gc_4",
            title="Illegal direct successor",
            trigger_kind="scheduled_recheck",
            next_eval_at=utc_now(t_rearm + timedelta(hours=2)),
            delivery_channel="telegram",
            timezone_name="Europe/Athens",
            condition={"category": "appointment", "predecessor_followup_id": gen2["id"]},
            max_sends=1,
            actor="m5_policy",
            astakos_client=self.astakos,
            now=t_rearm,
        )
        self.assertEqual(direct_res["status"], "rejected", direct_res)
        self.assertEqual(direct_res["reason"], "lifetime_send_limit_reached", direct_res)

    def test_finding2_concurrent_expiry_reschedule_revalidates_and_retries(self) -> None:
        """If Memory supersedes f1 -> f2 right before automatic expiry commits, Reconciler must retry and NOT expire."""
        t0 = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
        t_after = datetime(2026, 12, 19, 8, 0, tzinfo=timezone.utc)
        sv1 = {
            "followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_race", "start_at": "2026-12-19",
            }
        }
        _insert_fact(
            self.mem_db, fact_id="f_race_1", profile_id=self.profile_id, slot_key="ep.race",
            structured_value=sv1, content="Appt Dec 19", valid_from=utc_now(t0),
            observed_at=utc_now(t0), created_at=utc_now(t0),
        )
        created = self.store.create_followup(
            ctx=self.ctx, fact_id="f_race_1", title="Race appt",
            trigger_kind="scheduled_recheck", next_eval_at="2026-12-18T18:00:00+00:00",
            delivery_channel="telegram", timezone_name="Europe/Athens",
            condition={
                "category": "appointment",
                "event_policy_expiry": "2026-12-19T07:30:00+00:00",
                "binding": {
                    "field_path": "followup_v1.start_at",
                    "rule": "reschedule_event",
                    "value_type": "date",
                    "timezone": "Europe/Athens",
                    "reminder_offset_minutes": -180,
                },
            },
            max_sends=1, initial_status="active", actor="m5_policy",
            astakos_client=self.astakos, now=t0,
        )
        fid = created["id"]

        # Inject a concurrent Memory reschedule right before transition_status writes expiry
        orig_transition = self.store.transition_status
        injected = {"done": False}

        def racing_transition(*args, **kwargs):
            if not injected["done"] and kwargs.get("event_type") == "EVENT_POLICY_EXPIRED":
                injected["done"] = True
                sv2 = {
                    "followup_v1": {
                        "category": "appointment", "status": "scheduled", "responsibility": "owner",
                        "episode_key": "ep_race", "start_at": "2026-12-25",
                    }
                }
                with closing(sqlite3.connect(str(self.mem_db))) as c:
                    c.execute(
                        "UPDATE facts SET status='superseded', superseded_by='f_race_2', "
                        "superseded_by_ids_json='[\"f_race_2\"]' WHERE id='f_race_1'"
                    )
                    c.commit()
                _insert_fact(
                    self.mem_db, fact_id="f_race_2", profile_id=self.profile_id, slot_key="ep.race",
                    structured_value=sv2, content="Appt moved to Dec 25", revision=2,
                    valid_from=utc_now(t_after), observed_at=utc_now(t_after),
                    created_at=utc_now(t_after), log_action="UPDATE",
                )
            return orig_transition(*args, **kwargs)

        self.store.transition_status = racing_transition  # type: ignore[method-assign]
        try:
            report = self.reconciler.reconcile(ctx=self.ctx, now=t_after)
        finally:
            self.store.transition_status = orig_transition  # type: ignore[method-assign]

        self.assertTrue(injected["done"])
        self.assertEqual(report.errors, [])
        row = self.store.get_followup(fid, ctx=self.ctx)
        self.assertNotEqual(row["status"], "expired", "stale expiry overwrote concurrent reschedule")
        self.assertEqual(row["bound_fact_id"], "f_race_2")

    def test_finding2_post_expiry_future_reschedule_creates_bounded_successor(self) -> None:
        """After automatic event_policy expiry, a confirmed future start_at reschedule creates a fresh successor."""
        settings = {
            "owner_id": "owner_1", "channel": "telegram", "recipient": "555000111", "cron_enabled": True,
            "automatic_detection": True, "automatic_creation": True, "automatic_enrollment": True,
            "automatic_include_unscoped": True, "automatic_recheck_hours": {"appointment": 24},
        }
        cfg = Companion.load(self.home, lambda k, d=None: settings.get(k, d))
        interactive_ctx = cfg.interactive_context(
            "telegram", "dm", "555000111", "agent:main:telegram:dm:555000111", "555000111"
        )
        adapter = _MiniMemoryAdapter(self.mem_db, self.astakos)
        now0 = datetime(2026, 12, 10, 9, 0, tzinfo=timezone.utc)
        proc = CandidateProcessor(cfg, interactive_ctx, self.store, adapter, clock=lambda: now0)
        proc.set_policy(LEVELS["enroll"])

        _insert_fact(
            self.mem_db, fact_id="f_pe_1", profile_id=self.profile_id, slot_key="ep.postexp",
            structured_value={"followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_post_exp", "start_at": "2026-12-11",
            }},
            content="Appt Dec 11", valid_from=utc_now(now0),
            observed_at=utc_now(now0), created_at=utc_now(now0), log_action="ADD",
        )
        proc.tick()
        old_fu = self.store.list_followups(ctx=self.ctx)[0]
        self._record_sent(old_fu["id"], "f_pe_1", now0 + timedelta(minutes=20), rev=1, msg_id="tg-pe-1")

        t_exp = datetime(2026, 12, 11, 10, 0, tzinfo=timezone.utc)
        self.reconciler.reconcile(ctx=self.ctx, now=t_exp)
        self.assertEqual(self.store.get_followup(old_fu["id"], ctx=self.ctx)["status"], "expired")

        t_resch = datetime(2026, 12, 12, 9, 0, tzinfo=timezone.utc)
        with closing(sqlite3.connect(str(self.mem_db))) as c:
            c.execute("UPDATE facts SET status='superseded', superseded_by='f_pe_2', superseded_by_ids_json='[\"f_pe_2\"]' WHERE id='f_pe_1'")
            c.commit()
        _insert_fact(
            self.mem_db, fact_id="f_pe_2", profile_id=self.profile_id, slot_key="ep.postexp",
            structured_value={"followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_post_exp", "start_at": "2026-12-20",
            }},
            content="Appt moved to Dec 20", revision=2, valid_from=utc_now(t_resch),
            observed_at=utc_now(t_resch), created_at=utc_now(t_resch), log_action="UPDATE",
        )
        proc.clock = lambda: t_resch
        proc.tick()
        all_fus = self.store.list_followups(ctx=self.ctx)
        self.assertEqual(len(all_fus), 2, "post-expiry future reschedule did not create successor")
        succ = [f for f in all_fus if f["id"] != old_fu["id"]][0]
        self.assertEqual(succ["status"], "active")
        self.assertEqual(succ["bound_fact_id"], "f_pe_2")
        self.assertEqual(succ["max_sends"], 1)
        self.assertEqual(succ["condition"]["predecessor_followup_id"], old_fu["id"])
        self.assertEqual(succ["condition"]["prior_lifetime_sends"], 1)

    def test_finding3_inactivity_cleanup_respects_future_deadline_and_policy_expiry(self) -> None:
        """Legitimate long-term commitment with valid future deadline must NOT expire at 30d."""
        t0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
        t_eval = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
        cmt_id = self._create_base(
            "f_long_dl", category="commitment", created_at=t0, next_eval_at=t_eval,
            deadline=utc_now(t0 + timedelta(days=60)),
        )
        tmp_id = self._create_base(
            "f_tmp_dl", category="reply", created_at=t0, next_eval_at=t_eval,
            deadline=utc_now(t0 + timedelta(days=14)),
        )
        appt_id = self._create_base(
            "f_appt_pol", category="appointment", created_at=t0, next_eval_at=t_eval,
            event_policy_expiry=utc_now(t0 + timedelta(days=45)),
        )
        self.reconciler.reconcile(ctx=self.ctx, now=t_eval + timedelta(days=35))
        self.assertEqual(self.store.get_followup(cmt_id, ctx=self.ctx)["status"], "active")
        self.assertEqual(self.store.get_followup(appt_id, ctx=self.ctx)["status"], "active")
        # tmp_id's 14d deadline passed at day 35 -> should expire by deadline, NOT inactivity
        tmp_row = self.store.get_followup(tmp_id, ctx=self.ctx)
        self.assertEqual(tmp_row["status"], "expired")
        self.assertEqual(tmp_row["close_reason"], "followup_deadline_passed")

        # At day 10 (before 14d deadline), tmp_id must stay active despite 7d inactivity threshold
        tmp2_id = self._create_base(
            "f_tmp_dl2", category="reply", created_at=t0, next_eval_at=t_eval,
            deadline=utc_now(t0 + timedelta(days=14)),
        )
        self.reconciler.reconcile(ctx=self.ctx, now=t_eval + timedelta(days=10))
        self.assertEqual(self.store.get_followup(tmp2_id, ctx=self.ctx)["status"], "active")

    def test_finding5_completed_followup_swept_without_memory_mutation(self) -> None:
        """Direct Bridge completion (e.g. /bridge resolve) must sweep candidate_cases to suppressed."""
        settings = {
            "owner_id": "owner_1", "channel": "telegram", "recipient": "555000111", "cron_enabled": True,
            "automatic_detection": True, "automatic_creation": True, "automatic_enrollment": True,
            "automatic_include_unscoped": True, "automatic_recheck_hours": {"appointment": 24},
        }
        cfg = Companion.load(self.home, lambda k, d=None: settings.get(k, d))
        interactive_ctx = cfg.interactive_context(
            "telegram", "dm", "555000111", "agent:main:telegram:dm:555000111", "555000111"
        )
        adapter = _MiniMemoryAdapter(self.mem_db, self.astakos)
        now0 = datetime(2026, 12, 10, 9, 0, tzinfo=timezone.utc)
        proc = CandidateProcessor(cfg, interactive_ctx, self.store, adapter, clock=lambda: now0)
        proc.set_policy(LEVELS["enroll"])

        _insert_fact(
            self.mem_db, fact_id="f_cmp_1", profile_id=self.profile_id, slot_key="ep.cmp",
            structured_value={"followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_cmp_direct", "start_at": "2026-12-15",
            }},
            content="Appt direct resolve", valid_from=utc_now(now0),
            observed_at=utc_now(now0), created_at=utc_now(now0), log_action="ADD",
        )
        proc.tick()
        fu = self.store.list_followups(ctx=self.ctx)[0]
        self.store.transition_status(
            fu["id"], "completed", ctx=self.ctx, actor="owner",
            reason="owner_resolved", now=now0 + timedelta(minutes=10),
        )
        proc.clock = lambda: now0 + timedelta(minutes=15)
        proc.tick()
        with self.store._lock:
            row = self.store._conn.execute("SELECT decision, reason FROM candidate_cases").fetchone()
        self.assertEqual(row["decision"], "suppressed", dict(row))
        self.assertEqual(row["reason"], "owner_resolved", dict(row))

    def test_finding2_cross_process_expiry_vs_reschedule_race(self) -> None:
        """Real separate OS process supersedes f1 -> f2 while Reconciler prepares automatic expiry."""
        import subprocess
        import sys

        t0 = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
        t_after = datetime(2026, 12, 19, 8, 0, tzinfo=timezone.utc)
        sv1 = {
            "followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_xproc", "start_at": "2026-12-19",
            }
        }
        _insert_fact(
            self.mem_db, fact_id="f_xp_1", profile_id=self.profile_id, slot_key="ep.xproc",
            structured_value=sv1, content="Appt Dec 19", valid_from=utc_now(t0),
            observed_at=utc_now(t0), created_at=utc_now(t0),
        )
        created = self.store.create_followup(
            ctx=self.ctx, fact_id="f_xp_1", title="Cross-proc race appt",
            trigger_kind="scheduled_recheck", next_eval_at="2026-12-18T18:00:00+00:00",
            delivery_channel="telegram", timezone_name="Europe/Athens",
            condition={
                "category": "appointment",
                "event_policy_expiry": "2026-12-19T07:30:00+00:00",
                "binding": {
                    "field_path": "followup_v1.start_at",
                    "rule": "reschedule_event",
                    "value_type": "date",
                    "timezone": "Europe/Athens",
                    "reminder_offset_minutes": -180,
                },
            },
            max_sends=1, initial_status="active", actor="m5_policy",
            astakos_client=self.astakos, now=t0,
        )
        fid = created["id"]

        writer_code = (
            "import json, sqlite3, sys; "
            "db, pid, ts = sys.argv[1], sys.argv[2], sys.argv[3]; "
            "c = sqlite3.connect(db, timeout=10); "
            "c.execute(\"UPDATE facts SET status='superseded', superseded_by='f_xp_2', superseded_by_ids_json='[\\\"f_xp_2\\\"]' WHERE id='f_xp_1'\"); "
            "sv = json.dumps({'followup_v1': {'category': 'appointment', 'status': 'scheduled', 'responsibility': 'owner', 'episode_key': 'ep_xproc', 'start_at': '2026-12-26'}}); "
            "c.execute(\"INSERT INTO facts (id, profile_id, owner_user_id, visibility, scope, session_id, applicable_channel, origin_channel, memory_type, slot_key, entity, attribute, structured_value_json, content, content_folded, status, superseded_by, superseded_by_ids_json, merged_from_json, revision, observed_at, valid_from, valid_until, created_at, updated_at) VALUES ('f_xp_2', ?, 'owner_1', 'user_private', 'global', '', NULL, 'telegram', 'fact', 'ep.xproc', 'Alexandros', 'tournament', ?, 'Appt moved to Dec 26', 'appt moved to dec 26', 'active', NULL, '[]', '[]', 2, ?, ?, NULL, ?, ?)\", (pid, sv, ts, ts, ts, ts)); "
            "c.execute(\"UPDATE schema_meta SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT) WHERE key = 'mutation_seq'\"); "
            "c.commit(); c.close()"
        )

        orig_transition = self.store.transition_status
        raced = {"done": False}

        def spawn_writer_before_expiry(*args, **kwargs):
            if not raced["done"] and kwargs.get("event_type") == "EVENT_POLICY_EXPIRED":
                raced["done"] = True
                res = subprocess.run(
                    [sys.executable, "-c", writer_code, str(self.mem_db), self.profile_id, utc_now(t_after)],
                    check=True, capture_output=True, text=True,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
            return orig_transition(*args, **kwargs)

        self.store.transition_status = spawn_writer_before_expiry  # type: ignore[method-assign]
        try:
            report = self.reconciler.reconcile(ctx=self.ctx, now=t_after)
        finally:
            self.store.transition_status = orig_transition  # type: ignore[method-assign]

        self.assertTrue(raced["done"])
        self.assertEqual(report.errors, [])
        row = self.store.get_followup(fid, ctx=self.ctx)
        self.assertNotEqual(row["status"], "expired")
        self.assertEqual(row["bound_fact_id"], "f_xp_2")


if __name__ == "__main__":
    unittest.main()
