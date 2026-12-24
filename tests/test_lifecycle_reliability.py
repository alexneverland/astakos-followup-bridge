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
        t_after = datetime(2026, 12, 20, 8, 0, tzinfo=timezone.utc)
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

        # Expire the follow-up on Dec 12 after event_policy_expiry (end of Dec 11 Athens)
        t_exp = datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc)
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
        t_upd_no_check = datetime(2026, 12, 12, 11, 0, tzinfo=timezone.utc)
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
        t_recheck = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)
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
        t_after_cancel = datetime(2026, 12, 12, 14, 0, tzinfo=timezone.utc)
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

        t_exp = datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc)
        self.reconciler.reconcile(ctx=self.ctx, now=t_exp)
        proc.clock = lambda: t_exp + timedelta(minutes=5)
        proc.tick()

        t_recheck = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)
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

        # Expire Gen1 after event_policy_expiry (end of Dec 2 Athens)
        t_exp = datetime(2026, 12, 3, 2, 0, tzinfo=timezone.utc)
        self.reconciler.reconcile(ctx=self.ctx, now=t_exp)
        self.assertEqual(self.store.get_followup(gen1["id"], ctx=self.ctx)["status"], "expired")

        # Create Gen2 via explicit owner recheck (cumulative 9 + 1 = 10 allowed)
        t_g2 = datetime(2026, 12, 3, 3, 0, tzinfo=timezone.utc)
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
        t_after = datetime(2026, 12, 20, 8, 0, tzinfo=timezone.utc)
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

        t_exp = datetime(2026, 12, 12, 2, 0, tzinfo=timezone.utc)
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
        t_after = datetime(2026, 12, 20, 8, 0, tzinfo=timezone.utc)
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

    def test_blocker1a_event_date_reschedule_with_carried_forward_check_at(self) -> None:
        """Expired item with both start_at and check_at must recreate when start_at moves and check_at is carried forward."""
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
        now0 = datetime(2026, 12, 17, 10, 0, tzinfo=timezone.utc)
        proc = CandidateProcessor(cfg, interactive_ctx, self.store, adapter, clock=lambda: now0)
        proc.set_policy(LEVELS["enroll"])

        _insert_fact(
            self.mem_db, fact_id="f_cf_1", profile_id=self.profile_id, slot_key="ep.carried",
            structured_value={"followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_carried_fwd", "start_at": "2026-12-19",
                "check_at": "2026-12-18T16:00:00+00:00",
            }},
            content="Tournament Dec 19 with explicit check_at", valid_from=utc_now(now0),
            observed_at=utc_now(now0), created_at=utc_now(now0), log_action="ADD",
        )
        proc.tick()
        old_fu = self.store.list_followups(ctx=self.ctx)[0]
        self._record_sent(old_fu["id"], "f_cf_1", datetime(2026, 12, 18, 16, 5, tzinfo=timezone.utc), rev=1, msg_id="tg-cf-1")

        # Expire on Dec 20 after event_policy_expiry (end of Dec 19 Athens)
        t_exp = datetime(2026, 12, 20, 8, 0, tzinfo=timezone.utc)
        self.reconciler.reconcile(ctx=self.ctx, now=t_exp)
        self.assertEqual(self.store.get_followup(old_fu["id"], ctx=self.ctx)["status"], "expired")

        # Text-only update keeping BOTH start_at and carried-forward check_at MUST NOT recreate
        t_text = datetime(2026, 12, 20, 9, 0, tzinfo=timezone.utc)
        with closing(sqlite3.connect(str(self.mem_db))) as c:
            c.execute("UPDATE facts SET status='superseded', superseded_by='f_cf_2', superseded_by_ids_json='[\"f_cf_2\"]' WHERE id='f_cf_1'")
            c.commit()
        _insert_fact(
            self.mem_db, fact_id="f_cf_2", profile_id=self.profile_id, slot_key="ep.carried",
            structured_value={"followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_carried_fwd", "start_at": "2026-12-19",
                "check_at": "2026-12-18T16:00:00+00:00",
            }},
            content="Tournament Dec 19 note edit only", revision=2,
            valid_from=utc_now(t_text), observed_at=utc_now(t_text), created_at=utc_now(t_text), log_action="UPDATE",
        )
        proc.clock = lambda: t_text
        proc.tick()
        self.assertEqual(len(self.store.list_followups(ctx=self.ctx)), 1)

        # Event-date reschedule to Dec 26 while carrying forward the unchanged old check_at
        t_resch = datetime(2026, 12, 19, 10, 0, tzinfo=timezone.utc)
        with closing(sqlite3.connect(str(self.mem_db))) as c:
            c.execute("UPDATE facts SET status='superseded', superseded_by='f_cf_3', superseded_by_ids_json='[\"f_cf_3\"]' WHERE id='f_cf_2'")
            c.commit()
        _insert_fact(
            self.mem_db, fact_id="f_cf_3", profile_id=self.profile_id, slot_key="ep.carried",
            structured_value={"followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_carried_fwd", "start_at": "2026-12-26",
                "check_at": "2026-12-18T16:00:00+00:00",
            }},
            content="Tournament moved to Dec 26 (carried check_at)", revision=3,
            valid_from=utc_now(t_resch), observed_at=utc_now(t_resch), created_at=utc_now(t_resch), log_action="UPDATE",
        )
        proc.clock = lambda: t_resch
        proc.tick()

        fus = self.store.list_followups(ctx=self.ctx)
        self.assertEqual(len(fus), 2, "reschedule with carried-forward check_at did not create successor")
        succ = [f for f in fus if f["id"] != old_fu["id"]][0]
        self.assertEqual(succ["status"], "active")
        self.assertEqual(succ["bound_fact_id"], "f_cf_3")
        self.assertEqual(succ["max_sends"], 1)
        self.assertEqual(succ["condition"]["predecessor_followup_id"], old_fu["id"])
        self.assertEqual(succ["condition"]["prior_lifetime_sends"], 1)
        next_dt = datetime.fromisoformat(succ["next_eval_at_utc"])
        self.assertGreater(next_dt, t_resch, "successor must be scheduled for new future Dec 26 window, not stale check_at")
        self.assertEqual(str(succ["condition"].get("event_delivery_expiry") or ""), "2026-12-25T22:00:00+00:00")
        self.assertEqual(str(succ["condition"].get("event_policy_expiry") or ""), "2026-12-26T22:00:00+00:00")

    def test_blocker1b_race_induced_needs_recheck_recovers_and_genuine_holds_preserved(self) -> None:
        """Race-induced REBOUND_UPDATE needs_recheck recovers to active on reschedule; genuine holds remain held."""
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
        now0 = datetime(2026, 12, 17, 10, 0, tzinfo=timezone.utc)
        proc = CandidateProcessor(cfg, interactive_ctx, self.store, adapter, clock=lambda: now0)
        proc.set_policy(LEVELS["enroll"])

        # Case 1: Reconciler WITH candidate_grant defers cleanly
        _insert_fact(
            self.mem_db, fact_id="f_nr_1", profile_id=self.profile_id, slot_key="ep.nr1",
            structured_value={"followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_nr_1", "start_at": "2026-12-19",
            }},
            content="Appt NR1 Dec 19", valid_from=utc_now(now0),
            observed_at=utc_now(now0), created_at=utc_now(now0), log_action="ADD",
        )
        # Case 2: Reconciler WITHOUT candidate_grant forces race-induced REBOUND_UPDATE -> needs_recheck
        _insert_fact(
            self.mem_db, fact_id="f_nr_2", profile_id=self.profile_id, slot_key="ep.nr2",
            structured_value={"followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_nr_2", "start_at": "2026-12-19",
            }},
            content="Appt NR2 Dec 19", valid_from=utc_now(now0),
            observed_at=utc_now(now0), created_at=utc_now(now0), log_action="ADD",
        )
        # Case 3: Genuine manual hold (user_tool) MUST NOT auto-recover
        _insert_fact(
            self.mem_db, fact_id="f_nr_3", profile_id=self.profile_id, slot_key="ep.nr3",
            structured_value={"followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_nr_3", "start_at": "2026-12-19",
            }},
            content="Appt NR3 Dec 19", valid_from=utc_now(now0),
            observed_at=utc_now(now0), created_at=utc_now(now0), log_action="ADD",
        )
        proc.tick()
        by_slot = {f["bound_slot_key"]: f for f in self.store.list_followups(ctx=self.ctx)}
        fu1_id, fu2_id, fu3_id = by_slot["ep.nr1"]["id"], by_slot["ep.nr2"]["id"], by_slot["ep.nr3"]["id"]

        t_resch = datetime(2026, 12, 18, 9, 0, tzinfo=timezone.utc)
        with closing(sqlite3.connect(str(self.mem_db))) as c:
            c.execute("UPDATE facts SET status='superseded', superseded_by='f_nr_1b', superseded_by_ids_json='[\"f_nr_1b\"]' WHERE id='f_nr_1'")
            c.execute("UPDATE facts SET status='superseded', superseded_by='f_nr_2b', superseded_by_ids_json='[\"f_nr_2b\"]' WHERE id='f_nr_2'")
            c.execute("UPDATE facts SET status='superseded', superseded_by='f_nr_3b', superseded_by_ids_json='[\"f_nr_3b\"]' WHERE id='f_nr_3'")
            c.commit()
        for new_id, slot, ep in (
            ("f_nr_1b", "ep.nr1", "ep_nr_1"),
            ("f_nr_2b", "ep.nr2", "ep_nr_2"),
            ("f_nr_3b", "ep.nr3", "ep_nr_3"),
        ):
            _insert_fact(
                self.mem_db, fact_id=new_id, profile_id=self.profile_id, slot_key=slot,
                structured_value={"followup_v1": {
                    "category": "appointment", "status": "scheduled", "responsibility": "owner",
                    "episode_key": ep, "start_at": "2026-12-26",
                }},
                content=f"Appt {ep} moved to Dec 26", revision=2,
                valid_from=utc_now(t_resch), observed_at=utc_now(t_resch), created_at=utc_now(t_resch), log_action="UPDATE",
            )

        # Run Reconciler WITHOUT candidate_grant (forces REBOUND_UPDATE -> needs_recheck on fu1, fu2, fu3)
        # First check WITH candidate_grant on fu1 using a fresh reconciler run after marking fu3 manual hold
        with self.store._lock:
            grant = json.loads(self.store.get_followup(fu1_id, ctx=self.ctx)["condition_json"])["bridge_m5_grant"] if "condition_json" in self.store.get_followup(fu1_id, ctx=self.ctx) else self.store.get_followup(fu1_id, ctx=self.ctx)["condition"]["bridge_m5_grant"]
        from dataclasses import replace as _dc_replace
        grant_ctx = _dc_replace(self.ctx, candidate_grant=grant)
        # Reconcile fu2 without grant so it lands in race-induced needs_recheck
        self.reconciler.reconcile(ctx=self.ctx, now=t_resch)
        fu2_mid = self.store.get_followup(fu2_id, ctx=self.ctx)
        self.assertEqual(fu2_mid["status"], "needs_recheck")
        self.assertEqual(fu2_mid["bound_fact_id"], "f_nr_2b")

        # Overwrite fu3's latest needs_recheck event with a manual hold (must remain held)
        self.store.transition_status(
            fu3_id, "needs_recheck", ctx=self.ctx, actor="user_tool",
            event_type="MANUAL_HOLD", reason="owner_paused_for_review",
            record_event_if_same_status=True, now=t_resch,
        )

        # Now run CandidateProcessor.tick() -> fu2 MUST recover to active on Dec 26; fu3 MUST stay needs_recheck
        proc.clock = lambda: t_resch + timedelta(minutes=1)
        proc.tick()
        fu1_end = self.store.get_followup(fu1_id, ctx=self.ctx)
        fu2_end = self.store.get_followup(fu2_id, ctx=self.ctx)
        fu3_end = self.store.get_followup(fu3_id, ctx=self.ctx)
        self.assertEqual(fu1_end["status"], "active", "fu1 should recover from race-induced needs_recheck")
        self.assertEqual(fu2_end["status"], "active", "fu2 should recover from race-induced needs_recheck")
        self.assertEqual(str(fu2_end["condition"].get("event_delivery_expiry") or ""), "2026-12-25T22:00:00+00:00")
        self.assertEqual(str(fu2_end["condition"].get("event_policy_expiry") or ""), "2026-12-26T22:00:00+00:00")
        self.assertEqual(fu3_end["status"], "needs_recheck", "manual user_tool hold must NOT auto-recover")

        # Also verify Reconciler WITH candidate_grant defers instead of downgrading to needs_recheck
        with closing(sqlite3.connect(str(self.mem_db))) as c:
            c.execute("UPDATE facts SET status='superseded', superseded_by='f_nr_1c', superseded_by_ids_json='[\"f_nr_1c\"]' WHERE id='f_nr_1b'")
            c.commit()
        t_resch2 = t_resch + timedelta(hours=1)
        _insert_fact(
            self.mem_db, fact_id="f_nr_1c", profile_id=self.profile_id, slot_key="ep.nr1",
            structured_value={"followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_nr_1", "start_at": "2026-12-28",
            }},
            content="Appt ep_nr_1 moved to Dec 28", revision=3,
            valid_from=utc_now(t_resch2), observed_at=utc_now(t_resch2), created_at=utc_now(t_resch2), log_action="UPDATE",
        )
        self.reconciler.reconcile(ctx=grant_ctx, now=t_resch2)
        self.assertEqual(self.store.get_followup(fu1_id, ctx=self.ctx)["status"], "active", "grant-aware reconciler should defer reschedule")

    def test_blocker1c_cross_process_both_orderings_around_final_memory_check(self) -> None:
        """Both orderings around verify_bound_fact_unchanged converge to an active Dec 26 follow-up."""
        import subprocess
        import sys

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
        now0 = datetime(2026, 12, 17, 10, 0, tzinfo=timezone.utc)
        proc = CandidateProcessor(cfg, interactive_ctx, self.store, adapter, clock=lambda: now0)
        proc.set_policy(LEVELS["enroll"])

        # Ordering 1: Memory commits f1 -> f2 BEFORE Bridge final check
        _insert_fact(
            self.mem_db, fact_id="f_ord1_1", profile_id=self.profile_id, slot_key="ep.ord1",
            structured_value={"followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_ord1", "start_at": "2026-12-19",
            }},
            content="Ord1 Dec 19", valid_from=utc_now(now0),
            observed_at=utc_now(now0), created_at=utc_now(now0), log_action="ADD",
        )
        # Ordering 2: Bridge commits expired BEFORE Memory commits f1 -> f2 (without curator_log!)
        _insert_fact(
            self.mem_db, fact_id="f_ord2_1", profile_id=self.profile_id, slot_key="ep.ord2",
            structured_value={"followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_ord2", "start_at": "2026-12-19",
            }},
            content="Ord2 Dec 19", valid_from=utc_now(now0),
            observed_at=utc_now(now0), created_at=utc_now(now0), log_action="ADD",
        )
        proc.tick()
        by_slot = {f["bound_slot_key"]: f for f in self.store.list_followups(ctx=self.ctx)}
        fu1 = by_slot["ep.ord1"]
        fu2 = by_slot["ep.ord2"]
        self._record_sent(fu1["id"], "f_ord1_1", datetime(2026, 12, 18, 18, 5, tzinfo=timezone.utc), rev=1, msg_id="tg-o1")
        self._record_sent(fu2["id"], "f_ord2_1", datetime(2026, 12, 18, 18, 5, tzinfo=timezone.utc), rev=1, msg_id="tg-o2")

        t_after = datetime(2026, 12, 20, 8, 0, tzinfo=timezone.utc)
        writer_code = (
            "import json, sqlite3, sys; "
            "db, pid, old_id, new_id, slot, ep, ts, with_log = sys.argv[1:]; "
            "c = sqlite3.connect(db, timeout=10); "
            "c.execute(\"UPDATE facts SET status='superseded', superseded_by=?, superseded_by_ids_json=? WHERE id=?\", (new_id, json.dumps([new_id]), old_id)); "
            "sv = json.dumps({'followup_v1': {'category': 'appointment', 'status': 'scheduled', 'responsibility': 'owner', 'episode_key': ep, 'start_at': '2026-12-26'}}); "
            "c.execute(\"INSERT INTO facts (id, profile_id, owner_user_id, visibility, scope, session_id, applicable_channel, origin_channel, memory_type, slot_key, entity, attribute, structured_value_json, content, content_folded, status, superseded_by, superseded_by_ids_json, merged_from_json, revision, observed_at, valid_from, valid_until, created_at, updated_at) VALUES (?, ?, 'owner_1', 'user_private', 'global', '', NULL, 'telegram', 'fact', ?, 'Alexandros', 'tournament', ?, 'Moved to Dec 26', 'moved to dec 26', 'active', NULL, '[]', '[]', 2, ?, ?, NULL, ?, ?)\", (new_id, pid, slot, sv, ts, ts, ts, ts)); "
            "with_log == '1' and c.execute(\"INSERT INTO curator_log (ts, profile_id, session_id, action, target_id, slot_key, reason, source) VALUES (?, ?, '', 'UPDATE', ?, ?, '', 'curator')\", (ts, pid, new_id, slot)); "
            "c.execute(\"UPDATE schema_meta SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT) WHERE key = 'mutation_seq'\"); "
            "c.commit(); c.close()"
        )

        # Trigger Ordering 1 on fu1 before verify_bound_fact_unchanged runs
        orig_tx = self.store.transition_status
        did_ord1 = {"done": False}

        def hook_ord1(fid, *args, **kwargs):
            if fid == fu1["id"] and not did_ord1["done"] and kwargs.get("event_type") == "EVENT_POLICY_EXPIRED":
                did_ord1["done"] = True
                subprocess.run(
                    [sys.executable, "-c", writer_code, str(self.mem_db), self.profile_id,
                     "f_ord1_1", "f_ord1_2", "ep.ord1", "ep_ord1", utc_now(t_after), "1"],
                    check=True, capture_output=True, text=True,
                )
            return orig_tx(fid, *args, **kwargs)

        self.store.transition_status = hook_ord1  # type: ignore[method-assign]
        try:
            self.reconciler.reconcile(ctx=self.ctx, now=t_after)
        finally:
            self.store.transition_status = orig_tx  # type: ignore[method-assign]

        # fu2 was expired by Ordering 2; now Memory commits f_ord2_2 WITHOUT curator_log
        self.assertEqual(self.store.get_followup(fu2["id"], ctx=self.ctx)["status"], "expired")
        subprocess.run(
            [sys.executable, "-c", writer_code, str(self.mem_db), self.profile_id,
             "f_ord2_1", "f_ord2_2", "ep.ord2", "ep_ord2", utc_now(t_after), "0"],
            check=True, capture_output=True, text=True,
        )

        # CandidateProcessor ticks (including sweep) -> BOTH ord1 and ord2 MUST converge to active Dec 26
        proc.clock = lambda: t_after + timedelta(minutes=2)
        proc.tick()
        proc.clock = lambda: t_after + timedelta(minutes=4)
        proc.tick()

        active_by_slot = {}
        for f in self.store.list_followups(ctx=self.ctx):
            if f["status"] == "active":
                active_by_slot[f["bound_slot_key"]] = f
        self.assertIn("ep.ord1", active_by_slot, "Ordering 1 failed to converge to active Dec 26 follow-up")
        self.assertEqual(active_by_slot["ep.ord1"]["bound_fact_id"], "f_ord1_2")
        self.assertEqual(str(active_by_slot["ep.ord1"]["condition"].get("event_delivery_expiry") or ""), "2026-12-25T22:00:00+00:00")
        self.assertEqual(str(active_by_slot["ep.ord1"]["condition"].get("event_policy_expiry") or ""), "2026-12-26T22:00:00+00:00")

        self.assertIn("ep.ord2", active_by_slot, "Ordering 2 (sweep without curator_log) failed to converge")
        self.assertEqual(active_by_slot["ep.ord2"]["bound_fact_id"], "f_ord2_2")
        self.assertEqual(str(active_by_slot["ep.ord2"]["condition"].get("event_delivery_expiry") or ""), "2026-12-25T22:00:00+00:00")
        self.assertEqual(str(active_by_slot["ep.ord2"]["condition"].get("event_policy_expiry") or ""), "2026-12-26T22:00:00+00:00")

    def test_blocker2_lifetime_ceiling_enforced_at_gate_lease_claim_and_legacy_dbs(self) -> None:
        """Cumulative ceiling of 10 must be enforced at SendGate, lease acquisition, and delivery attempt claim."""
        t0 = datetime(2026, 12, 10, 9, 0, tzinfo=timezone.utc)
        t_due = datetime(2026, 12, 10, 10, 0, tzinfo=timezone.utc)
        t_check = datetime(2026, 12, 10, 10, 30, tzinfo=timezone.utc)

        # Fixture A: Legacy row with excessive max_sends=15, sends_count=10
        leg_a = self._create_base("f_leg_a", category="reply", created_at=t0, next_eval_at=t_due, max_sends=1)
        with self.store._lock:
            self.store._conn.execute("UPDATE followups SET max_sends = 15, sends_count = 10 WHERE id = ?", (leg_a,))
            self.store._conn.commit()
        row_a = self.store.get_followup(leg_a, ctx=self.ctx)
        dec_a = self.gate.evaluate_followup(row_a, ctx=self.ctx, now=t_check)
        self.assertEqual(dec_a.decision, "max_sends_reached")
        self.assertEqual(dec_a.reason, "lifetime_send_limit_reached")
        self.assertEqual(self.store.claim_due_followup(leg_a, ctx=self.ctx, worker_id="w1", now=t_check)["reason"], "lifetime_send_limit_reached")

        # Fixture B: Two generations sharing dedup_key/predecessor summing to 10 (Gen1=9, Gen2=1, Gen2 max_sends=3)
        gen1 = self._create_base("f_leg_b1", category="reply", created_at=t0, next_eval_at=t_due, max_sends=1)
        with self.store._lock:
            self.store._conn.execute(
                "UPDATE followups SET status='expired', sends_count=9, max_sends=9, dedup_key='dk-leg-b' WHERE id=?",
                (gen1,),
            )
            self.store._conn.commit()
        gen2 = self._create_base(
            "f_leg_b2", category="reply", created_at=t0, next_eval_at=t_due, max_sends=1,
            extra_condition={"predecessor_followup_id": gen1},
        )
        with self.store._lock:
            self.store._conn.execute(
                "UPDATE followups SET sends_count=1, max_sends=3, dedup_key='dk-leg-b' WHERE id=?",
                (gen2,),
            )
            self.store._conn.commit()
        row_b2 = self.store.get_followup(gen2, ctx=self.ctx)
        dec_b = self.gate.evaluate_followup(row_b2, ctx=self.ctx, now=t_check)
        self.assertEqual(dec_b.decision, "max_sends_reached")
        self.assertEqual(dec_b.reason, "lifetime_send_limit_reached")
        self.assertEqual(self.store.claim_due_followup(gen2, ctx=self.ctx, worker_id="w1", now=t_check)["reason"], "lifetime_send_limit_reached")

        # Force lease directly to verify claim_delivery_attempt also enforces ceiling transactionally
        with self.store._lock:
            self.store._conn.execute(
                "UPDATE followups SET lease_owner='w1', lease_until_utc=?, lease_generation=5 WHERE id=?",
                (utc_now(t_check + timedelta(minutes=5)), gen2),
            )
            self.store._conn.commit()
        att_res = self.store.claim_delivery_attempt(
            gen2, ctx=self.ctx, worker_id="w1", idempotency_key="idem-b2-11",
            target_channel="telegram", target_recipient="555000111",
            bound_fact_id="f_leg_b2", bound_revision=1, lease_generation=5, now=t_check,
        )
        self.assertEqual(att_res["status"], "rejected")
        self.assertEqual(att_res["reason"], "lifetime_send_limit_reached")

        # Fixture C: Upgrade never resends (already-sent row at 1/1 stays max_sends_reached)
        upg_id = self._create_base("f_upg_no_resend", category="reply", created_at=t0, next_eval_at=t_due, max_sends=1)
        self._record_sent(upg_id, "f_upg_no_resend", t_due + timedelta(minutes=5))
        dec_u = self.gate.evaluate_followup(self.store.get_followup(upg_id, ctx=self.ctx), ctx=self.ctx, now=t_check)
        self.assertEqual(dec_u.decision, "max_sends_reached")

        # Fixture D: Uncertain/claimed attempt in Gen1 counts toward ceiling of 10 (9 committed + 1 uncertain = 10)
        unc1 = self._create_base("f_unc_c1", category="reply", created_at=t0, next_eval_at=t_due, max_sends=1)
        unc2 = self._create_base(
            "f_unc_c2", category="reply", created_at=t0, next_eval_at=t_due, max_sends=1,
            extra_condition={"predecessor_followup_id": unc1},
        )
        with self.store._lock:
            self.store._conn.execute(
                "UPDATE followups SET status='uncertain_sent', sends_count=9, max_sends=10, dedup_key='dk-unc-c' WHERE id=?",
                (unc1,),
            )
            self.store._conn.execute("UPDATE followups SET dedup_key='dk-unc-c-gen2' WHERE id=?", (unc2,))
            self.store._conn.execute(
                """INSERT INTO delivery_attempts (
                       attempt_id, followup_id, idempotency_key, bound_fact_id, bound_revision,
                       target_channel, target_recipient, status, created_at_utc
                   ) VALUES ('att-unc-c1', ?, 'idem-unc-c1', 'f_unc_c1', 1, 'telegram', '555000111', 'uncertain', ?)""",
                (unc1, utc_now(t_due)),
            )
            self.store._conn.commit()
        dec_c = self.gate.evaluate_followup(self.store.get_followup(unc2, ctx=self.ctx), ctx=self.ctx, now=t_check)
        self.assertEqual(dec_c.decision, "max_sends_reached")
        self.assertEqual(dec_c.reason, "lifetime_send_limit_reached")
        self.assertEqual(self.store.claim_due_followup(unc2, ctx=self.ctx, worker_id="w1", now=t_check)["reason"], "lifetime_send_limit_reached")

        # Fixture E: Two concurrent claims at cumulative 9 (two separate active generations linked via predecessor_followup_id)
        r1 = self._create_base("f_race_c1", category="reply", created_at=t0, next_eval_at=t_due, max_sends=1)
        r2 = self._create_base(
            "f_race_c2", category="reply", created_at=t0, next_eval_at=t_due, max_sends=1,
            extra_condition={"predecessor_followup_id": r1},
        )
        with self.store._lock:
            self.store._conn.execute("UPDATE followups SET sends_count=9, max_sends=10, dedup_key='dk-race-10-g1' WHERE id=?", (r1,))
            self.store._conn.execute("UPDATE followups SET sends_count=0, max_sends=1, dedup_key='dk-race-10-g2' WHERE id=?", (r2,))
            self.store._conn.execute("UPDATE followups SET lease_owner='wA', lease_until_utc=?, lease_generation=2 WHERE id=?", (utc_now(t_check + timedelta(minutes=5)), r1))
            self.store._conn.execute("UPDATE followups SET lease_owner='wB', lease_until_utc=?, lease_generation=2 WHERE id=?", (utc_now(t_check + timedelta(minutes=5)), r2))
            self.store._conn.commit()

        def _claim_one(args):
            fid, worker, idem, bfid = args
            return self.store.claim_delivery_attempt(
                fid, ctx=self.ctx, worker_id=worker, idempotency_key=idem,
                target_channel="telegram", target_recipient="555000111",
                bound_fact_id=bfid, bound_revision=1, lease_generation=2, now=t_check,
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(_claim_one, [
                (r1, "wA", "idem-r1-10", "f_race_c1"),
                (r2, "wB", "idem-r2-10", "f_race_c2"),
            ]))
        statuses = sorted(r["status"] for r in results)
        self.assertEqual(statuses, ["claimed", "rejected"], f"expected exactly 1 claimed + 1 rejected, got {results}")
        rejected = [r for r in results if r["status"] == "rejected"][0]
        self.assertEqual(rejected["reason"], "lifetime_send_limit_reached")

        # claim_next_due must skip every legacy/ceiling-reached row; only upg_id (1/1 < 10) is unblocked by the lifetime ceiling
        scan1 = self.store.claim_next_due(ctx=self.ctx, worker_id="w_scan", delivery_channel="telegram", now=t_check)
        self.assertEqual(scan1["status"], "claimed")
        self.assertEqual(scan1["id"], upg_id)
        self.assertEqual(self.store.claim_next_due(ctx=self.ctx, worker_id="w_scan", delivery_channel="telegram", now=t_check)["status"], "none_due")

    def test_e2e_tenth_delivery_succeeds_eleventh_refused_and_receipt_resolution_idempotent(self) -> None:
        """Full DeliveryRunner + mock transport proof: 10th sends, 11th refused, post-claim authz exact, uncertain receipt settles atomically."""
        from astakos_followup_bridge import (
            DeliveryRunner,
            NotificationRenderer,
            ParsedTransportResult,
            PreSendVerifier,
            RecipientAuthorizer,
            load_owner_links,
        )

        dispatched: list[tuple[str, str]] = []
        outcomes: list[ParsedTransportResult] = []

        class _SeqTransport:
            def send(self, *, target: str, message: str, channel: str, idempotency_key: str, timeout_seconds: int = 120):
                dispatched.append((target, idempotency_key))
                return outcomes.pop(0)

        owner_links = load_owner_links(self.home / "astakos_memory" / "owner-links.json")
        recip_auth = RecipientAuthorizer({("owner_1", "telegram"): "telegram:555000111"}, owner_links=owner_links)
        verifier = PreSendVerifier(self.store, self.astakos, self.gate, recip_auth)
        renderer = NotificationRenderer()
        runner = DeliveryRunner(
            self.store,
            self.astakos,
            self.gate,
            renderer,
            recip_auth,
            _SeqTransport(),
            live_delivery_enabled=True,
        )

        t0 = datetime(2026, 12, 10, 9, 0, tzinfo=timezone.utc)
        t_due = datetime(2026, 12, 10, 10, 0, tzinfo=timezone.utc)
        t_run = datetime(2026, 12, 10, 10, 30, tzinfo=timezone.utc)

        # 9 committed sends across Gen1 (8 expired) + Gen2 (1 active with max_sends=2 -> 10th slot is legitimate!)
        g1 = self._create_base("f_e2e_g1", category="reply", created_at=t0, next_eval_at=t_due, max_sends=1)
        g2 = self._create_base(
            "f_e2e_g2", category="reply", created_at=t0, next_eval_at=t_due, max_sends=1,
            extra_condition={"predecessor_followup_id": g1},
        )
        with self.store._lock:
            self.store._conn.execute("UPDATE followups SET status='expired', sends_count=8, max_sends=8 WHERE id=?", (g1,))
            self.store._conn.execute("UPDATE followups SET sends_count=1, max_sends=2 WHERE id=?", (g2,))
            self.store._conn.commit()

        # Verify post-claim authorized_attempt exemption is EXACT (never exempts wrong worker/gen/attempt or unrelated claim)
        g2_row = self.store.get_followup(g2, ctx=self.ctx)
        cl = self.store.claim_due_followup(g2, ctx=self.ctx, worker_id="w_exact", now=t_run)
        self.assertEqual(cl["status"], "claimed")
        att_ok = self.store.claim_delivery_attempt(
            g2, ctx=self.ctx, worker_id="w_exact", idempotency_key="idem-exact-10",
            bound_fact_id="f_e2e_g2", bound_revision=1, target_channel="telegram",
            target_recipient="telegram:555000111", lease_generation=cl["lease_generation"], now=t_run,
        )
        self.assertEqual(att_ok["status"], "claimed")
        g2_leased = self.store.get_followup(g2, ctx=self.ctx)
        self.assertTrue(
            self.gate.evaluate_followup(
                g2_leased, ctx=self.ctx, now=t_run,
                authorized_attempt=(att_ok["attempt_id"], g2, "w_exact", cl["lease_generation"]),
            ).eligible
        )
        # Wrong attempt_id / worker / lease_gen / missing exemption MUST be denied
        for bad in (
            None,
            ("wrong-att", g2, "w_exact", cl["lease_generation"]),
            (att_ok["attempt_id"], g2, "other-worker", cl["lease_generation"]),
            (att_ok["attempt_id"], g2, "w_exact", cl["lease_generation"] + 99),
        ):
            dec_bad = self.gate.evaluate_followup(g2_leased, ctx=self.ctx, now=t_run, authorized_attempt=bad)
            self.assertEqual(dec_bad.decision, "max_sends_reached", bad)
            self.assertEqual(dec_bad.reason, "lifetime_send_limit_reached", bad)

        # Abort the probe attempt so DeliveryRunner drives the real 10th send end-to-end
        aborted = self.store.abort_pre_dispatch_attempt(
            att_ok["attempt_id"], ctx=self.ctx, worker_id="w_exact",
            lease_generation=cl["lease_generation"], error_code="probe_done", now=t_run,
        )
        self.assertEqual(aborted["status"], "aborted")

        # 10th delivery via actual DeliveryRunner + mock transport SUCCEEDS!
        outcomes.append(ParsedTransportResult(outcome="sent", message_id="tg-10th-ok"))
        rep10 = runner.deliver_followup(g2, ctx=self.ctx, worker_id="w_real_10", now=t_run)
        self.assertEqual(rep10.status, "sent", rep10)
        self.assertEqual(rep10.message_id, "tg-10th-ok")
        self.assertEqual(len(dispatched), 1)
        acct10 = self.store.get_lifetime_delivery_account(self.store.get_followup(g2, ctx=self.ctx), ctx=self.ctx)
        self.assertEqual((acct10.committed_sends, acct10.reserved_attempts, acct10.total_used), (10, 0, 10))
        self.assertTrue(acct10.exhausted)

        # Attempt 11th delivery on legacy row with max_sends=15 -> REFUSED, transport NEVER called again!
        t_11 = t_run + timedelta(hours=3)
        with self.store._lock:
            self.store._conn.execute("UPDATE followups SET max_sends=15, next_eval_at_utc=? WHERE id=?", (utc_now(t_11), g2))
            self.store._conn.commit()
        rep11 = runner.deliver_followup(g2, ctx=self.ctx, worker_id="w_real_11", now=t_11)
        self.assertNotEqual(rep11.status, "sent", rep11)
        self.assertEqual(len(dispatched), 1, "11th send must never hit transport")

        # Uncertain delivery receipt confirmation settles reservation atomically & is idempotent
        u1 = self._create_base("f_u_g1", category="reply", created_at=t0, next_eval_at=t_due, max_sends=1)
        u2 = self._create_base(
            "f_u_g2", category="reply", created_at=t0, next_eval_at=t_11, max_sends=1,
            extra_condition={"predecessor_followup_id": u1},
        )
        with self.store._lock:
            self.store._conn.execute("UPDATE followups SET status='expired', sends_count=9, max_sends=9 WHERE id=?", (u1,))
            self.store._conn.commit()
        t_u = t_11 + timedelta(hours=3)
        outcomes.append(ParsedTransportResult(outcome="uncertain", error_code="timeout"))
        rep_u = runner.deliver_followup(u2, ctx=self.ctx, worker_id="w_unc_10", now=t_u)
        self.assertEqual(rep_u.status, "uncertain", rep_u)
        u2_att_id = rep_u.attempt_ids[0]
        acct_u = self.store.get_lifetime_delivery_account(self.store.get_followup(u2, ctx=self.ctx), ctx=self.ctx)
        self.assertEqual((acct_u.committed_sends, acct_u.reserved_attempts, acct_u.total_used), (9, 1, 10))
        self.assertTrue(acct_u.exhausted)

        # Record late confirmed receipt and resolve uncertain -> completed
        ev = self.store.record_late_delivery_evidence(
            u2_att_id, ctx=self.ctx, worker_id="w_unc_10",
            lease_generation=self.store.get_followup(u2, ctx=self.ctx)["lease_generation"] - 1,
            evidence_kind="late_confirmed_receipt", message_id="tg-unc-late-10",
            target_recipient="telegram:555000111", now=t_u + timedelta(minutes=1),
        )
        self.assertEqual(ev["status"], "recorded", ev)
        s1 = self.store.resolve_uncertain_delivery(
            u2, ctx=self.ctx, resolution="confirm_sent", evidence_id=ev["evidence_id"], now=t_u + timedelta(minutes=2),
        )
        self.assertEqual(s1["status"], "resolved", s1)
        self.assertEqual(s1["settled_attempt_id"], u2_att_id)
        u2_after = self.store.get_followup(u2, ctx=self.ctx)
        acct_settled = self.store.get_lifetime_delivery_account(u2_after, ctx=self.ctx)
        self.assertEqual((acct_settled.committed_sends, acct_settled.reserved_attempts, acct_settled.total_used), (10, 0, 10))
        sv_after = u2_after["state_version"]

        # Repeat exact receipt resolution twice -> idempotent already_resolved, zero mutation
        for _ in range(2):
            s_dup = self.store.resolve_uncertain_delivery(
                u2, ctx=self.ctx, resolution="confirm_sent", evidence_id=ev["evidence_id"], now=t_u + timedelta(minutes=3),
            )
            self.assertEqual(s_dup["status"], "already_resolved", s_dup)
        self.assertEqual(self.store.get_followup(u2, ctx=self.ctx)["sends_count"], 1)
        self.assertEqual(self.store.get_followup(u2, ctx=self.ctx)["state_version"], sv_after)
        # Conflicting message_id MUST be rejected
        s_conf = self.store.resolve_uncertain_delivery(
            u2, ctx=self.ctx, resolution="confirm_sent", message_id="tg-other-999", now=t_u + timedelta(minutes=4),
        )
        self.assertEqual(s_conf["status"], "rejected")
        self.assertEqual(s_conf["reason"], "receipt_conflict")

    def test_incomplete_lineage_fails_closed_and_legacy_same_key_history_included(self) -> None:
        """Missing predecessor, corrupt condition_json, >64-node cap fail closed; legacy same-key ancestors included."""
        t0 = datetime(2026, 12, 10, 9, 0, tzinfo=timezone.utc)
        t_due = datetime(2026, 12, 10, 10, 0, tzinfo=timezone.utc)

        # (a) Missing predecessor fails closed everywhere
        miss = self._create_base("f_miss_pred", category="reply", created_at=t0, next_eval_at=t_due, max_sends=1)
        with self.store._lock:
            self.store._conn.execute(
                "UPDATE followups SET condition_json = ? WHERE id = ?",
                (json.dumps({"category": "reply", "predecessor_followup_id": "nonexistent_pred_id"}), miss),
            )
            self.store._conn.commit()
        miss_row = self.store.get_followup(miss, ctx=self.ctx)
        acct_m = self.store.get_lifetime_delivery_account(miss_row, ctx=self.ctx)
        self.assertFalse(acct_m.lineage_complete)
        self.assertTrue(acct_m.exhausted)
        self.assertEqual(self.gate.evaluate_followup(miss_row, ctx=self.ctx, now=t_due).decision, "max_sends_reached")
        self.assertEqual(self.store.claim_due_followup(miss, ctx=self.ctx, worker_id="w", now=t_due)["reason"], "lifetime_send_limit_reached")

        # (b) Corrupt condition_json on an ancestor fails closed
        bad_anc = self._create_base("f_bad_anc", category="reply", created_at=t0, next_eval_at=t_due, max_sends=1)
        bad_cur = self._create_base(
            "f_bad_cur", category="reply", created_at=t0, next_eval_at=t_due, max_sends=1,
            extra_condition={"predecessor_followup_id": bad_anc},
        )
        with self.store._lock:
            self.store._conn.execute("UPDATE followups SET status='expired', condition_json='{not-json' WHERE id=?", (bad_anc,))
            self.store._conn.commit()
        acct_b = self.store.get_lifetime_delivery_account(self.store.get_followup(bad_cur, ctx=self.ctx), ctx=self.ctx)
        self.assertFalse(acct_b.lineage_complete)
        self.assertTrue(acct_b.exhausted)

        # (c) >64-node chain hitting BFS cap fails closed
        prev_id = None
        last_id = None
        for i in range(66):
            fid_i = self._create_base(f"f_chain_{i}", category="reply", created_at=t0, next_eval_at=t_due, max_sends=1)
            with self.store._lock:
                cond_i = {"category": "reply"}
                if prev_id is not None:
                    cond_i["predecessor_followup_id"] = prev_id
                self.store._conn.execute(
                    "UPDATE followups SET status=?, condition_json=? WHERE id=?",
                    ("active" if i == 65 else "expired", json.dumps(cond_i), fid_i),
                )
                self.store._conn.commit()
            prev_id = fid_i
            last_id = fid_i
        acct_c = self.store.get_lifetime_delivery_account(self.store.get_followup(last_id, ctx=self.ctx), ctx=self.ctx)
        self.assertFalse(acct_c.lineage_complete)
        self.assertTrue(acct_c.exhausted)

        # (d) Legacy same-key history on an ancestor is traversed in a clean store (Gen1=6 + Gen2=4 sharing dk-legacy -> Gen3 dk-new = 10!)
        with tempfile.TemporaryDirectory() as td_leg:
            leg_store = BridgeStore(Path(td_leg) / "leg.db", astakos_client=self.astakos)
            try:
                def _mk_leg(fid: str, pred: str | None = None) -> str:
                    _insert_fact(
                        self.mem_db, fact_id=fid, profile_id=self.profile_id, slot_key=f"slot.{fid}",
                        structured_value={"followup_v1": {"category": "reply", "status": "scheduled"}},
                        content=f"Legacy fact {fid}", valid_from=utc_now(t0), created_at=utc_now(t0),
                    )
                    cond = {"category": "reply"}
                    if pred:
                        cond["predecessor_followup_id"] = pred
                    res = leg_store.create_followup(
                        ctx=self.ctx, fact_id=fid, title=f"Legacy {fid}", trigger_kind="scheduled_recheck",
                        next_eval_at=utc_now(t_due), delivery_channel="telegram", timezone_name="Europe/Athens",
                        condition=cond, max_sends=1, actor="m5_policy", astakos_client=self.astakos, now=t0,
                    )
                    self.assertEqual(res["status"], "created", res)
                    return res["id"]

                leg1 = _mk_leg("f_ls_1")
                leg2 = _mk_leg("f_ls_2")
                leg3 = _mk_leg("f_ls_3", pred=leg2)
                with leg_store._lock:
                    leg_store._conn.execute("UPDATE followups SET status='expired', dedup_key='dk-legacy', sends_count=6, max_sends=6 WHERE id=?", (leg1,))
                    leg_store._conn.execute("UPDATE followups SET status='expired', dedup_key='dk-legacy', sends_count=4, max_sends=4 WHERE id=?", (leg2,))
                    leg_store._conn.execute("UPDATE followups SET dedup_key='dk-new', sends_count=0, max_sends=1 WHERE id=?", (leg3,))
                    leg_store._conn.commit()
                acct_l = leg_store.get_lifetime_delivery_account(leg_store.get_followup(leg3, ctx=self.ctx), ctx=self.ctx)
                self.assertTrue(acct_l.lineage_complete)
                self.assertEqual(acct_l.committed_sends, 10)
                self.assertTrue(acct_l.exhausted)
            finally:
                leg_store.close()

    def test_carried_forward_check_at_race_converges_in_both_orderings(self) -> None:
        """Carried-forward check_at reschedule converges whether Reconciler runs with/without grant before CandidateProcessor."""
        from dataclasses import replace as _dc_replace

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
        now0 = datetime(2026, 12, 17, 10, 0, tzinfo=timezone.utc)
        proc = CandidateProcessor(cfg, interactive_ctx, self.store, adapter, clock=lambda: now0)
        proc.set_policy(LEVELS["enroll"])

        for tag in ("a1", "a2"):
            _insert_fact(
                self.mem_db, fact_id=f"f_cf_{tag}_1", profile_id=self.profile_id, slot_key=f"ep.cf.{tag}",
                structured_value={"followup_v1": {
                    "category": "appointment", "status": "scheduled", "responsibility": "owner",
                    "episode_key": f"ep_cf_{tag}", "start_at": "2026-12-19",
                    "check_at": "2026-12-18T16:00:00+00:00",
                }},
                content=f"Tournament {tag} Dec 19", valid_from=utc_now(now0),
                observed_at=utc_now(now0), created_at=utc_now(now0), log_action="ADD",
            )
        proc.tick()
        by_slot = {f["bound_slot_key"]: f for f in self.store.list_followups(ctx=self.ctx)}
        fu_a1, fu_a2 = by_slot["ep.cf.a1"], by_slot["ep.cf.a2"]
        sent_at = datetime(2026, 12, 18, 16, 5, tzinfo=timezone.utc)
        self._record_sent(fu_a1["id"], "f_cf_a1_1", sent_at, rev=1, msg_id="tg-cf-a1")
        self._record_sent(fu_a2["id"], "f_cf_a2_1", sent_at, rev=1, msg_id="tg-cf-a2")

        # Update BOTH to Dec 26 carrying forward unchanged stale check_at
        t_resch = datetime(2026, 12, 18, 17, 0, tzinfo=timezone.utc)
        for tag in ("a1", "a2"):
            with closing(sqlite3.connect(str(self.mem_db))) as c:
                c.execute(f"UPDATE facts SET status='superseded', superseded_by='f_cf_{tag}_2', superseded_by_ids_json='[\"f_cf_{tag}_2\"]' WHERE id='f_cf_{tag}_1'")
                c.commit()
            _insert_fact(
                self.mem_db, fact_id=f"f_cf_{tag}_2", profile_id=self.profile_id, slot_key=f"ep.cf.{tag}",
                structured_value={"followup_v1": {
                    "category": "appointment", "status": "scheduled", "responsibility": "owner",
                    "episode_key": f"ep_cf_{tag}", "start_at": "2026-12-26",
                    "check_at": "2026-12-18T16:00:00+00:00",
                }},
                content=f"Tournament {tag} moved to Dec 26", revision=2,
                valid_from=utc_now(t_resch), observed_at=utc_now(t_resch), created_at=utc_now(t_resch), log_action="UPDATE",
            )

        # Ordering A1: Reconciler WITH candidate_grant defers cleanly
        grant = fu_a1["condition"]["bridge_m5_grant"]
        self.reconciler.reconcile(ctx=_dc_replace(self.ctx, candidate_grant=grant), now=t_resch)
        self.assertEqual(self.store.get_followup(fu_a1["id"], ctx=self.ctx)["status"], "active")
        # Ordering A2: Reconciler WITHOUT candidate_grant moves fu_a2 to needs_recheck (NOT leaving stale Dec 19 expiry active!)
        self.reconciler.reconcile(ctx=self.ctx, now=t_resch)
        self.assertEqual(self.store.get_followup(fu_a2["id"], ctx=self.ctx)["status"], "needs_recheck")
        self.assertEqual(self.store.get_followup(fu_a2["id"], ctx=self.ctx)["bound_fact_id"], "f_cf_a2_2")

        # Now CandidateProcessor ticks -> BOTH A1 and A2 converge to active, rearmed Dec 26!
        proc.clock = lambda: t_resch + timedelta(minutes=2)
        proc.tick()
        for fid, exp_fact in ((fu_a1["id"], "f_cf_a1_2"), (fu_a2["id"], "f_cf_a2_2")):
            row = self.store.get_followup(fid, ctx=self.ctx)
            self.assertEqual(row["status"], "active", f"{fid} failed to converge: {row}")
            self.assertEqual(row["bound_fact_id"], exp_fact)
            self.assertEqual((row["sends_count"], row["max_sends"]), (1, 2))
            self.assertEqual(row["condition"].get("event_delivery_expiry"), "2026-12-25T22:00:00+00:00")
            self.assertEqual(row["condition"].get("event_policy_expiry"), "2026-12-26T22:00:00+00:00")
            self.assertGreater(datetime.fromisoformat(row["next_eval_at_utc"]), t_resch)

    def _build_origin_main_legacy_db(self, target_dir: Path) -> Dict[str, Any]:
        """Generate a real SQLite schema-v6 database using the immutable legacy v0.1.0-rc.1 BridgeStore code."""
        import os
        import shutil
        import subprocess
        import sys
        import tarfile

        legacy_commit = "7874b5546acc9f2281f66cdd94f27c6ad4798eec"
        legacy_src_env = os.environ.get("ASTAKOS_LEGACY_BRIDGE_SRC")
        if legacy_src_env:
            legacy_src = Path(legacy_src_env)
            if not (legacy_src / "astakos_followup_bridge" / "bridge_store.py").is_file():
                raise FileNotFoundError(
                    f"ASTAKOS_LEGACY_BRIDGE_SRC missing astakos_followup_bridge/bridge_store.py: {legacy_src}"
                )
        else:
            repo_root = Path(__file__).resolve().parent.parent
            archive_dir = target_dir / "origin_main_src"
            archive_dir.mkdir(parents=True, exist_ok=True)
            tar_path = target_dir / "origin_main.tar"
            subprocess.run(
                ["git", "-C", str(repo_root), "archive", "--format=tar", "-o", str(tar_path), legacy_commit, "astakos_followup_bridge"],
                check=True,
            )
            with tarfile.open(tar_path, "r:") as tf:
                tf.extractall(archive_dir)
            legacy_src = archive_dir

        legacy_mem_db = target_dir / "legacy_mem.db"
        _create_astakos_db(legacy_mem_db)
        t0 = datetime(2026, 12, 10, 9, 0, tzinfo=timezone.utc)
        for tag in ("ev", "msg", "openunc", "multi", "mix"):
            _insert_fact(
                legacy_mem_db,
                fact_id=f"f_{tag}",
                profile_id="prof-life",
                owner_user_id="owner-1",
                visibility="user_private",
                applicable_channel="telegram",
                origin_channel="telegram",
                slot_key=f"ep.{tag}",
                content=f"Legacy case {tag}",
                revision=1,
                valid_from=utc_now(t0),
                observed_at=utc_now(t0),
                created_at=utc_now(t0),
            )
        _insert_fact(
            legacy_mem_db,
            fact_id="f_ev_succ",
            profile_id="prof-life",
            owner_user_id="owner-1",
            visibility="user_private",
            applicable_channel="telegram",
            origin_channel="telegram",
            slot_key="ep.ev",
            content="Legacy case ev rescheduled",
            revision=2,
            valid_from=utc_now(datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc)),
            observed_at=utc_now(datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc)),
            created_at=utc_now(datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc)),
        )

        db_path = target_dir / "legacy_origin_main.db"
        meta_path = target_dir / "legacy_meta.json"
        script = r"""
import json, sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from astakos_followup_bridge.authz_bridge import AstakosReadOnlyClient, BridgeAccessContext
from astakos_followup_bridge.bridge_store import BridgeStore, utc_now

db_path = Path(sys.argv[2])
mem_db_path = Path(sys.argv[3])
meta_path = Path(sys.argv[4])
astakos = AstakosReadOnlyClient(mem_db_path)
store = BridgeStore(db_path, astakos_client=astakos)
ctx = BridgeAccessContext(
    profile_id="prof-life",
    owner_user_id="owner-1",
    verified_channel="telegram",
    origin_channel="telegram",
)
t0 = datetime(2026, 12, 10, 9, 0, tzinfo=timezone.utc)

def _seed_uncertain(tag, dk, sends_before, extra_unc=False):
    fu = store.create_followup(
        ctx=ctx,
        fact_id=f"f_{tag}",
        title=f"Legacy {tag}",
        trigger_kind="scheduled_recheck",
        next_eval_at=utc_now(t0),
        delivery_channel="telegram",
        timezone_name="Europe/Athens",
        max_sends=1,
        dedup_key=dk,
        initial_status="active",
        astakos_client=astakos,
        now=t0,
        condition={"recipient": "telegram:555000111"},
    )
    assert fu["status"] == "created", fu
    fid = fu["id"]
    with store._lock:
        store._conn.execute(
            "UPDATE followups SET status='uncertain_sent', sends_count=?, updated_at_utc=? WHERE id=?",
            (sends_before, utc_now(t0 + timedelta(minutes=5)), fid),
        )
        store._conn.execute(
            '''INSERT INTO delivery_attempts (
                   attempt_id, followup_id, idempotency_key, bound_fact_id, bound_revision,
                   target_channel, target_recipient, status, created_at_utc, worker_id, lease_generation
               ) VALUES (?, ?, ?, ?, 1, 'telegram', 'telegram:555000111', 'uncertain', ?, 'w-old', 1)''',
            (f"att_{tag}_1", fid, f"idem_{tag}_1", f"f_{tag}", utc_now(t0 + timedelta(minutes=1))),
        )
        if extra_unc:
            store._conn.execute(
                '''INSERT INTO delivery_attempts (
                       attempt_id, followup_id, idempotency_key, bound_fact_id, bound_revision,
                       target_channel, target_recipient, status, created_at_utc, worker_id, lease_generation
                   ) VALUES (?, ?, ?, ?, 1, 'telegram', 'telegram:555000111', 'uncertain', ?, 'w-old', 2)''',
                (f"att_{tag}_2", fid, f"idem_{tag}_2", f"f_{tag}", utc_now(t0 + timedelta(minutes=2))),
            )
        store._conn.commit()
    return fid

# (a) evidence_id-backed confirm_sent under origin/main (8 + 1 = 9 committed, 1 stale uncertain row)
fid_ev = _seed_uncertain("ev", "dk-leg-ev", 8)
ev = store.record_late_delivery_evidence(
    attempt_id="att_ev_1",
    ctx=ctx,
    worker_id="w-old",
    lease_generation=1,
    evidence_kind="late_confirmed_receipt",
    message_id="tg-leg-ev-9",
    target_recipient="telegram:555000111",
    observed_at=t0 + timedelta(minutes=10),
    now=t0 + timedelta(minutes=10),
)
assert ev["status"] == "recorded", ev
res_ev = store.resolve_uncertain_delivery(
    fid_ev, ctx=ctx, resolution="confirm_sent", evidence_id=ev["evidence_id"],
    now=t0 + timedelta(minutes=11),
)
assert res_ev["status"] == "resolved", res_ev

# (b) direct message_id-backed confirm_sent under origin/main (8 + 1 = 9 committed, 1 stale uncertain row)
fid_msg = _seed_uncertain("msg", "dk-leg-msg", 8)
res_msg = store.resolve_uncertain_delivery(
    fid_msg, ctx=ctx, resolution="confirm_sent", message_id="tg-leg-msg-9",
    now=t0 + timedelta(minutes=11),
)
assert res_msg["status"] == "resolved", res_msg

# (c) genuinely unresolved uncertain_sent (must remain reserved!)
fid_open_unc = _seed_uncertain("openunc", "dk-leg-open", 8)

# (d) ambiguous multi-uncertain without evidence_id (must fail closed!)
fid_multi = _seed_uncertain("multi", "dk-leg-multi", 8, extra_unc=True)
res_multi = store.resolve_uncertain_delivery(
    fid_multi, ctx=ctx, resolution="confirm_sent", message_id="tg-leg-multi-9",
    now=t0 + timedelta(minutes=11),
)
assert res_multi["status"] == "resolved", res_multi

# (e) evidence_id settled att_mix_1 PLUS unrelated uncertain att_mix_2 (ONLY att_mix_1 may settle!)
fid_mix = _seed_uncertain("mix", "dk-leg-mix", 8, extra_unc=True)
ev_mix = store.record_late_delivery_evidence(
    attempt_id="att_mix_1",
    ctx=ctx,
    worker_id="w-old",
    lease_generation=1,
    evidence_kind="late_confirmed_receipt",
    message_id="tg-leg-mix-9",
    target_recipient="telegram:555000111",
    observed_at=t0 + timedelta(minutes=10),
    now=t0 + timedelta(minutes=10),
)
assert ev_mix["status"] == "recorded", ev_mix
res_mix = store.resolve_uncertain_delivery(
    fid_mix, ctx=ctx, resolution="confirm_sent", evidence_id=ev_mix["evidence_id"],
    now=t0 + timedelta(minutes=11),
)
assert res_mix["status"] == "resolved", res_mix

store.close()
astakos.close()
meta_path.write_text(json.dumps({
    "db_path": str(db_path),
    "mem_db_path": str(mem_db_path),
    "fid_ev": fid_ev,
    "ev_id": ev["evidence_id"],
    "fid_msg": fid_msg,
    "fid_open_unc": fid_open_unc,
    "fid_multi": fid_multi,
    "fid_mix": fid_mix,
    "ev_mix_id": ev_mix["evidence_id"],
}), encoding="utf-8")
"""
        subprocess.run(
            [sys.executable, "-c", script, str(legacy_src), str(db_path), str(legacy_mem_db), str(meta_path)],
            check=True,
        )
        return json.loads(meta_path.read_text(encoding="utf-8"))

    def test_legacy_origin_main_receipt_compatibility_startup_replay_and_negative_controls(self) -> None:
        """origin/main DBs with settled legacy uncertain rows never double-count; unresolved/ambiguous stay reserved."""
        import shutil
        from astakos_followup_bridge import (
            DeliveryRunner,
            NotificationRenderer,
            ParsedTransportResult,
            RecipientAuthorizer,
        )
        from astakos_followup_bridge.gate import SendGate, SendGatePolicy

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            meta = self._build_origin_main_legacy_db(td_path)
            raw_db = Path(meta["db_path"])
            replay_db = td_path / "legacy_replay.db"
            shutil.copy2(raw_db, replay_db)

            # Confirm raw origin/main DB REALLY left delivery_attempts at status='uncertain' with sends_count=9.
            with closing(sqlite3.connect(str(raw_db))) as c:
                for key in ("fid_ev", "fid_msg", "fid_multi", "fid_mix"):
                    sc = c.execute("SELECT sends_count, status FROM followups WHERE id=?", (meta[key],)).fetchone()
                    self.assertEqual((sc[0], sc[1]), (9, "completed"))
                self.assertEqual(
                    c.execute("SELECT status, message_id FROM delivery_attempts WHERE attempt_id='att_ev_1'").fetchone(),
                    ("uncertain", None),
                )
                self.assertEqual(
                    c.execute("SELECT status, message_id FROM delivery_attempts WHERE attempt_id='att_msg_1'").fetchone(),
                    ("uncertain", None),
                )

            leg_ctx = BridgeAccessContext(
                profile_id="prof-life", owner_user_id="owner-1",
                verified_channel="telegram", origin_channel="telegram",
            )

            # 1) Startup/upgrade compatibility on genuine origin/main DB.
            leg_astakos = AstakosReadOnlyClient(Path(meta["mem_db_path"]))
            leg_store = BridgeStore(raw_db, astakos_client=leg_astakos)
            try:
                # (a) evidence_id settled row healed without changing sends_count
                fu_ev = leg_store.get_followup(meta["fid_ev"], ctx=leg_ctx)
                self.assertEqual((fu_ev["status"], fu_ev["sends_count"]), ("completed", 9))
                acct_ev = leg_store.get_lifetime_delivery_account(fu_ev, ctx=leg_ctx)
                self.assertEqual((acct_ev.committed_sends, acct_ev.reserved_attempts, acct_ev.total_used, acct_ev.exhausted), (9, 0, 9, False))
                with leg_store._lock:
                    self.assertEqual(
                        leg_store._conn.execute("SELECT status, message_id FROM delivery_attempts WHERE attempt_id='att_ev_1'").fetchone()[:],
                        ("sent", "tg-leg-ev-9"),
                    )

                # (b) direct message_id settled row healed without changing sends_count
                fu_msg = leg_store.get_followup(meta["fid_msg"], ctx=leg_ctx)
                self.assertEqual((fu_msg["status"], fu_msg["sends_count"]), ("completed", 9))
                acct_msg = leg_store.get_lifetime_delivery_account(fu_msg, ctx=leg_ctx)
                self.assertEqual((acct_msg.committed_sends, acct_msg.reserved_attempts, acct_msg.total_used, acct_msg.exhausted), (9, 0, 9, False))
                with leg_store._lock:
                    self.assertEqual(
                        leg_store._conn.execute("SELECT status, message_id FROM delivery_attempts WHERE attempt_id='att_msg_1'").fetchone()[:],
                        ("sent", "tg-leg-msg-9"),
                    )

                # (c) genuinely unresolved uncertain_sent stays uncertain & reserved!
                fu_open = leg_store.get_followup(meta["fid_open_unc"], ctx=leg_ctx)
                self.assertEqual(fu_open["status"], "uncertain_sent")
                acct_open = leg_store.get_lifetime_delivery_account(fu_open, ctx=leg_ctx)
                self.assertEqual((acct_open.committed_sends, acct_open.reserved_attempts, acct_open.total_used, acct_open.exhausted), (8, 1, 9, False))
                with leg_store._lock:
                    self.assertEqual(
                        leg_store._conn.execute("SELECT status FROM delivery_attempts WHERE attempt_id='att_openunc_1'").fetchone()[0],
                        "uncertain",
                    )

                # (d) ambiguous multi-uncertain without evidence_id stays reserved (fail closed!)
                fu_multi = leg_store.get_followup(meta["fid_multi"], ctx=leg_ctx)
                acct_multi = leg_store.get_lifetime_delivery_account(fu_multi, ctx=leg_ctx)
                self.assertEqual((acct_multi.committed_sends, acct_multi.reserved_attempts, acct_multi.total_used, acct_multi.exhausted), (9, 2, 11, True))
                with leg_store._lock:
                    statuses = [r[0] for r in leg_store._conn.execute(
                        "SELECT status FROM delivery_attempts WHERE followup_id=? ORDER BY attempt_id", (meta["fid_multi"],)
                    ).fetchall()]
                    self.assertEqual(statuses, ["uncertain", "uncertain"])

                # (e) evidence_id settled att_mix_1 ONLY; unrelated att_mix_2 stays uncertain & reserved!
                fu_mix = leg_store.get_followup(meta["fid_mix"], ctx=leg_ctx)
                acct_mix = leg_store.get_lifetime_delivery_account(fu_mix, ctx=leg_ctx)
                self.assertEqual((acct_mix.committed_sends, acct_mix.reserved_attempts, acct_mix.total_used, acct_mix.exhausted), (9, 1, 10, True))
                with leg_store._lock:
                    self.assertEqual(
                        leg_store._conn.execute("SELECT status, message_id FROM delivery_attempts WHERE attempt_id='att_mix_1'").fetchone()[:],
                        ("sent", "tg-leg-mix-9"),
                    )
                    self.assertEqual(
                        leg_store._conn.execute("SELECT status, message_id FROM delivery_attempts WHERE attempt_id='att_mix_2'").fetchone()[:],
                        ("uncertain", None),
                    )

                # Prove legitimate 10th send succeeds and 11th is refused on successor of (a)
                t_now = datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc)
                succ_ev = leg_store.create_followup(
                    ctx=leg_ctx,
                    fact_id="f_ev_succ",
                    title="Legacy ev 10th", trigger_kind="scheduled_recheck",
                    next_eval_at=utc_now(t_now), delivery_channel="telegram",
                    timezone_name="Europe/Athens", max_sends=1,
                    dedup_key="dk-leg-ev", initial_status="active",
                    astakos_client=leg_astakos, now=t_now,
                    condition={"recipient": "telegram:555000111", "predecessor_followup_id": meta["fid_ev"]},
                )
                self.assertEqual(succ_ev["status"], "created", succ_ev)

                sent_calls: List[str] = []

                class _SeqTransport:
                    def send(self_t, *, target: str, message: str, channel: str, idempotency_key: str, timeout_seconds: int = 120):
                        sent_calls.append(idempotency_key)
                        return ParsedTransportResult(outcome="sent", message_id=f"tg-10-{len(sent_calls)}")

                gate_policy = SendGatePolicy(
                    timezone="Europe/Athens",
                    quiet_start_hour=0, quiet_end_hour=0,
                )
                gate = SendGate(leg_store, policy=gate_policy)
                recip_auth = RecipientAuthorizer({("owner-1", "telegram"): "telegram:555000111"})
                runner = DeliveryRunner(
                    leg_store, leg_astakos, gate, NotificationRenderer(), recip_auth,
                    _SeqTransport(), live_delivery_enabled=True,
                )
                r10 = runner.deliver_followup(succ_ev["id"], ctx=leg_ctx, worker_id="w-10", now=t_now)
                self.assertEqual(r10.status, "sent", r10)
                self.assertEqual(len(sent_calls), 1)
                self.assertEqual(
                    leg_store.get_lifetime_delivery_account(leg_store.get_followup(succ_ev["id"], ctx=leg_ctx), ctx=leg_ctx).total_used,
                    10,
                )

                # 11th attempt must be refused (lifetime ceiling = 10)
                t_11 = t_now + timedelta(hours=3)
                with leg_store._lock:
                    leg_store._conn.execute(
                        "UPDATE followups SET max_sends=15, next_eval_at_utc=? WHERE id=?",
                        (utc_now(t_11), succ_ev["id"]),
                    )
                    leg_store._conn.commit()
                r11 = runner.deliver_followup(succ_ev["id"], ctx=leg_ctx, worker_id="w-11", now=t_11)
                self.assertNotEqual(r11.status, "sent", r11)
                self.assertEqual(len(sent_calls), 1)
            finally:
                leg_store.close()
                leg_astakos.close()

            # 2) Idempotent confirmation replay on unhealed legacy rows (without incrementing sends_count).
            rep_store = BridgeStore(replay_db)
            try:
                # Re-stage the exact unhealed origin/main state on att_ev_1 & att_msg_1 to test replay path directly.
                with rep_store._lock:
                    rep_store._conn.execute(
                        "UPDATE delivery_attempts SET status='uncertain', message_id=NULL WHERE attempt_id IN ('att_ev_1', 'att_msg_1')"
                    )
                    rep_store._conn.commit()

                # Conflict replay must fail closed
                conf = rep_store.resolve_uncertain_delivery(
                    meta["fid_ev"], ctx=leg_ctx, resolution="confirm_sent",
                    message_id="tg-WRONG-id", now=datetime(2026, 12, 12, 11, 0, tzinfo=timezone.utc),
                )
                self.assertEqual((conf["status"], conf["reason"]), ("rejected", "receipt_conflict"))

                # Valid evidence_id replay settles att_ev_1 atomically with sends_count unchanged
                rep_ev = rep_store.resolve_uncertain_delivery(
                    meta["fid_ev"], ctx=leg_ctx, resolution="confirm_sent",
                    evidence_id=meta["ev_id"], now=datetime(2026, 12, 12, 11, 1, tzinfo=timezone.utc),
                )
                self.assertEqual(rep_ev["status"], "already_resolved")
                self.assertEqual(rep_ev["sends_count"], 9)
                self.assertEqual(rep_ev.get("settled_attempt_id"), "att_ev_1")

                # Valid message_id replay settles att_msg_1 atomically with sends_count unchanged
                rep_msg = rep_store.resolve_uncertain_delivery(
                    meta["fid_msg"], ctx=leg_ctx, resolution="confirm_sent",
                    message_id="tg-leg-msg-9", now=datetime(2026, 12, 12, 11, 1, tzinfo=timezone.utc),
                )
                self.assertEqual(rep_msg["status"], "already_resolved")
                self.assertEqual(rep_msg["sends_count"], 9)
                self.assertEqual(rep_msg.get("settled_attempt_id"), "att_msg_1")

                with rep_store._lock:
                    self.assertEqual(
                        rep_store._conn.execute("SELECT status, message_id FROM delivery_attempts WHERE attempt_id='att_ev_1'").fetchone()[:],
                        ("sent", "tg-leg-ev-9"),
                    )
                    self.assertEqual(
                        rep_store._conn.execute("SELECT status, message_id FROM delivery_attempts WHERE attempt_id='att_msg_1'").fetchone()[:],
                        ("sent", "tg-leg-msg-9"),
                    )
            finally:
                rep_store.close()

    def test_lifetime_delivery_account_enforces_persisted_authorization(self) -> None:
        """Foreign/unverified/cross-profile/channel-mismatched callers fail closed and cannot spoof mapping fields."""
        t0 = datetime(2026, 12, 10, 9, 0, tzinfo=timezone.utc)
        _insert_fact(
            self.mem_db,
            fact_id="f_auth_acct",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="user_private",
            applicable_channel="telegram",
            origin_channel="telegram",
            slot_key="ep.auth_acct",
            content="Private telegram followup",
            valid_from=utc_now(t0),
            observed_at=utc_now(t0),
            created_at=utc_now(t0),
        )
        created = self.store.create_followup(
            ctx=self.ctx,
            fact_id="f_auth_acct",
            title="Private TG followup",
            trigger_kind="scheduled_recheck",
            delivery_channel="telegram",
            timezone_name="Europe/Athens",
            next_eval_at=utc_now(t0 + timedelta(days=2)),
            max_sends=1,
            dedup_key="dk-auth-acct",
            initial_status="active",
            astakos_client=self.astakos,
            now=t0,
            condition={"recipient": "telegram:555000111"},
        )
        self.assertEqual(created["status"], "created")
        fid = created["id"]
        with self.store._lock:
            self.store._conn.execute("UPDATE followups SET sends_count = 3 WHERE id = ?", (fid,))
            self.store._conn.commit()
        persisted = self.store.get_followup(fid, ctx=self.ctx)
        assert persisted is not None

        # Authorized caller sees exact persisted count.
        ok_acct = self.store.get_lifetime_delivery_account(persisted, ctx=self.ctx)
        self.assertTrue(ok_acct.lineage_complete)
        self.assertEqual(ok_acct.committed_sends, 3)
        self.assertEqual(ok_acct.total_used, 3)
        self.assertEqual(self.store.get_cumulative_lifetime_sends(persisted, ctx=self.ctx), 3)

        # Spoofed caller-supplied mapping fields cannot override persisted DB row.
        spoofed = dict(persisted)
        spoofed["dedup_key"] = "dk-nonexistent"
        spoofed["owner_user_id"] = "foreign-owner"
        spoofed["condition"] = {}
        spoofed["condition_json"] = "{}"
        sp_acct = self.store.get_lifetime_delivery_account(spoofed, ctx=self.ctx)
        self.assertTrue(sp_acct.lineage_complete)
        self.assertEqual(sp_acct.committed_sends, 3)

        denied_ctxs = [
            BridgeAccessContext(profile_id=self.profile_id, owner_user_id="foreign-owner", verified_channel=None, origin_channel="telegram"),
            BridgeAccessContext(profile_id=self.profile_id, owner_user_id="foreign-owner", verified_channel="telegram", origin_channel="telegram"),
            BridgeAccessContext(profile_id=self.profile_id, owner_user_id="owner_1", verified_channel=None, origin_channel="telegram"),
            BridgeAccessContext(profile_id="other-profile", owner_user_id="owner_1", verified_channel="telegram", origin_channel="telegram"),
            BridgeAccessContext(profile_id=self.profile_id, owner_user_id="owner_1", verified_channel="desktop", origin_channel="desktop"),
        ]
        from astakos_followup_bridge.bridge_store import LIFETIME_MAX_SENDS
        for bad_ctx in denied_ctxs:
            acct = self.store.get_lifetime_delivery_account(persisted, ctx=bad_ctx)
            self.assertFalse(acct.lineage_complete)
            self.assertTrue(acct.exhausted)
            self.assertEqual(acct.followup_ids, ())
            self.assertEqual((acct.committed_sends, acct.reserved_attempts, acct.total_used), (0, 0, 0))
            self.assertGreaterEqual(self.store.get_cumulative_lifetime_sends(persisted, ctx=bad_ctx), LIFETIME_MAX_SENDS)

        # Explicit channel mismatch fails closed too.
        ch_acct = self.store.get_lifetime_delivery_account(persisted, ctx=self.ctx, channel="desktop")
        self.assertFalse(ch_acct.lineage_complete)
        self.assertEqual(ch_acct.followup_ids, ())

    def test_existing_same_id_drift_reconciles_before_expiry_without_livelock(self) -> None:
        """Already-drifted active bound facts reconcile/rebind cleanly before expiry instead of looping forever."""
        t0 = datetime(2026, 12, 10, 9, 0, tzinfo=timezone.utc)
        for label, deadline_dt, valid_until_dt, policy_exp_dt in (
            ("deadline", t0 + timedelta(days=2), None, None),
            ("valid_until", None, t0 + timedelta(days=2), None),
            ("event_policy", None, None, t0 + timedelta(days=2)),
        ):
            fact_id = f"f_drift_exp_{label}"
            _insert_fact(
                self.mem_db,
                fact_id=fact_id,
                profile_id=self.profile_id,
                owner_user_id="owner_1",
                visibility="user_private",
                applicable_channel="telegram",
                origin_channel="telegram",
                slot_key=f"ep.drift_{label}",
                content=f"Drift expiry {label} v1",
                valid_from=utc_now(t0),
                valid_until=utc_now(valid_until_dt) if valid_until_dt is not None else None,
                observed_at=utc_now(t0),
                created_at=utc_now(t0),
            )
            cond: Dict[str, Any] = {"recipient": "telegram:555000111"}
            if policy_exp_dt is not None:
                cond["event_policy_expiry"] = utc_now(policy_exp_dt)
            created = self.store.create_followup(
                ctx=self.ctx,
                fact_id=fact_id,
                title=f"Drift {label}",
                trigger_kind="deadline_no_reply" if deadline_dt is not None else "scheduled_recheck",
                delivery_channel="telegram",
                timezone_name="Europe/Athens",
                next_eval_at=utc_now(t0 + timedelta(days=1)),
                deadline=utc_now(deadline_dt) if deadline_dt is not None else None,
                max_sends=1,
                dedup_key=f"dk-drift-{label}",
                initial_status="active",
                astakos_client=self.astakos,
                now=t0,
                condition=cond,
            )
            self.assertEqual(created["status"], "created", created)
            fid = created["id"]

            # Simulate an in-place Memory revision & content update before reconciliation runs past expiry.
            new_sha_content = f"Drift expiry {label} v2"
            with closing(sqlite3.connect(str(self.mem_db))) as mc:
                mc.execute(
                    "UPDATE facts SET revision = 2, content = ?, updated_at = ? WHERE id = ?",
                    (new_sha_content, utc_now(t0 + timedelta(hours=12)), fact_id),
                )
                mc.commit()

            t_past = t0 + timedelta(days=3)
            rep1 = self.reconciler.reconcile(ctx=self.ctx, now=t_past)
            self.assertEqual(rep1.errors, [], f"{label} pass 1 errors: {rep1.errors}")
            row1 = self.store.get_followup(fid, ctx=self.ctx)
            if label == "valid_until":
                self.assertEqual(row1["status"], "expired", f"{label} should expire cleanly against fresh snapshot")
            else:
                self.assertEqual(int(row1["bound_revision"]), 2, f"{label} binding should refresh on pass 1")
                rep2 = self.reconciler.reconcile(ctx=self.ctx, now=t_past)
                self.assertEqual(rep2.errors, [], f"{label} pass 2 errors: {rep2.errors}")
                row2 = self.store.get_followup(fid, ctx=self.ctx)
                self.assertEqual(row2["status"], "expired", f"{label} should expire cleanly after drift refresh")

    def test_sweep_preserves_expired_tracked_unscoped_fact_for_reschedule(self) -> None:
        """With automatic_include_unscoped=False, expired tracked unscoped lineages become stale (not revoked)."""
        settings = {
            "owner_id": "owner_1", "channel": "telegram", "recipient": "555000111", "cron_enabled": True,
            "automatic_detection": True, "automatic_creation": True, "automatic_enrollment": True,
            "automatic_include_unscoped": False, "automatic_recheck_hours": {"appointment": 24},
        }
        cfg = Companion.load(self.home, lambda k, d=None: settings.get(k, d))
        interactive_ctx = cfg.interactive_context(
            "telegram", "dm", "555000111", "agent:main:telegram:dm:555000111", "555000111"
        )
        adapter = _MiniMemoryAdapter(self.mem_db, self.astakos)
        now0 = datetime(2026, 12, 10, 9, 0, tzinfo=timezone.utc)
        cur_now = [now0]
        proc = CandidateProcessor(cfg, interactive_ctx, self.store, adapter, clock=lambda: cur_now[0])
        proc.set_policy(LEVELS["enroll"])

        # Seed a scoped fact and an unrelated unscoped fact (which must remain ignored).
        _insert_fact(
            self.mem_db, fact_id="f_sc_unrel", profile_id=self.profile_id,
            applicable_channel=None, slot_key="ep.unrelated_unscoped",
            structured_value={"followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_unrel_unscoped", "start_at": "2026-12-15",
            }},
            content="Unrelated unscoped appt", valid_from=utc_now(now0),
            observed_at=utc_now(now0), created_at=utc_now(now0), log_action="ADD",
        )
        _insert_fact(
            self.mem_db, fact_id="f_sc_1", profile_id=self.profile_id,
            applicable_channel="telegram", slot_key="ep.sc_to_unsc",
            structured_value={"followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_sc_to_unsc", "start_at": "2026-12-11",
            }},
            content="Scoped appt Dec 11", valid_from=utc_now(now0),
            observed_at=utc_now(now0), created_at=utc_now(now0), log_action="ADD",
        )
        proc.tick()
        old_fu = next(f for f in self.store.list_followups(ctx=self.ctx) if f["bound_fact_id"] == "f_sc_1")
        self.assertFalse(any(f["bound_fact_id"] == "f_sc_unrel" for f in self.store.list_followups(ctx=self.ctx)))

        # Supersede scoped fact with an unscoped replacement.
        with closing(sqlite3.connect(str(self.mem_db))) as c:
            c.execute("UPDATE facts SET status='superseded', superseded_by='f_sc_2', superseded_by_ids_json='[\"f_sc_2\"]' WHERE id='f_sc_1'")
            c.commit()
        _insert_fact(
            self.mem_db, fact_id="f_sc_2", profile_id=self.profile_id,
            applicable_channel=None, slot_key="ep.sc_to_unsc", revision=2,
            structured_value={"followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_sc_to_unsc", "start_at": "2026-12-11",
            }},
            content="Unscoped appt Dec 11", valid_from=utc_now(now0),
            observed_at=utc_now(now0 + timedelta(hours=1)), created_at=utc_now(now0 + timedelta(hours=1)), log_action="UPDATE",
        )
        cur_now[0] = now0 + timedelta(hours=1)
        proc.tick()
        self.assertEqual(self.store.get_followup(old_fu["id"], ctx=self.ctx)["bound_fact_id"], "f_sc_2")

        # Expire after event_policy boundary (end of Dec 11 Athens), then run sweep.
        self._record_sent(old_fu["id"], "f_sc_2", now0 + timedelta(hours=2), rev=2, msg_id="tg-sc-1")
        cur_now[0] = datetime(2026, 12, 12, 2, 0, tzinfo=timezone.utc)
        self.reconciler.reconcile(ctx=self.ctx, now=cur_now[0])
        self.assertEqual(self.store.get_followup(old_fu["id"], ctx=self.ctx)["status"], "expired")
        proc.tick()
        with self.store._lock:
            case_row = self.store._conn.execute(
                "SELECT decision FROM candidate_cases WHERE followup_id = ?", (old_fu["id"],)
            ).fetchone()
        self.assertIsNotNone(case_row)
        self.assertEqual(case_row["decision"], "stale", "expired tracked unscoped case must stay stale, not revoked")

        # Future scoped reschedule creates a bounded successor cleanly.
        t_resch = datetime(2026, 12, 12, 9, 0, tzinfo=timezone.utc)
        with closing(sqlite3.connect(str(self.mem_db))) as c:
            c.execute("UPDATE facts SET status='superseded', superseded_by='f_sc_3', superseded_by_ids_json='[\"f_sc_3\"]' WHERE id='f_sc_2'")
            c.commit()
        _insert_fact(
            self.mem_db, fact_id="f_sc_3", profile_id=self.profile_id,
            applicable_channel="telegram", slot_key="ep.sc_to_unsc", revision=3,
            structured_value={"followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_sc_to_unsc", "start_at": "2026-12-20",
            }},
            content="Scoped appt rescheduled Dec 20", valid_from=utc_now(t_resch),
            observed_at=utc_now(t_resch), created_at=utc_now(t_resch), log_action="UPDATE",
        )
        cur_now[0] = t_resch
        proc.tick()
        succs = [f for f in self.store.list_followups(ctx=self.ctx) if f["bound_fact_id"] == "f_sc_3" and f["status"] == "active"]
        self.assertEqual(len(succs), 1, "post-expiry scoped reschedule must create a successor")
        self.assertFalse(any(f["bound_fact_id"] == "f_sc_unrel" for f in self.store.list_followups(ctx=self.ctx)))

    def test_text_only_drift_hold_does_not_auto_reactivate_without_schedule_change(self) -> None:
        """A REBOUND_UPDATE needs_recheck without a changed schedule or new explicit check stays held."""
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
            self.mem_db, fact_id="f_txt_1", profile_id=self.profile_id, slot_key="ep.txt_hold",
            structured_value={"followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_txt_hold", "start_at": "2026-12-20",
            }},
            content="Appt Dec 20 room A", valid_from=utc_now(now0),
            observed_at=utc_now(now0), created_at=utc_now(now0), log_action="ADD",
        )
        proc.tick()
        fu = next(f for f in self.store.list_followups(ctx=self.ctx) if f["bound_fact_id"] == "f_txt_1")

        # Text-only replacement with IDENTICAL start_at and no explicit check_at -> reconciler emits REBOUND_UPDATE needs_recheck.
        with closing(sqlite3.connect(str(self.mem_db))) as c:
            c.execute("UPDATE facts SET status='superseded', superseded_by='f_txt_2', superseded_by_ids_json='[\"f_txt_2\"]' WHERE id='f_txt_1'")
            c.commit()
        _insert_fact(
            self.mem_db, fact_id="f_txt_2", profile_id=self.profile_id, slot_key="ep.txt_hold", revision=2,
            structured_value={"followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_txt_hold", "start_at": "2026-12-20",
            }},
            content="Appt Dec 20 room A updated note", valid_from=utc_now(now0),
            observed_at=utc_now(now0 + timedelta(minutes=10)), created_at=utc_now(now0 + timedelta(minutes=10)), log_action="UPDATE",
        )
        self.reconciler.reconcile(ctx=self.ctx, now=now0 + timedelta(minutes=15))
        held = self.store.get_followup(fu["id"], ctx=self.ctx)
        self.assertEqual(held["status"], "needs_recheck")

        # CandidateProcessor MUST preserve needs_recheck because no schedule anchor or explicit check changed.
        proc.tick()
        still_held = self.store.get_followup(fu["id"], ctx=self.ctx)
        self.assertEqual(still_held["status"], "needs_recheck", "text-only drift hold must NOT auto-reactivate")

        # Positive control: a race-induced REBOUND_UPDATE whose replacement adds a new future
        # explicit check_at DOES recover cleanly to active.
        _insert_fact(
            self.mem_db, fact_id="f_chk_1", profile_id=self.profile_id, slot_key="ep.chk_recover",
            structured_value={"followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_chk_recover", "start_at": "2026-12-20",
            }},
            content="Appt Dec 20 room B", valid_from=utc_now(now0),
            observed_at=utc_now(now0), created_at=utc_now(now0), log_action="ADD",
        )
        proc.tick()
        fu_chk = next(f for f in self.store.list_followups(ctx=self.ctx) if f["bound_fact_id"] == "f_chk_1")
        with closing(sqlite3.connect(str(self.mem_db))) as c:
            c.execute("UPDATE facts SET status='superseded', superseded_by='f_chk_2', superseded_by_ids_json='[\"f_chk_2\"]' WHERE id='f_chk_1'")
            c.commit()
        _insert_fact(
            self.mem_db, fact_id="f_chk_2", profile_id=self.profile_id, slot_key="ep.chk_recover", revision=2,
            structured_value={"followup_v1": {
                "category": "appointment", "status": "scheduled", "responsibility": "owner",
                "episode_key": "ep_chk_recover", "start_at": "2026-12-20",
                "check_at": "2026-12-19T14:00:00+02:00",
            }},
            content="Appt Dec 20 check Dec 19 14:00", valid_from=utc_now(now0),
            observed_at=utc_now(now0 + timedelta(minutes=20)), created_at=utc_now(now0 + timedelta(minutes=20)), log_action="UPDATE",
        )
        self.reconciler.reconcile(ctx=self.ctx, now=now0 + timedelta(minutes=25))
        self.assertEqual(self.store.get_followup(fu_chk["id"], ctx=self.ctx)["status"], "needs_recheck")
        proc.tick()
        recovered = self.store.get_followup(fu_chk["id"], ctx=self.ctx)
        self.assertEqual(recovered["status"], "active", "new explicit future check_at must recover race-induced needs_recheck")


if __name__ == "__main__":
    unittest.main()
