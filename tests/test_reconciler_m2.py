"""Milestone M2 Reconciler tests: Astakos curator_log, lineage, temporal expiry, dependencies & authz."""

from __future__ import annotations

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
    Reconciler,
    canonical_profile_id,
    content_sha256,
)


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


def _insert_fact(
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
    slot_key: str = "slot.default",
    content: str = "Synthetic Astakos fact",
    status: str = "active",
    revision: int = 1,
    superseded_by: str | None = None,
    superseded_by_ids: list[str] | None = None,
    merged_from: list[str] | None = None,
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
                content, content_folded, status, superseded_by, superseded_by_ids_json,
                merged_from_json, revision, observed_at, valid_from, valid_until,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'fact', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                superseded_by,
                json.dumps(superseded_by_ids or []),
                json.dumps(merged_from or []),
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


def _append_curator_log(
    db_path: Path,
    *,
    profile_id: str,
    action: str,
    target_id: str,
    slot_key: str = "slot.default",
    ts: str = "2026-12-11T10:00:00+00:00",
    mutation_seq: int | None = None,
) -> int:
    conn = sqlite3.connect(str(db_path))
    try:
        cur = conn.execute(
            "INSERT INTO curator_log (ts, profile_id, session_id, action, target_id, slot_key, reason) VALUES (?, ?, '', ?, ?, ?, 'reconcile_test')",
            (ts, profile_id, action, target_id, slot_key),
        )
        if mutation_seq is not None:
            conn.execute(
                "INSERT OR REPLACE INTO schema_meta(key, value) VALUES ('mutation_seq', ?)",
                (str(mutation_seq),),
            )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


class M2ReconcilerTests(unittest.TestCase):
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
        self.ro = AstakosReadOnlyClient(self.astakos_db)
        self.addCleanup(self.ro.close)
        self.store = BridgeStore(self.bridge_db, astakos_client=self.ro)
        self.addCleanup(self.store.close)
        self.reconciler = Reconciler(self.store, self.ro)

        self.now = datetime(2026, 12, 11, 10, 0, tzinfo=timezone.utc)
        self.ctx_tg = BridgeAccessContext(
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            verified_channel="telegram",
            origin_channel="telegram",
            gateway_session_key="agent:main:telegram:dm:111",
        )
        self.ctx_desk = BridgeAccessContext(
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            verified_channel="desktop",
            origin_channel="desktop",
            gateway_session_key="agent:main:local:dm:desk1",
        )
        self.ctx_foreign = BridgeAccessContext(
            profile_id=self.profile_id,
            owner_user_id="owner_2",
            verified_channel="telegram",
            origin_channel="telegram",
            gateway_session_key="agent:main:telegram:dm:222",
        )

    def _seed_followup(
        self,
        fact_id: str,
        *,
        ctx: BridgeAccessContext | None = None,
        delivery_channel: str = "telegram",
        applicable_channel: str | None = None,
        slot_key: str = "slot.default",
        content: str = "Initial fact content",
        deadline: str | None = None,
        valid_until: str | None = None,
        dependency_followup_id: str | None = None,
        dependency_fact_id: str | None = None,
    ) -> str:
        eff_ctx = ctx or self.ctx_tg
        _insert_fact(
            self.astakos_db,
            fact_id=fact_id,
            profile_id=self.profile_id,
            owner_user_id=eff_ctx.owner_user_id,
            applicable_channel=applicable_channel,
            slot_key=slot_key,
            content=content,
            revision=1,
            valid_until=valid_until,
        )
        res = self.store.create_followup(
            ctx=eff_ctx,
            fact_id=fact_id,
            title=f"Follow up {fact_id}",
            trigger_kind="dependency_gate" if (dependency_followup_id or dependency_fact_id) else "waiting_external",
            next_eval_at=(self.now - timedelta(minutes=10)).isoformat(),
            deadline=deadline,
            delivery_channel=delivery_channel,
            dependency_followup_id=dependency_followup_id,
            dependency_fact_id=dependency_fact_id,
            now=self.now,
        )
        self.assertEqual(res["status"], "created", res)
        return res["id"]

    # -- 1. UPDATE & idempotency ---------------------------------------------

    def test_update_lineage_rebinds_to_new_fact_and_is_idempotent(self) -> None:
        fid = self._seed_followup("f_upd_1", slot_key="vendor.eta", content="ETA Dec 15")
        _insert_fact(
            self.astakos_db,
            fact_id="f_upd_1",
            profile_id=self.profile_id,
            slot_key="vendor.eta",
            content="ETA Dec 15",
            status="superseded",
            revision=1,
            superseded_by="f_upd_2",
            superseded_by_ids=["f_upd_2"],
        )
        new_content = "ETA updated to Dec 22"
        _insert_fact(
            self.astakos_db,
            fact_id="f_upd_2",
            profile_id=self.profile_id,
            slot_key="vendor.eta",
            content=new_content,
            status="active",
            revision=2,
            merged_from=["f_upd_1"],
        )
        log_id = _append_curator_log(
            self.astakos_db,
            profile_id=self.profile_id,
            action="UPDATE",
            target_id="f_upd_2",
            slot_key="vendor.eta",
            mutation_seq=12,
        )
        # Seed a separate curator_log entry bound to f_upd_1? UPDATE in Astakos logs target_id=new_id
        # Add an earlier ADD for f_upd_1 to confirm cursor scans and attributes cleanly
        _append_curator_log(
            self.astakos_db,
            profile_id=self.profile_id,
            action="ADD",
            target_id="f_upd_1",
            slot_key="vendor.eta",
            mutation_seq=13,
        )

        report = self.reconciler.reconcile(ctx=self.ctx_tg, now=self.now + timedelta(minutes=1))
        self.assertEqual(report.errors, [])
        self.assertEqual(report.processed_followups, 1)
        self.assertEqual(report.curator_entries_scanned, 2)
        self.assertEqual(len(report.actions), 1)
        act = report.actions[0]
        self.assertEqual(act.action, "rebound_update")
        self.assertEqual(act.old_fact_id, "f_upd_1")
        self.assertEqual(act.new_fact_id, "f_upd_2")
        self.assertEqual(act.old_status, "active")
        self.assertEqual(act.new_status, "needs_recheck")
        self.assertIsNotNone(act.curator_log_id)
        self.assertGreaterEqual(act.curator_log_id, log_id)

        fu = self.store.get_followup(fid, ctx=self.ctx_tg)
        self.assertEqual(fu["root_fact_id"], "f_upd_1")
        self.assertEqual(fu["bound_fact_id"], "f_upd_2")
        self.assertEqual(fu["bound_revision"], 2)
        self.assertEqual(fu["bound_content_sha256"], content_sha256(new_content))
        self.assertEqual(fu["status"], "needs_recheck")
        self.assertEqual(fu["lease_generation"], 1)

        links = {(l["fact_id"], l["role"], l["fact_revision"]) for l in self.store.get_fact_links(fid, ctx=self.ctx_tg)}
        self.assertIn(("f_upd_1", "previous_version", 1), links)
        self.assertIn(("f_upd_2", "primary", 2), links)

        # Ensure raw content never leaked into event detail_json
        events = self.store.get_events(fid, ctx=self.ctx_tg)
        self.assertEqual(events[-1]["event_type"], "REBOUND_UPDATE")
        self.assertNotIn(new_content, events[-1]["detail_json"])

        # Second reconcile is strictly idempotent
        report2 = self.reconciler.reconcile(ctx=self.ctx_tg, now=self.now + timedelta(minutes=2))
        self.assertEqual(report2.actions, [])
        self.assertEqual(report2.cursor_before, report.cursor_after)

    # -- 2. Transitive multi-hop chain & cycle safety ------------------------

    def test_transitive_update_chain_and_cycle_guard(self) -> None:
        fid_chain = self._seed_followup("f_ch1", slot_key="chain.slot", content="v1")
        _insert_fact(
            self.astakos_db,
            fact_id="f_ch1",
            profile_id=self.profile_id,
            slot_key="chain.slot",
            content="v1",
            status="superseded",
            revision=1,
            superseded_by="f_ch2",
            superseded_by_ids=["f_ch2"],
        )
        _insert_fact(
            self.astakos_db,
            fact_id="f_ch2",
            profile_id=self.profile_id,
            slot_key="chain.slot",
            content="v2",
            status="superseded",
            revision=2,
            superseded_by="f_ch3",
            superseded_by_ids=["f_ch3"],
            merged_from=["f_ch1"],
        )
        _insert_fact(
            self.astakos_db,
            fact_id="f_ch3",
            profile_id=self.profile_id,
            slot_key="chain.slot",
            content="v3 final",
            status="active",
            revision=3,
            merged_from=["f_ch2"],
        )

        # Separate cyclic graph: cyc1 <-> cyc2 (must NOT infinite-loop -> needs_rebind_review)
        fid_cyc = self._seed_followup("f_cyc1", slot_key="cyc.slot", content="cyc1")
        _insert_fact(
            self.astakos_db,
            fact_id="f_cyc1",
            profile_id=self.profile_id,
            slot_key="cyc.slot",
            content="cyc1",
            status="superseded",
            revision=1,
            superseded_by="f_cyc2",
            superseded_by_ids=["f_cyc2"],
        )
        _insert_fact(
            self.astakos_db,
            fact_id="f_cyc2",
            profile_id=self.profile_id,
            slot_key="cyc.slot",
            content="cyc2",
            status="superseded",
            revision=2,
            superseded_by="f_cyc1",
            superseded_by_ids=["f_cyc1"],
        )

        report = self.reconciler.reconcile(ctx=self.ctx_tg, now=self.now + timedelta(minutes=1))
        self.assertEqual(report.errors, [])

        fu_ch = self.store.get_followup(fid_chain, ctx=self.ctx_tg)
        self.assertEqual(fu_ch["bound_fact_id"], "f_ch3")
        self.assertEqual(fu_ch["bound_revision"], 3)
        self.assertEqual(fu_ch["status"], "needs_recheck")
        ch_links = {(l["fact_id"], l["role"], l["fact_revision"]) for l in self.store.get_fact_links(fid_chain, ctx=self.ctx_tg)}
        self.assertIn(("f_ch1", "previous_version", 1), ch_links)
        self.assertIn(("f_ch2", "previous_version", 2), ch_links)
        self.assertIn(("f_ch3", "primary", 3), ch_links)

        fu_cyc = self.store.get_followup(fid_cyc, ctx=self.ctx_tg)
        self.assertEqual(fu_cyc["status"], "needs_rebind_review")

    # -- 3. MERGE lineage ----------------------------------------------------

    def test_merge_lineage_rebinds_and_records_merged_source(self) -> None:
        fid = self._seed_followup("f_m1", slot_key="m.part1", content="Part 1")
        _insert_fact(
            self.astakos_db,
            fact_id="f_m1",
            profile_id=self.profile_id,
            slot_key="m.part1",
            content="Part 1",
            status="superseded",
            revision=1,
            superseded_by="f_merged",
            superseded_by_ids=["f_merged"],
        )
        _insert_fact(
            self.astakos_db,
            fact_id="f_m2",
            profile_id=self.profile_id,
            slot_key="m.part2",
            content="Part 2",
            status="superseded",
            revision=1,
            superseded_by="f_merged",
            superseded_by_ids=["f_merged"],
        )
        merged_text = "Combined Part 1 and Part 2"
        _insert_fact(
            self.astakos_db,
            fact_id="f_merged",
            profile_id=self.profile_id,
            slot_key="m.combined",
            content=merged_text,
            status="active",
            revision=2,
            merged_from=["f_m1", "f_m2"],
        )

        report = self.reconciler.reconcile(ctx=self.ctx_tg, now=self.now + timedelta(minutes=1))
        self.assertEqual(len(report.actions), 1)
        self.assertEqual(report.actions[0].action, "rebound_merge")
        fu = self.store.get_followup(fid, ctx=self.ctx_tg)
        self.assertEqual(fu["bound_fact_id"], "f_merged")
        self.assertEqual(fu["bound_revision"], 2)
        self.assertEqual(fu["bound_slot_key"], "m.combined")
        self.assertEqual(fu["status"], "needs_recheck")
        links = {(l["fact_id"], l["role"]) for l in self.store.get_fact_links(fid, ctx=self.ctx_tg)}
        self.assertIn(("f_m1", "merged_source"), links)
        self.assertIn(("f_merged", "primary"), links)
        self.assertEqual(self.store.get_events(fid, ctx=self.ctx_tg)[-1]["event_type"], "REBOUND_MERGE")

    # -- 4. SPLIT_UPDATE & explicit resolve_rebind_review --------------------

    def test_split_update_enters_rebind_review_and_resolves_explicitly(self) -> None:
        fid = self._seed_followup("f_sp_parent", slot_key="sp.slot", content="Parent order with 2 items")
        _insert_fact(
            self.astakos_db,
            fact_id="f_sp_parent",
            profile_id=self.profile_id,
            slot_key="sp.slot",
            content="Parent order with 2 items",
            status="superseded",
            revision=1,
            superseded_by="f_sp_a",
            superseded_by_ids=["f_sp_a", "f_sp_b"],
        )
        _insert_fact(
            self.astakos_db,
            fact_id="f_sp_a",
            profile_id=self.profile_id,
            slot_key="sp.a",
            content="Split child A",
            status="active",
            revision=2,
            merged_from=["f_sp_parent"],
        )
        _insert_fact(
            self.astakos_db,
            fact_id="f_sp_b",
            profile_id=self.profile_id,
            slot_key="sp.b",
            content="Split child B",
            status="active",
            revision=2,
            merged_from=["f_sp_parent"],
        )
        _insert_fact(
            self.astakos_db,
            fact_id="f_unrelated",
            profile_id=self.profile_id,
            slot_key="other.slot",
            content="Unrelated active fact",
            status="active",
            revision=1,
        )

        r1 = self.reconciler.reconcile(ctx=self.ctx_tg, now=self.now + timedelta(minutes=1))
        self.assertEqual(len(r1.actions), 1)
        self.assertEqual(r1.actions[0].action, "split_rebind_review")
        fu = self.store.get_followup(fid, ctx=self.ctx_tg)
        self.assertEqual(fu["status"], "needs_rebind_review")
        self.assertEqual(fu["bound_fact_id"], "f_sp_parent")  # Never auto-picked!

        cands = {l["fact_id"] for l in self.store.get_fact_links(fid, ctx=self.ctx_tg) if l["role"] == "split_candidate"}
        self.assertEqual(cands, {"f_sp_a", "f_sp_b"})

        # Second reconcile does not loop or duplicate events
        r2 = self.reconciler.reconcile(ctx=self.ctx_tg, now=self.now + timedelta(minutes=2))
        self.assertEqual(r2.actions, [])

        # Unrelated target rejected
        rej = self.reconciler.resolve_rebind_review(fid, "f_unrelated", ctx=self.ctx_tg, now=self.now + timedelta(minutes=3))
        self.assertEqual(rej["status"], "rejected")
        self.assertEqual(rej["reason"], "target_not_in_split_candidates")

        # Valid candidate resolution succeeds & activates
        resolved = self.reconciler.resolve_rebind_review(
            fid,
            "f_sp_b",
            ctx=self.ctx_tg,
            target_status="active",
            now=self.now + timedelta(minutes=3),
        )
        self.assertEqual(resolved["status"], "rebound")
        self.assertEqual(resolved["new_fact_id"], "f_sp_b")
        self.assertEqual(resolved["new_status"], "active")
        fu_after = self.store.get_followup(fid, ctx=self.ctx_tg)
        self.assertEqual(fu_after["bound_fact_id"], "f_sp_b")
        self.assertEqual(fu_after["bound_slot_key"], "sp.b")
        self.assertEqual(fu_after["status"], "active")

    # -- 5. FORGET / ARCHIVE / PURGE / valid_until / deadline ----------------

    def test_forget_archive_purge_valid_until_and_deadline_expiry(self) -> None:
        t_future = (self.now + timedelta(hours=2)).isoformat()
        fid_f = self._seed_followup("f_l_forget", content="Forget me")
        fid_a = self._seed_followup("f_l_archive", content="Archive me")
        fid_p = self._seed_followup("f_l_purge", content="Purge me")
        fid_vu = self._seed_followup("f_l_vu", content="Temp fact", valid_until=(self.now + timedelta(minutes=30)).isoformat())
        fid_dl = self._seed_followup("f_l_dl", content="Deadline fact", deadline=(self.now + timedelta(minutes=20)).isoformat())
        _ = t_future

        # Mutate Astakos directly
        conn = sqlite3.connect(str(self.astakos_db))
        try:
            conn.execute("UPDATE facts SET status = 'forgotten' WHERE id = 'f_l_forget'")
            conn.execute("UPDATE facts SET status = 'archived' WHERE id = 'f_l_archive'")
            conn.execute("DELETE FROM facts WHERE id = 'f_l_purge'")
            conn.commit()
        finally:
            conn.close()

        # Reconcile at +40m (past both valid_until=+30m and deadline=+20m, WITHOUT any curator_log entry for expiry)
        report = self.reconciler.reconcile(ctx=self.ctx_tg, now=self.now + timedelta(minutes=40))
        self.assertEqual(report.errors, [])

        self.assertEqual(self.store.get_followup(fid_f, ctx=self.ctx_tg)["status"], "cancelled")
        self.assertEqual(self.store.get_followup(fid_a, ctx=self.ctx_tg)["status"], "expired")
        self.assertEqual(self.store.get_followup(fid_p, ctx=self.ctx_tg)["status"], "cancelled")
        self.assertEqual(self.store.get_followup(fid_vu, ctx=self.ctx_tg)["status"], "expired")
        self.assertEqual(self.store.get_followup(fid_dl, ctx=self.ctx_tg)["status"], "expired")

        self.assertEqual(self.store.get_events(fid_f, ctx=self.ctx_tg)[-1]["event_type"], "FACT_FORGOTTEN")
        self.assertEqual(self.store.get_events(fid_a, ctx=self.ctx_tg)[-1]["event_type"], "FACT_ARCHIVED")
        self.assertEqual(self.store.get_events(fid_p, ctx=self.ctx_tg)[-1]["event_type"], "FACT_MISSING_OR_REVOKED")
        self.assertEqual(self.store.get_events(fid_vu, ctx=self.ctx_tg)[-1]["event_type"], "FACT_VALIDITY_EXPIRED")
        self.assertEqual(self.store.get_events(fid_dl, ctx=self.ctx_tg)[-1]["event_type"], "DEADLINE_EXPIRED")

    # -- 6. Security, channel boundary & scoped cursor isolation -------------

    def test_security_channel_boundaries_and_scoped_cursors(self) -> None:
        # Replacement narrowed to desktop on a telegram-delivered follow-up -> fail-closed cancel!
        fid_ch = self._seed_followup("f_ch_old", slot_key="ch.slot", content="Shared fact", delivery_channel="telegram")
        _insert_fact(
            self.astakos_db,
            fact_id="f_ch_old",
            profile_id=self.profile_id,
            slot_key="ch.slot",
            content="Shared fact",
            status="superseded",
            revision=1,
            superseded_by="f_ch_desk",
            superseded_by_ids=["f_ch_desk"],
        )
        _insert_fact(
            self.astakos_db,
            fact_id="f_ch_desk",
            profile_id=self.profile_id,
            applicable_channel="desktop",
            slot_key="ch.slot",
            content="Narrowed to desktop only",
            status="active",
            revision=2,
        )

        # Replacement downgraded to session visibility -> fail-closed cancel!
        fid_sess = self._seed_followup("f_sess_old", slot_key="s.slot", content="Shared fact 2")
        _insert_fact(
            self.astakos_db,
            fact_id="f_sess_old",
            profile_id=self.profile_id,
            slot_key="s.slot",
            content="Shared fact 2",
            status="superseded",
            revision=1,
            superseded_by="f_sess_new",
            superseded_by_ids=["f_sess_new"],
        )
        _insert_fact(
            self.astakos_db,
            fact_id="f_sess_new",
            profile_id=self.profile_id,
            visibility="session",
            scope="session",
            session_id="sess_1",
            slot_key="s.slot",
            content="Downgraded to session",
            status="active",
            revision=2,
        )

        # Desktop-only follow-up updated via Desktop log entry (Telegram reconcile MUST NOT hide cursor from Desktop!)
        fid_desk_only = self._seed_followup(
            "f_d_old",
            ctx=self.ctx_desk,
            delivery_channel="desktop",
            applicable_channel="desktop",
            slot_key="desk.slot",
            content="Desk old",
        )
        _insert_fact(
            self.astakos_db,
            fact_id="f_d_old",
            profile_id=self.profile_id,
            applicable_channel="desktop",
            slot_key="desk.slot",
            content="Desk old",
            status="superseded",
            revision=1,
            superseded_by="f_d_new",
            superseded_by_ids=["f_d_new"],
        )
        _insert_fact(
            self.astakos_db,
            fact_id="f_d_new",
            profile_id=self.profile_id,
            applicable_channel="desktop",
            slot_key="desk.slot",
            content="Desk new",
            status="active",
            revision=2,
        )
        desk_log_id = _append_curator_log(
            self.astakos_db,
            profile_id=self.profile_id,
            action="UPDATE",
            target_id="f_d_new",
            slot_key="desk.slot",
        )

        # Unverified caller fails closed with zero mutations
        ctx_unverified = BridgeAccessContext(profile_id=self.profile_id, owner_user_id="owner_1", verified_channel=None)
        bad_rep = self.reconciler.reconcile(ctx=ctx_unverified, now=self.now + timedelta(minutes=1))
        self.assertEqual(bad_rep.errors[0]["reason"], "unauthorized_context")
        self.assertEqual(bad_rep.processed_followups, 0)

        # Foreign owner processes zero follow-ups of owner_1
        foreign_rep = self.reconciler.reconcile(ctx=self.ctx_foreign, now=self.now + timedelta(minutes=1))
        self.assertEqual(foreign_rep.processed_followups, 0)
        self.assertEqual(self.store.get_followup(fid_ch, ctx=self.ctx_tg)["status"], "active")

        # Telegram reconcile cancels fid_ch and fid_sess, does NOT see or mutate fid_desk_only, and keeps Desktop cursor intact!
        tg_rep = self.reconciler.reconcile(ctx=self.ctx_tg, now=self.now + timedelta(minutes=1))
        self.assertGreater(tg_rep.cursor_after, 0)
        self.assertEqual(self.store.get_followup(fid_ch, ctx=self.ctx_tg)["status"], "cancelled")
        self.assertEqual(self.store.get_followup(fid_sess, ctx=self.ctx_tg)["status"], "cancelled")
        self.assertEqual(self.store.get_followup(fid_desk_only, ctx=self.ctx_desk)["status"], "active")

        # Now Desktop reconcile still sees the Desktop curator_log entry from cursor 0!
        desk_rep = self.reconciler.reconcile(ctx=self.ctx_desk, now=self.now + timedelta(minutes=2))
        self.assertEqual(desk_rep.cursor_before, 0)
        self.assertGreaterEqual(desk_rep.cursor_after, desk_log_id)
        self.assertGreaterEqual(desk_rep.curator_entries_scanned, 1)
        fu_desk = self.store.get_followup(fid_desk_only, ctx=self.ctx_desk)
        self.assertEqual(fu_desk["bound_fact_id"], "f_d_new")
        self.assertEqual(fu_desk["status"], "needs_recheck")

    # -- 7. Same-ID content/revision drift -----------------------------------

    def test_same_id_content_and_revision_drift_updates_hash_and_marks_needs_recheck(self) -> None:
        fid = self._seed_followup("f_drift", slot_key="drift.slot", content="Original wording")
        _insert_fact(
            self.astakos_db,
            fact_id="f_drift",
            profile_id=self.profile_id,
            slot_key="drift.slot",
            content="Edited wording in place",
            status="active",
            revision=2,
        )
        rep = self.reconciler.reconcile(ctx=self.ctx_tg, now=self.now + timedelta(minutes=1))
        self.assertEqual(len(rep.actions), 1)
        self.assertEqual(rep.actions[0].action, "content_drift_recheck")
        fu = self.store.get_followup(fid, ctx=self.ctx_tg)
        self.assertEqual(fu["bound_revision"], 2)
        self.assertEqual(fu["bound_content_sha256"], content_sha256("Edited wording in place"))
        self.assertEqual(fu["status"], "needs_recheck")
        self.assertEqual(self.store.get_events(fid, ctx=self.ctx_tg)[-1]["event_type"], "FACT_CONTENT_DRIFT")

    # -- 8. Blocked dependency gates -----------------------------------------

    def test_blocked_dependencies_unblock_terminate_and_detect_fact_changes(self) -> None:
        # 8a: dependency_followup completes -> unblocks to active
        fid_parent = self._seed_followup("f_dep_p1", slot_key="dep.p1", content="Parent task")
        fid_child_ok = self._seed_followup(
            "f_dep_c1",
            slot_key="dep.c1",
            content="Child waiting on parent",
            dependency_followup_id=fid_parent,
        )
        self.assertEqual(self.store.get_followup(fid_child_ok, ctx=self.ctx_tg)["status"], "blocked")
        self.store.transition_status(fid_parent, "completed", ctx=self.ctx_tg, actor="user_tool", now=self.now + timedelta(minutes=1))

        # 8b: dependency_followup cancelled -> child becomes needs_recheck
        fid_parent_cancel = self._seed_followup("f_dep_p2", slot_key="dep.p2", content="Parent cancelled")
        fid_child_cancel = self._seed_followup(
            "f_dep_c2",
            slot_key="dep.c2",
            content="Child waiting on cancelled parent",
            dependency_followup_id=fid_parent_cancel,
        )
        self.store.transition_status(fid_parent_cancel, "cancelled", ctx=self.ctx_tg, actor="user_tool", now=self.now + timedelta(minutes=1))

        # 8c: dependency_fact updated/superseded -> blocked child becomes needs_recheck
        _insert_fact(self.astakos_db, fact_id="f_dep_fact_upd", profile_id=self.profile_id, slot_key="df.upd", content="Dep v1", revision=1)
        fid_dep_fact_upd = self._seed_followup(
            "f_dep_main_3",
            slot_key="dep.c3",
            content="Main 3",
            dependency_fact_id="f_dep_fact_upd",
        )
        _insert_fact(
            self.astakos_db,
            fact_id="f_dep_fact_upd",
            profile_id=self.profile_id,
            slot_key="df.upd",
            content="Dep superseded",
            status="superseded",
            revision=2,
            superseded_by="f_dep_fact_upd_v2",
            superseded_by_ids=["f_dep_fact_upd_v2"],
        )

        # 8d: dependency_fact forgotten -> blocked child becomes needs_recheck
        _insert_fact(self.astakos_db, fact_id="f_dep_fact_fgt", profile_id=self.profile_id, slot_key="df.fgt", content="Dep forgotten", revision=1)
        fid_dep_fact_fgt = self._seed_followup(
            "f_dep_main_4",
            slot_key="dep.c4",
            content="Main 4",
            dependency_fact_id="f_dep_fact_fgt",
        )
        _insert_fact(
            self.astakos_db,
            fact_id="f_dep_fact_fgt",
            profile_id=self.profile_id,
            slot_key="df.fgt",
            content="Dep forgotten",
            status="forgotten",
            revision=1,
        )

        rep = self.reconciler.reconcile(ctx=self.ctx_tg, now=self.now + timedelta(minutes=2))
        self.assertEqual(rep.errors, [])

        self.assertEqual(self.store.get_followup(fid_child_ok, ctx=self.ctx_tg)["status"], "active")
        self.assertEqual(self.store.get_events(fid_child_ok, ctx=self.ctx_tg)[-1]["event_type"], "DEPENDENCY_UNBLOCKED")

        self.assertEqual(self.store.get_followup(fid_child_cancel, ctx=self.ctx_tg)["status"], "needs_recheck")
        self.assertEqual(self.store.get_events(fid_child_cancel, ctx=self.ctx_tg)[-1]["event_type"], "DEPENDENCY_TERMINATED")

        self.assertEqual(self.store.get_followup(fid_dep_fact_upd, ctx=self.ctx_tg)["status"], "needs_recheck")
        self.assertEqual(self.store.get_events(fid_dep_fact_upd, ctx=self.ctx_tg)[-1]["event_type"], "DEPENDENCY_FACT_CHANGED")

        self.assertEqual(self.store.get_followup(fid_dep_fact_fgt, ctx=self.ctx_tg)["status"], "needs_recheck")
        self.assertEqual(self.store.get_events(fid_dep_fact_fgt, ctx=self.ctx_tg)[-1]["event_type"], "DEPENDENCY_FACT_INVALIDATED")

    # -- 9. Protection of terminal states, uncertain_sent & crash recovery ---

    def test_terminal_and_uncertain_sent_protected_and_reclaim_runs_first(self) -> None:
        # Completed follow-up must remain completed even if its fact is later updated/forgotten
        fid_done = self._seed_followup("f_done_fact", slot_key="done.slot", content="Done item")
        self.store.transition_status(fid_done, "completed", ctx=self.ctx_tg, actor="user_tool", now=self.now)
        _insert_fact(self.astakos_db, fact_id="f_done_fact", profile_id=self.profile_id, slot_key="done.slot", content="Done item", status="forgotten")

        # uncertain_sent follow-up whose fact is UPDATED must NEVER re-activate or rebind!
        fid_unc_upd = self._seed_followup("f_unc_upd_1", slot_key="unc.slot", content="Uncertain item", delivery_channel="telegram")
        self.store.claim_due_followup(fid_unc_upd, ctx=self.ctx_tg, worker_id="wU", lease_seconds=60, now=self.now)
        att_u = self.store.claim_delivery_attempt(
            fid_unc_upd,
            ctx=self.ctx_tg,
            worker_id="wU",
            idempotency_key="k_m2_unc",
            bound_fact_id="f_unc_upd_1",
            bound_revision=1,
            target_channel="telegram",
            lease_generation=1,
            now=self.now,
        )
        self.store.finalize_delivery_attempt(att_u["attempt_id"], status="uncertain", ctx=self.ctx_tg, worker_id="wU", error_code="timeout", now=self.now)
        _insert_fact(
            self.astakos_db,
            fact_id="f_unc_upd_1",
            profile_id=self.profile_id,
            slot_key="unc.slot",
            content="Uncertain item",
            status="superseded",
            revision=1,
            superseded_by="f_unc_upd_2",
            superseded_by_ids=["f_unc_upd_2"],
        )
        _insert_fact(self.astakos_db, fact_id="f_unc_upd_2", profile_id=self.profile_id, slot_key="unc.slot", content="New value", status="active", revision=2)

        # Crashed worker holding expired lease with 'claimed' attempt gets quarantined by reconcile()!
        fid_crashed = self._seed_followup("f_rec_crash", slot_key="crash.slot", content="Crashed worker item")
        self.store.claim_due_followup(fid_crashed, ctx=self.ctx_tg, worker_id="wCrash", lease_seconds=30, now=self.now)
        att_c = self.store.claim_delivery_attempt(
            fid_crashed,
            ctx=self.ctx_tg,
            worker_id="wCrash",
            idempotency_key="k_m2_crash",
            bound_fact_id="f_rec_crash",
            bound_revision=1,
            target_channel="telegram",
            lease_generation=1,
            now=self.now,
        )
        self.assertEqual(att_c["status"], "claimed")

        rep = self.reconciler.reconcile(ctx=self.ctx_tg, reclaim_leases=True, now=self.now + timedelta(seconds=45))
        self.assertEqual(rep.leases_reclaimed, 1)
        self.assertEqual(self.store.get_followup(fid_done, ctx=self.ctx_tg)["status"], "completed")
        self.assertEqual(self.store.get_followup(fid_unc_upd, ctx=self.ctx_tg)["status"], "uncertain_sent")
        self.assertEqual(self.store.get_followup(fid_unc_upd, ctx=self.ctx_tg)["bound_fact_id"], "f_unc_upd_1")
        self.assertEqual(self.store.get_followup(fid_crashed, ctx=self.ctx_tg)["status"], "uncertain_sent")

        # However explicit FORGET on uncertain_sent safely closes it to cancelled
        _insert_fact(self.astakos_db, fact_id="f_unc_upd_1", profile_id=self.profile_id, slot_key="unc.slot", content="Uncertain item", status="forgotten")
        self.reconciler.reconcile(ctx=self.ctx_tg, now=self.now + timedelta(minutes=2))
        self.assertEqual(self.store.get_followup(fid_unc_upd, ctx=self.ctx_tg)["status"], "cancelled")


if __name__ == "__main__":
    unittest.main()
