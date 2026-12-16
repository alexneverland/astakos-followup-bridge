"""Unit, migration, rollback, deduplication, immutability, and secret-screening tests for BridgeStore."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from zoneinfo import ZoneInfoNotFoundError

from astakos_followup_bridge.authz_bridge import (
    ASTAKOS_SUPPORTED_SCHEMA_VERSION,
    AstakosReadOnlyClient,
    BridgeAccessContext,
    canonical_profile_id,
)
from astakos_followup_bridge.bridge_store import (
    SCHEMA_VERSION,
    BridgeStore,
    TimezoneDatabaseUnavailableError,
    _tzdb_available,
    compute_delivery_idempotency_key,
    content_sha256,
    validate_timezone,
)


def _create_astakos_db_with_facts(db_path: Path, profile_id: str, facts: list[dict]) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(
            f"""
            PRAGMA journal_mode=WAL;
            CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            INSERT INTO schema_meta(key, value) VALUES ('schema_version', '{ASTAKOS_SUPPORTED_SCHEMA_VERSION}');
            INSERT INTO schema_meta(key, value) VALUES ('mutation_seq', '1');
            CREATE TABLE facts (
                id TEXT PRIMARY KEY, profile_id TEXT NOT NULL DEFAULT '',
                owner_user_id TEXT NOT NULL DEFAULT '', visibility TEXT NOT NULL DEFAULT 'global',
                scope TEXT NOT NULL DEFAULT 'global', session_id TEXT NOT NULL DEFAULT '',
                applicable_channel TEXT, origin_channel TEXT NOT NULL DEFAULT '',
                memory_type TEXT NOT NULL DEFAULT 'fact', slot_key TEXT NOT NULL DEFAULT '',
                entity TEXT NOT NULL DEFAULT '', entity_id TEXT NOT NULL DEFAULT '',
                attribute TEXT NOT NULL DEFAULT '', domain TEXT NOT NULL DEFAULT '',
                structured_value_json TEXT NOT NULL DEFAULT '{{}}', content TEXT NOT NULL,
                content_folded TEXT NOT NULL, provenance_source TEXT NOT NULL DEFAULT 'curator',
                provenance_ref TEXT NOT NULL DEFAULT '', verification_state TEXT NOT NULL DEFAULT 'user_confirmed',
                confidence REAL NOT NULL DEFAULT 0.9, importance REAL NOT NULL DEFAULT 0.7,
                status TEXT NOT NULL DEFAULT 'active', superseded_by TEXT,
                superseded_by_ids_json TEXT NOT NULL DEFAULT '[]', merged_from_json TEXT NOT NULL DEFAULT '[]',
                revision INTEGER NOT NULL DEFAULT 1, observed_at TEXT NOT NULL DEFAULT '',
                valid_from TEXT NOT NULL, valid_until TEXT, relation_type TEXT NOT NULL DEFAULT '',
                state_markers_json TEXT NOT NULL DEFAULT '[]', embedding BLOB,
                embed_model TEXT NOT NULL DEFAULT '', recall_count INTEGER NOT NULL DEFAULT 0,
                last_recalled_at TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE curator_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
                profile_id TEXT NOT NULL DEFAULT '', session_id TEXT NOT NULL DEFAULT '',
                action TEXT NOT NULL, target_id TEXT, slot_key TEXT,
                reason TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT 'curator'
            );
            """
        )
        for f in facts:
            ts = "2026-12-01T00:00:00+00:00"
            conn.execute(
                """
                INSERT INTO facts (
                    id, profile_id, owner_user_id, visibility, scope, session_id,
                    applicable_channel, origin_channel, memory_type, slot_key,
                    content, content_folded, status, revision, observed_at,
                    valid_from, valid_until, created_at, updated_at
                ) VALUES (?, ?, ?, ?, 'global', '', ?, 'desktop', 'fact', ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
                """,
                (
                    f["id"],
                    profile_id,
                    f.get("owner_user_id", "owner_1"),
                    f.get("visibility", "user_private"),
                    f.get("applicable_channel"),
                    f.get("slot_key", ""),
                    f["content"],
                    f["content"].lower(),
                    f.get("status", "active"),
                    f.get("revision", 1),
                    ts,
                    ts,
                    ts,
                    ts,
                ),
            )
        conn.commit()
    finally:
        conn.close()


def _insert_fact_into_astakos(db_path: Path, profile_id: str, fact: dict) -> None:
    ts = "2026-12-01T00:00:00+00:00"
    vis = fact.get("visibility")
    if vis is None:
        vis = "global"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            INSERT OR REPLACE INTO facts (
                id, profile_id, owner_user_id, visibility, scope, session_id,
                applicable_channel, origin_channel, memory_type, slot_key,
                content, content_folded, status, revision, observed_at,
                valid_from, valid_until, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, '', ?, ?, 'fact', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                fact["id"],
                profile_id,
                fact.get("owner_user_id", "owner_1"),
                vis,
                fact.get("scope", "global"),
                fact.get("applicable_channel"),
                fact.get("origin_channel", "desktop"),
                fact.get("slot_key", ""),
                fact["content"],
                fact["content"].lower(),
                fact.get("status", "active"),
                fact.get("revision", 1),
                ts,
                ts,
                fact.get("valid_until"),
                ts,
                ts,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def _sample_fact(
    *,
    fact_id: str = "fact_001",
    profile_id: str,
    owner_user_id: str = "owner_1",
    visibility: str = "user_private",
    applicable_channel: str | None = None,
    slot_key: str = "job_app.acme",
    content: str = "Applied to Acme Corp for Senior Engineer, deadline 2026-12-18.",
    revision: int = 1,
) -> dict:
    return {
        "id": fact_id,
        "profile_id": profile_id,
        "owner_user_id": owner_user_id,
        "visibility": visibility,
        "applicable_channel": applicable_channel,
        "origin_channel": "desktop",
        "slot_key": slot_key,
        "content": content,
        "content_sha256": content_sha256(content),
        "revision": revision,
        "status": "active",
        "valid_until": None,
    }


class BridgeStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db_path = self.root / "bridge.db"
        self.astakos_db = self.root / "astakos_memory.db"
        self.profile_id = canonical_profile_id(self.root / "profile")
        _create_astakos_db_with_facts(self.astakos_db, self.profile_id, [])
        self.ro_client = AstakosReadOnlyClient(self.astakos_db)
        self.addCleanup(self.ro_client.close)
        self.ctx = BridgeAccessContext(
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            verified_channel="telegram",
            origin_channel="telegram",
        )

    def _seed_fact(self, fact: dict) -> dict:
        _insert_fact_into_astakos(self.astakos_db, self.profile_id, fact)
        return fact

    def _open_store(self, *, fault_hook=None) -> BridgeStore:
        store = BridgeStore(self.db_path, fault_hook=fault_hook, astakos_client=self.ro_client)
        self.addCleanup(store.close)
        return store

    def test_schema_pragmas_tables_and_idempotent_reopen(self) -> None:
        store = self._open_store()
        self.assertEqual(store.get_schema_version(), SCHEMA_VERSION)
        self.assertEqual(store.quick_check(), "ok")

        with store._lock:
            jm = store._conn.execute("PRAGMA journal_mode").fetchone()[0]
            sync = store._conn.execute("PRAGMA synchronous").fetchone()[0]
            fk = store._conn.execute("PRAGMA foreign_keys").fetchone()[0]
            tables = {
                r[0]
                for r in store._conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            triggers = {
                r[0]
                for r in store._conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='trigger'"
                ).fetchall()
            }
        self.assertEqual(str(jm).lower(), "wal")
        self.assertEqual(int(sync), 2)  # FULL
        self.assertEqual(int(fk), 1)
        self.assertTrue(
            {
                "cursor_meta",
                "followups",
                "followup_fact_links",
                "followup_events",
                "delivery_attempts",
                "kv",
            }.issubset(tables)
        )
        self.assertIn("trg_followup_events_no_update", triggers)
        self.assertIn("trg_followup_events_no_delete", triggers)

        fact = self._seed_fact(_sample_fact(profile_id=self.profile_id))
        tz_name = "Europe/Athens" if _tzdb_available() else "UTC"
        created = store.create_followup(
            ctx=self.ctx,
            fact=fact,
            title="Acme Corp reply check",
            trigger_kind="deadline_no_reply",
            next_eval_at="2026-12-18T09:00:00+02:00",
            delivery_channel="telegram",
            timezone_name=tz_name,
        )
        self.assertEqual(created["status"], "created")
        store.close()

        # Re-open existing v1 DB: idempotent, preserves existing data
        reopened = self._open_store()
        self.assertEqual(reopened.get_schema_version(), SCHEMA_VERSION)
        fetched = reopened.get_followup(created["id"], ctx=self.ctx)
        self.assertIsNotNone(fetched)
        self.assertEqual(fetched["next_eval_at_utc"], "2026-12-18T07:00:00+00:00")
        self.assertEqual(fetched["timezone"], tz_name)

    def test_migration_fault_rollback_and_tx_atomicity(self) -> None:
        def fail_migration(op_name: str) -> None:
            if op_name == "migrate_schema":
                raise RuntimeError("simulated crash during migration")

        with self.assertRaises(RuntimeError):
            BridgeStore(self.db_path, fault_hook=fail_migration, astakos_client=self.ro_client)

        # Verify rollback left zero partial tables in DB
        raw_conn = sqlite3.connect(str(self.db_path))
        try:
            tables = {
                r[0]
                for r in raw_conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            self.assertEqual(tables, set())
        finally:
            raw_conn.close()

        # Clean reopen migrates cleanly
        store = self._open_store()
        self.assertEqual(store.get_schema_version(), SCHEMA_VERSION)

        # Fault mid create_followup rolls back BOTH followups and followup_events
        def fail_create(op_name: str) -> None:
            if op_name == "create_followup":
                raise RuntimeError("simulated disk error mid-create")

        seeded_fact = self._seed_fact(_sample_fact(profile_id=self.profile_id))
        store._fault_hook = fail_create
        with self.assertRaises(RuntimeError):
            store.create_followup(
                ctx=self.ctx,
                fact=seeded_fact,
                title="Should roll back",
                trigger_kind="waiting_external",
                next_eval_at="2026-12-18T09:00:00+00:00",
                delivery_channel="telegram",
            )
        store._fault_hook = None
        self.assertEqual(store.list_followups(ctx=self.ctx), [])
        with store._lock:
            ev_count = store._conn.execute("SELECT COUNT(*) FROM followup_events").fetchone()[0]
        self.assertEqual(ev_count, 0)

    def test_duplicate_open_followup_rejected_and_reopen_after_close_allowed(self) -> None:
        store = self._open_store()
        fact = self._seed_fact(_sample_fact(profile_id=self.profile_id))
        first = store.create_followup(
            ctx=self.ctx,
            fact=fact,
            title="Check Acme reply",
            trigger_kind="deadline_no_reply",
            next_eval_at="2026-12-18T09:00:00+00:00",
            delivery_channel="telegram",
            window_key="2026-12-18",
        )
        self.assertEqual(first["status"], "created")

        dup = store.create_followup(
            ctx=self.ctx,
            fact=fact,
            title="Check Acme reply duplicate",
            trigger_kind="deadline_no_reply",
            next_eval_at="2026-12-19T09:00:00+00:00",
            delivery_channel="telegram",
            window_key="2026-12-18",
        )
        self.assertEqual(dup["status"], "rejected")
        self.assertEqual(dup["reason"], "duplicate_open_followup")
        self.assertEqual(dup["existing_id"], first["id"])

        # Complete the first one -> same dedup_key can now create a new follow-up
        tr = store.transition_status(
            first["id"],
            "completed",
            ctx=self.ctx,
            actor="user_tool",
            source_channel="telegram",
            reason="replied",
        )
        self.assertEqual(tr["status"], "transitioned")

        second = store.create_followup(
            ctx=self.ctx,
            fact=fact,
            title="Second round follow-up",
            trigger_kind="deadline_no_reply",
            next_eval_at="2026-12-22T09:00:00+00:00",
            delivery_channel="telegram",
            window_key="2026-12-18",
        )
        self.assertEqual(second["status"], "created")
        self.assertNotEqual(second["id"], first["id"])

    def test_immutable_event_history_blocks_update_and_delete(self) -> None:
        store = self._open_store()
        fact = self._seed_fact(_sample_fact(profile_id=self.profile_id))
        created = store.create_followup(
            ctx=self.ctx,
            fact=fact,
            title="Immutable log check",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-15T10:00:00+00:00",
            delivery_channel="telegram",
        )
        fid = created["id"]
        store.transition_status(
            fid,
            "completed",
            ctx=self.ctx,
            actor="command",
            source_channel="telegram",
            reason="done",
        )
        events = store.get_events(fid, ctx=self.ctx)
        self.assertEqual([e["event_type"] for e in events], ["CREATED", "COMPLETED"])

        with store._lock:
            with self.assertRaises(sqlite3.DatabaseError) as upd_ctx:
                store._conn.execute("UPDATE followup_events SET actor = 'tampered' WHERE id = ?", (events[0]["id"],))
            self.assertIn("immutable", str(upd_ctx.exception).lower())

            with self.assertRaises(sqlite3.DatabaseError) as del_ctx:
                store._conn.execute("DELETE FROM followup_events WHERE id = ?", (events[0]["id"],))
            self.assertIn("immutable", str(del_ctx.exception).lower())

    def test_delivery_attempt_idempotency_and_uncertain_sent(self) -> None:
        store = self._open_store()
        now = datetime(2026, 12, 11, 10, 0, tzinfo=timezone.utc)
        fact = self._seed_fact(_sample_fact(profile_id=self.profile_id))
        created = store.create_followup(
            ctx=self.ctx,
            fact=fact,
            title="Order SK-9921 check",
            trigger_kind="waiting_external",
            next_eval_at=(now - timedelta(minutes=5)).isoformat(),
            delivery_channel="telegram",
            now=now,
        )
        fid = created["id"]
        ikey = compute_delivery_idempotency_key(fid, fact["id"], fact["revision"], "2026-12-11T10:00Z")

        lease1 = store.claim_due_followup(fid, ctx=self.ctx, worker_id="w_dlv", lease_seconds=120, now=now)
        self.assertEqual(lease1["status"], "claimed")

        claim1 = store.claim_delivery_attempt(
            fid,
            ctx=self.ctx,
            worker_id="w_dlv",
            idempotency_key=ikey,
            bound_fact_id=fact["id"],
            bound_revision=fact["revision"],
            target_channel="telegram",
            now=now,
        )
        self.assertEqual(claim1["status"], "claimed")

        dup_claim = store.claim_delivery_attempt(
            fid,
            ctx=self.ctx,
            worker_id="w_dlv",
            idempotency_key=ikey,
            bound_fact_id=fact["id"],
            bound_revision=fact["revision"],
            target_channel="telegram",
            now=now,
        )
        self.assertEqual(dup_claim["status"], "duplicate_attempt")
        self.assertEqual(dup_claim["existing_attempt_id"], claim1["attempt_id"])

        fin = store.finalize_delivery_attempt(
            claim1["attempt_id"],
            status="sent",
            ctx=self.ctx,
            worker_id="w_dlv",
            message_id="tg_msg_551",
            summary="Checked order SK-9921",
            now=now,
        )
        self.assertEqual(fin["status"], "finalized")
        self.assertEqual(fin["attempt_status"], "sent")
        row = store.get_followup(fid, ctx=self.ctx)
        self.assertEqual(row["sends_count"], 1)
        self.assertEqual(row["last_sent_msg_id"], "tg_msg_551")

        # Uncertain timeout transitions to uncertain_sent to block auto-resend
        day2 = now + timedelta(days=1)
        lease2 = store.claim_due_followup(fid, ctx=self.ctx, worker_id="w_dlv2", lease_seconds=120, now=day2)
        self.assertEqual(lease2["status"], "claimed")
        ikey2 = compute_delivery_idempotency_key(fid, fact["id"], fact["revision"], "2026-12-12T10:00Z")
        claim2 = store.claim_delivery_attempt(
            fid,
            ctx=self.ctx,
            worker_id="w_dlv2",
            idempotency_key=ikey2,
            bound_fact_id=fact["id"],
            bound_revision=fact["revision"],
            target_channel="telegram",
            now=day2,
        )
        self.assertEqual(claim2["status"], "claimed")
        fin2 = store.finalize_delivery_attempt(
            claim2["attempt_id"],
            status="uncertain",
            ctx=self.ctx,
            worker_id="w_dlv2",
            error_code="send_timeout",
            now=day2,
        )
        self.assertEqual(fin2["followup_status"], "uncertain_sent")
        row2 = store.get_followup(fid, ctx=self.ctx)
        self.assertEqual(row2["status"], "uncertain_sent")

    def test_secrets_are_never_stored_anywhere(self) -> None:
        store = self._open_store()
        f_sec = self._seed_fact(_sample_fact(profile_id=self.profile_id, fact_id="f_sec"))
        f_sec2 = self._seed_fact(_sample_fact(profile_id=self.profile_id, fact_id="f_sec2"))
        f_ok = self._seed_fact(_sample_fact(profile_id=self.profile_id, fact_id="f_ok"))
        secret_samples = [
            "Follow up on sk-proj-abcdefghijklmnopqrstuvwxyz1234",
            "Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456",
            "postgres://admin:supersecretpass@db.example.com:5432/prod",
            "Ο κωδικός πρόσβασης είναι MySecretPass123",
        ]
        for s in secret_samples:
            res = store.create_followup(
                ctx=self.ctx,
                fact=f_sec,
                title=s,
                trigger_kind="waiting_external",
                next_eval_at="2026-12-18T10:00:00+00:00",
                delivery_channel="telegram",
            )
            self.assertEqual(res["status"], "rejected")
            self.assertEqual(res["reason"], "secret_detected")

        # Also reject secret inside condition dict, kv, cursor, or transition reason
        res_cond = store.create_followup(
            ctx=self.ctx,
            fact=f_sec2,
            title="Normal title",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-18T10:00:00+00:00",
            delivery_channel="telegram",
            condition={"api_key": "harmless-looking-field-name"},
        )
        self.assertEqual(res_cond["reason"], "secret_detected")

        with self.assertRaises(ValueError):
            store.set_kv("token", "ghp_1234567890abcdefghijklmnop")
        with self.assertRaises(ValueError):
            store.set_cursor("last_note", "AIzaSyD1234567890123456789012345")

        clean = store.create_followup(
            ctx=self.ctx,
            fact=f_ok,
            title="Normal follow-up",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-18T10:00:00+00:00",
            delivery_channel="telegram",
        )
        self.assertEqual(clean["status"], "created")
        bad_tr = store.transition_status(
            clean["id"],
            "completed",
            ctx=self.ctx,
            actor="user_tool",
            reason="Bearer topsecrettoken1234567890",
        )
        self.assertEqual(bad_tr["reason"], "secret_detected")

        # Check actual test credentials, not incidental prefixes in temporary paths.
        raw = json.dumps([
            dict(r) for table in ("followups", "followup_events", "kv", "cursor_meta")
            for r in store._conn.execute(f"SELECT * FROM {table}").fetchall()
        ])
        for value in (*secret_samples, "sk-proj-abcdefghijklmnopqrstuvwxyz1234",
                      "ghp_1234567890abcdefghijklmnop", "AIzaSyD1234567890123456789012345",
                      "abcdefghijklmnopqrstuvwxyz123456", "supersecretpass", "MySecretPass123",
                      "topsecrettoken1234567890"):
            self.assertNotIn(value, raw)

    def test_timezone_validation_and_dependency_blocking(self) -> None:
        self.assertEqual(validate_timezone("UTC"), "UTC")
        if _tzdb_available():
            self.assertEqual(validate_timezone("Europe/Athens"), "Europe/Athens")
            with self.assertRaises(ValueError):
                validate_timezone("Mars/Olympus_Mons")
        else:
            with self.assertRaises(TimezoneDatabaseUnavailableError):
                validate_timezone("Europe/DefinitelyNotAZone")

        astakos_db = self.root / "astakos_dep.db"
        f_parent = _sample_fact(profile_id=self.profile_id, fact_id="f_parent", slot_key="tax.doc")
        f_child = _sample_fact(profile_id=self.profile_id, fact_id="f_child", slot_key="grant.apply")
        _create_astakos_db_with_facts(astakos_db, self.profile_id, [f_parent, f_child])
        ro_client = AstakosReadOnlyClient(astakos_db)
        self.addCleanup(ro_client.close)

        store = self._open_store()
        parent = store.create_followup(
            ctx=self.ctx,
            fact=f_parent,
            title="Accountant sends tax statement",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-16T09:00:00+00:00",
            delivery_channel="telegram",
            astakos_client=ro_client,
        )
        self.assertEqual(parent["status"], "created")
        child = store.create_followup(
            ctx=self.ctx,
            fact=f_child,
            title="Submit grant application after tax statement",
            trigger_kind="dependency_gate",
            next_eval_at="2026-12-16T10:00:00+00:00",
            delivery_channel="telegram",
            dependency_followup_id=parent["id"],
            dependency_fact_id="f_parent",
            astakos_client=ro_client,
        )
        self.assertEqual(child["status"], "created")
        self.assertEqual(child["followup_status"], "blocked")
        links = store.get_fact_links(child["id"], ctx=self.ctx)
        self.assertEqual({l["role"] for l in links}, {"primary", "dependency"})


if __name__ == "__main__":
    unittest.main()
