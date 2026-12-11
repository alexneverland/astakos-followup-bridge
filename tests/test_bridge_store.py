"""Unit, migration, rollback, deduplication, immutability, and secret-screening tests for BridgeStore."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from zoneinfo import ZoneInfoNotFoundError

from astakos_followup_bridge.authz_bridge import BridgeAccessContext, canonical_profile_id
from astakos_followup_bridge.bridge_store import (
    SCHEMA_VERSION,
    BridgeStore,
    _tzdb_available,
    compute_delivery_idempotency_key,
    content_sha256,
    validate_timezone,
)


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
        self.profile_id = canonical_profile_id(self.root / "profile")
        self.ctx = BridgeAccessContext(
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            verified_channel="telegram",
            origin_channel="telegram",
        )

    def _open_store(self, *, fault_hook=None) -> BridgeStore:
        store = BridgeStore(self.db_path, fault_hook=fault_hook)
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

        fact = _sample_fact(profile_id=self.profile_id)
        created = store.create_followup(
            ctx=self.ctx,
            fact=fact,
            title="Acme Corp reply check",
            trigger_kind="deadline_no_reply",
            next_eval_at="2026-12-18T09:00:00+02:00",
            delivery_channel="telegram",
            timezone_name="Europe/Athens",
        )
        self.assertEqual(created["status"], "created")
        store.close()

        # Re-open existing v1 DB: idempotent, preserves existing data
        reopened = self._open_store()
        self.assertEqual(reopened.get_schema_version(), SCHEMA_VERSION)
        fetched = reopened.get_followup(created["id"], ctx=self.ctx)
        self.assertIsNotNone(fetched)
        self.assertEqual(fetched["next_eval_at_utc"], "2026-12-18T07:00:00+00:00")
        self.assertEqual(fetched["timezone"], "Europe/Athens")

    def test_migration_fault_rollback_and_tx_atomicity(self) -> None:
        def fail_migration(op_name: str) -> None:
            if op_name == "migrate_v1":
                raise RuntimeError("simulated crash during migration")

        with self.assertRaises(RuntimeError):
            BridgeStore(self.db_path, fault_hook=fail_migration)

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
        self.assertEqual(store.get_schema_version(), 1)

        # Fault mid create_followup rolls back BOTH followups and followup_events
        def fail_create(op_name: str) -> None:
            if op_name == "create_followup":
                raise RuntimeError("simulated disk error mid-create")

        store._fault_hook = fail_create
        with self.assertRaises(RuntimeError):
            store.create_followup(
                ctx=self.ctx,
                fact=_sample_fact(profile_id=self.profile_id),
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
        fact = _sample_fact(profile_id=self.profile_id)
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
        created = store.create_followup(
            ctx=self.ctx,
            fact=_sample_fact(profile_id=self.profile_id),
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
        fact = _sample_fact(profile_id=self.profile_id)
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

        claim1 = store.claim_delivery_attempt(
            fid,
            ctx=self.ctx,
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
        ikey2 = compute_delivery_idempotency_key(fid, fact["id"], fact["revision"], "2026-12-12T10:00Z")
        claim2 = store.claim_delivery_attempt(
            fid,
            ctx=self.ctx,
            idempotency_key=ikey2,
            bound_fact_id=fact["id"],
            bound_revision=fact["revision"],
            target_channel="telegram",
            now=now + timedelta(days=1),
        )
        fin2 = store.finalize_delivery_attempt(
            claim2["attempt_id"],
            status="uncertain",
            ctx=self.ctx,
            error_code="send_timeout",
            now=now + timedelta(days=1),
        )
        self.assertEqual(fin2["followup_status"], "uncertain_sent")
        row2 = store.get_followup(fid, ctx=self.ctx)
        self.assertEqual(row2["status"], "uncertain_sent")

    def test_secrets_are_never_stored_anywhere(self) -> None:
        store = self._open_store()
        secret_samples = [
            "Follow up on sk-proj-abcdefghijklmnopqrstuvwxyz1234",
            "Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456",
            "postgres://admin:supersecretpass@db.example.com:5432/prod",
            "Ο κωδικός πρόσβασης είναι MySecretPass123",
        ]
        for s in secret_samples:
            res = store.create_followup(
                ctx=self.ctx,
                fact=_sample_fact(profile_id=self.profile_id, fact_id="f_sec"),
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
            fact=_sample_fact(profile_id=self.profile_id, fact_id="f_sec2"),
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
            fact=_sample_fact(profile_id=self.profile_id, fact_id="f_ok"),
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

        # Verify raw DB has zero secret substrings
        raw = json.dumps(
            [dict(r) for r in store._conn.execute("SELECT * FROM followups").fetchall()]
            + [dict(r) for r in store._conn.execute("SELECT * FROM followup_events").fetchall()]
        )
        self.assertNotIn("sk-proj-", raw)
        self.assertNotIn("ghp_", raw)
        self.assertNotIn("Bearer", raw)

    def test_timezone_validation_and_dependency_blocking(self) -> None:
        store = self._open_store()
        self.assertEqual(validate_timezone("Europe/Athens"), "Europe/Athens")
        if _tzdb_available():
            with self.assertRaises(ValueError):
                validate_timezone("Mars/Olympus_Mons")
        else:
            with self.assertRaises(ValueError):
                validate_timezone("Invalid Timezone!")

        parent = store.create_followup(
            ctx=self.ctx,
            fact=_sample_fact(profile_id=self.profile_id, fact_id="f_parent", slot_key="tax.doc"),
            title="Accountant sends tax statement",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-16T09:00:00+00:00",
            delivery_channel="telegram",
        )
        child = store.create_followup(
            ctx=self.ctx,
            fact=_sample_fact(profile_id=self.profile_id, fact_id="f_child", slot_key="grant.apply"),
            title="Submit grant application after tax statement",
            trigger_kind="dependency_gate",
            next_eval_at="2026-12-16T10:00:00+00:00",
            delivery_channel="telegram",
            dependency_followup_id=parent["id"],
            dependency_fact_id="f_parent",
        )
        self.assertEqual(child["status"], "created")
        self.assertEqual(child["followup_status"], "blocked")
        links = store.get_fact_links(child["id"], ctx=self.ctx)
        self.assertEqual({l["role"] for l in links}, {"primary", "dependency"})


if __name__ == "__main__":
    unittest.main()
