"""Fail-closed authorization & read-only Astakos contract tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from astakos_followup_bridge.authz_bridge import (
    ASTAKOS_SUPPORTED_SCHEMA_VERSION,
    AstakosReadOnlyClient,
    AstakosSchemaVersionError,
    BridgeAccessContext,
    can_access_followup,
    can_bind_fact,
    canonical_profile_id,
    load_owner_links,
)
from astakos_followup_bridge.bridge_store import BridgeStore, content_sha256


def _create_synthetic_astakos_v3_db(db_path: Path, *, schema_version: int = ASTAKOS_SUPPORTED_SCHEMA_VERSION) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(
            f"""
            PRAGMA journal_mode=WAL;
            CREATE TABLE schema_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            INSERT INTO schema_meta(key, value) VALUES ('schema_version', '{int(schema_version)}');
            INSERT INTO schema_meta(key, value) VALUES ('mutation_seq', '7');

            CREATE TABLE facts (
                id                    TEXT PRIMARY KEY,
                profile_id            TEXT NOT NULL DEFAULT '',
                owner_user_id         TEXT NOT NULL DEFAULT '',
                visibility            TEXT NOT NULL DEFAULT 'global',
                scope                 TEXT NOT NULL DEFAULT 'global',
                session_id            TEXT NOT NULL DEFAULT '',
                applicable_channel    TEXT,
                origin_channel        TEXT NOT NULL DEFAULT '',
                memory_type           TEXT NOT NULL DEFAULT 'fact',
                slot_key              TEXT NOT NULL DEFAULT '',
                entity                TEXT NOT NULL DEFAULT '',
                entity_id             TEXT NOT NULL DEFAULT '',
                attribute             TEXT NOT NULL DEFAULT '',
                domain                TEXT NOT NULL DEFAULT '',
                structured_value_json TEXT NOT NULL DEFAULT '{{}}',
                content               TEXT NOT NULL,
                content_folded        TEXT NOT NULL,
                provenance_source     TEXT NOT NULL DEFAULT 'curator',
                provenance_ref        TEXT NOT NULL DEFAULT '',
                verification_state    TEXT NOT NULL DEFAULT 'user_confirmed',
                confidence            REAL NOT NULL DEFAULT 0.9,
                importance            REAL NOT NULL DEFAULT 0.7,
                status                TEXT NOT NULL DEFAULT 'active',
                superseded_by         TEXT,
                superseded_by_ids_json TEXT NOT NULL DEFAULT '[]',
                merged_from_json      TEXT NOT NULL DEFAULT '[]',
                revision              INTEGER NOT NULL DEFAULT 1,
                observed_at           TEXT NOT NULL DEFAULT '',
                valid_from            TEXT NOT NULL,
                valid_until           TEXT,
                relation_type         TEXT NOT NULL DEFAULT '',
                state_markers_json    TEXT NOT NULL DEFAULT '[]',
                embedding             BLOB,
                embed_model           TEXT NOT NULL DEFAULT '',
                recall_count          INTEGER NOT NULL DEFAULT 0,
                last_recalled_at      TEXT,
                created_at            TEXT NOT NULL,
                updated_at            TEXT NOT NULL
            );

            CREATE TABLE curator_log (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                ts         TEXT NOT NULL,
                profile_id TEXT NOT NULL DEFAULT '',
                session_id TEXT NOT NULL DEFAULT '',
                action     TEXT NOT NULL,
                target_id  TEXT,
                slot_key   TEXT,
                reason     TEXT NOT NULL DEFAULT '',
                source     TEXT NOT NULL DEFAULT 'curator'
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
    owner_user_id: str,
    visibility: str,
    session_id: str = "",
    applicable_channel: str | None = None,
    origin_channel: str = "desktop",
    status: str = "active",
    content: str = "Synthetic test fact",
    slot_key: str = "",
    valid_from: str = "2026-12-01T00:00:00+00:00",
    valid_until: str | None = None,
) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            INSERT INTO facts (
                id, profile_id, owner_user_id, visibility, scope, session_id,
                applicable_channel, origin_channel, memory_type, slot_key,
                content, content_folded, status, revision, observed_at,
                valid_from, valid_until, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'fact', ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)
            """,
            (
                fact_id,
                profile_id,
                owner_user_id,
                visibility,
                "session" if visibility == "session" else "global",
                session_id,
                applicable_channel,
                origin_channel,
                slot_key,
                content,
                content.lower(),
                status,
                valid_from,
                valid_from,
                valid_until,
                valid_from,
                valid_from,
            ),
        )
        conn.execute(
            "INSERT INTO curator_log (ts, profile_id, session_id, action, target_id, slot_key, reason) "
            "VALUES (?, ?, ?, 'ADD', ?, ?, 'fact')",
            (valid_from, profile_id, session_id, fact_id, slot_key),
        )
        conn.commit()
    finally:
        conn.close()


class BridgeAuthzAndReadOnlyContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.home_a = self.root / "profile_a"
        self.home_b = self.root / "profile_b"
        self.home_a.mkdir()
        self.home_b.mkdir()
        self.prof_a = canonical_profile_id(self.home_a)
        self.prof_b = canonical_profile_id(self.home_b)

        self.astakos_db = self.root / "astakos_memory.db"
        self.bridge_db = self.root / "bridge.db"
        _create_synthetic_astakos_v3_db(self.astakos_db)

        self.ctx_owner1_tg = BridgeAccessContext(
            profile_id=self.prof_a,
            owner_user_id="owner_1",
            verified_channel="telegram",
            origin_channel="telegram",
            gateway_session_key="agent:main:telegram:dm:111",
        )
        self.ctx_owner1_desk = BridgeAccessContext(
            profile_id=self.prof_a,
            owner_user_id="owner_1",
            verified_channel="desktop",
            origin_channel="desktop",
            gateway_session_key="agent:main:local:dm:desk1",
        )

    def test_fail_closed_missing_foreign_session_and_channel_boundaries(self) -> None:
        base_fact = {
            "id": "f1",
            "profile_id": self.prof_a,
            "owner_user_id": "owner_1",
            "visibility": "user_private",
            "applicable_channel": None,
            "status": "active",
            "content": "Wait for supplier invoice until 2026-12-20",
            "revision": 1,
        }

        # Missing owner -> denied
        ctx_missing = BridgeAccessContext(profile_id=self.prof_a, owner_user_id="", verified_channel="telegram")
        ok, reason = can_bind_fact(ctx_missing, base_fact, delivery_channel="telegram")
        self.assertFalse(ok)
        self.assertEqual(reason, "missing_owner_identity")

        # Foreign owner -> denied
        ctx_foreign = BridgeAccessContext(profile_id=self.prof_a, owner_user_id="owner_2", verified_channel="telegram")
        ok, reason = can_bind_fact(ctx_foreign, base_fact, delivery_channel="telegram")
        self.assertFalse(ok)
        self.assertEqual(reason, "foreign_owner_denied")

        # Cross profile -> denied
        ctx_other_prof = BridgeAccessContext(profile_id=self.prof_b, owner_user_id="owner_1", verified_channel="telegram")
        ok, reason = can_bind_fact(ctx_other_prof, base_fact, delivery_channel="telegram")
        self.assertFalse(ok)
        self.assertEqual(reason, "cross_profile_denied")

        # Session visibility -> strictly forbidden
        sess_fact = {**base_fact, "visibility": "session"}
        ok, reason = can_bind_fact(self.ctx_owner1_tg, sess_fact, delivery_channel="telegram")
        self.assertFalse(ok)
        self.assertEqual(reason, "session_visibility_forbidden")

        # Desktop-only fact -> denied for Telegram delivery or Telegram caller
        desk_fact = {**base_fact, "applicable_channel": "desktop"}
        ok, reason = can_bind_fact(self.ctx_owner1_tg, desk_fact, delivery_channel="telegram")
        self.assertFalse(ok)
        self.assertEqual(reason, "channel_mismatch_denied")

        ok, reason = can_bind_fact(self.ctx_owner1_tg, desk_fact, delivery_channel="desktop")
        self.assertFalse(ok)
        self.assertEqual(reason, "caller_channel_mismatch_denied")

        ok, reason = can_bind_fact(self.ctx_owner1_desk, desk_fact, delivery_channel="desktop")
        self.assertTrue(ok, reason)

        # Store also denies follow-up access across owners and channels
        _insert_astakos_fact(
            self.astakos_db,
            fact_id="f_sess_store",
            profile_id=self.prof_a,
            owner_user_id="owner_1",
            visibility="session",
            session_id="sess_store",
            content=base_fact["content"],
        )
        _insert_astakos_fact(
            self.astakos_db,
            fact_id="f_desk_store",
            profile_id=self.prof_a,
            owner_user_id="owner_1",
            visibility="user_private",
            applicable_channel="desktop",
            content=base_fact["content"],
        )
        ro_client = AstakosReadOnlyClient(self.astakos_db)
        self.addCleanup(ro_client.close)
        store = BridgeStore(self.bridge_db, astakos_client=ro_client)
        self.addCleanup(store.close)

        res_sess = store.create_followup(
            ctx=self.ctx_owner1_tg,
            fact={**sess_fact, "id": "f_sess_store"},
            title="Should fail",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-20T09:00:00+00:00",
            delivery_channel="telegram",
        )
        self.assertEqual(res_sess["reason"], "primary_fact_unauthorized")

        res_desk = store.create_followup(
            ctx=self.ctx_owner1_desk,
            fact={**desk_fact, "id": "f_desk_store"},
            title="Desktop-only follow-up",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-20T09:00:00+00:00",
            delivery_channel="desktop",
        )
        self.assertEqual(res_desk["status"], "created")
        # Telegram caller of same owner MUST NOT read/mutate desktop-restricted follow-up
        self.assertIsNone(store.get_followup(res_desk["id"], ctx=self.ctx_owner1_tg))
        self.assertEqual(store.list_followups(ctx=self.ctx_owner1_tg), [])
        self.assertIsNone(store.get_followup(res_desk["id"], ctx=ctx_foreign))
        self.assertIsNone(store.get_followup(res_desk["id"], ctx=ctx_missing))

    def test_owner_links_resolution_and_cross_channel_shared_completion(self) -> None:
        links_file = self.root / "owner-links.json"
        links_file.write_text(
            json.dumps(
                {
                    "local": {"desktop_local": "owner_primary"},
                    "telegram": {"987654": "owner_primary"},
                }
            ),
            encoding="utf-8",
        )
        policy = load_owner_links(links_file)
        desk_uid = policy.resolve_owner(
            "desktop",
            "desktop_local",
            gateway_session_key="agent:main:local:dm:desk1",
        )
        tg_uid = policy.resolve_owner(
            "telegram",
            "987654",
            gateway_session_key="agent:main:telegram:dm:987654",
        )
        self.assertEqual(desk_uid, "owner_primary")
        self.assertEqual(tg_uid, "owner_primary")

        # Bot or non-DM or unmapped spoofing fails closed
        self.assertEqual(
            policy.resolve_owner("telegram", "987654", gateway_session_key="agent:main:telegram:dm:987654", is_bot=True),
            "",
        )
        self.assertEqual(
            policy.resolve_owner("telegram", "bot:123", gateway_session_key="agent:main:telegram:dm:123"),
            "",
        )
        self.assertEqual(
            policy.resolve_owner("telegram", "owner_primary", gateway_session_key="agent:main:telegram:group:55"),
            "",
        )
        self.assertEqual(
            policy.resolve_owner("telegram", "owner_primary", gateway_session_key="agent:main:telegram:dm:999"),
            "",
        )

        # Cross-channel Desktop creation + Telegram completion for channel-neutral fact
        _insert_astakos_fact(
            self.astakos_db,
            fact_id="f_shared_1",
            profile_id=self.prof_a,
            owner_user_id="owner_primary",
            visibility="user_private",
            applicable_channel=None,
            content="Ordered package #SK-100",
        )
        ro_client = AstakosReadOnlyClient(self.astakos_db)
        self.addCleanup(ro_client.close)
        store = BridgeStore(self.bridge_db, astakos_client=ro_client)
        self.addCleanup(store.close)
        ctx_d = BridgeAccessContext(profile_id=self.prof_a, owner_user_id=desk_uid, verified_channel="desktop")
        ctx_t = BridgeAccessContext(profile_id=self.prof_a, owner_user_id=tg_uid, verified_channel="telegram")
        shared_fact = {
            "id": "f_shared_1",
            "profile_id": self.prof_a,
            "owner_user_id": "owner_primary",
            "visibility": "user_private",
            "applicable_channel": None,
            "status": "active",
            "content": "Ordered package #SK-100",
            "revision": 1,
        }
        created = store.create_followup(
            ctx=ctx_d,
            fact=shared_fact,
            title="Package SK-100 ETA",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-18T12:00:00+00:00",
            delivery_channel="telegram",
            source_channel="desktop",
        )
        self.assertEqual(created["status"], "created")
        tr = store.transition_status(
            created["id"],
            "completed",
            ctx=ctx_t,
            actor="user_tool",
            source_channel="telegram",
            reason="delivered",
        )
        self.assertEqual(tr["status"], "transitioned")
        row = store.get_followup(created["id"], ctx=ctx_d)
        self.assertEqual(row["status"], "completed")
        self.assertEqual(row["closed_from_channel"], "telegram")

    def test_astakos_readonly_client_enforces_schema_readonly_and_authz(self) -> None:
        now = datetime(2026, 12, 11, 10, 0, tzinfo=timezone.utc)
        _insert_astakos_fact(
            self.astakos_db,
            fact_id="f_ok",
            profile_id=self.prof_a,
            owner_user_id="owner_1",
            visibility="user_private",
            applicable_channel=None,
            content="Shared private fact",
            slot_key="slot.shared",
        )
        _insert_astakos_fact(
            self.astakos_db,
            fact_id="f_desk",
            profile_id=self.prof_a,
            owner_user_id="owner_1",
            visibility="user_private",
            applicable_channel="desktop",
            content="Desktop-only private fact",
            slot_key="slot.desk",
        )
        _insert_astakos_fact(
            self.astakos_db,
            fact_id="f_sess",
            profile_id=self.prof_a,
            owner_user_id="owner_1",
            visibility="session",
            session_id="sess_1",
            content="Session-only ephemeral fact",
        )
        _insert_astakos_fact(
            self.astakos_db,
            fact_id="f_foreign",
            profile_id=self.prof_a,
            owner_user_id="owner_2",
            visibility="user_private",
            content="Foreign owner fact",
        )

        client = AstakosReadOnlyClient(self.astakos_db)
        self.addCleanup(client.close)
        self.assertEqual(client.verify_schema_version(), 3)
        self.assertEqual(client.get_mutation_seq(), 7)

        # Connection must refuse any writes (mode=ro + query_only=ON)
        with self.assertRaises(sqlite3.OperationalError):
            client._conn.execute(
                "UPDATE facts SET content = 'hacked' WHERE id = 'f_ok'"
            )

        # Authorized shared fact accessible from Telegram
        got_ok = client.get_authorized_fact("f_ok", self.ctx_owner1_tg, delivery_channel="telegram", now=now)
        self.assertIsNotNone(got_ok)
        self.assertEqual(got_ok["content_sha256"], content_sha256("Shared private fact"))

        # Desktop-only denied from Telegram, allowed from Desktop
        self.assertIsNone(client.get_authorized_fact("f_desk", self.ctx_owner1_tg, delivery_channel="telegram", now=now))
        self.assertIsNotNone(client.get_authorized_fact("f_desk", self.ctx_owner1_desk, delivery_channel="desktop", now=now))

        # Session and foreign facts denied completely
        self.assertIsNone(client.get_authorized_fact("f_sess", self.ctx_owner1_desk, delivery_channel="desktop", now=now))
        self.assertIsNone(client.get_authorized_fact("f_foreign", self.ctx_owner1_desk, delivery_channel="desktop", now=now))
        self.assertIsNone(client.get_fact_lineage_snapshot("f_foreign", self.ctx_owner1_desk, delivery_channel="desktop"))

        # Missing owner denied
        ctx_empty = BridgeAccessContext(profile_id=self.prof_a, owner_user_id="", verified_channel="desktop")
        self.assertIsNone(client.get_authorized_fact("f_ok", ctx_empty, delivery_channel="desktop", now=now))

        # curator_log cursor scan works read-only and authorizes per owner & channel
        page_tg = client.read_curator_log_since(0, ctx=self.ctx_owner1_tg, delivery_channel="telegram")
        self.assertEqual([e["target_id"] for e in page_tg.entries], ["f_ok"])
        self.assertEqual(page_tg.next_cursor_id, 4)

        page_desk = client.read_curator_log_since(0, ctx=self.ctx_owner1_desk, delivery_channel="desktop")
        self.assertEqual([e["target_id"] for e in page_desk.entries], ["f_ok", "f_desk"])
        self.assertEqual(page_desk.next_cursor_id, 4)

        # Unsupported Astakos schema version fails closed
        bad_db = self.root / "astakos_v4.db"
        _create_synthetic_astakos_v3_db(bad_db, schema_version=4)
        with self.assertRaises(AstakosSchemaVersionError):
            AstakosReadOnlyClient(bad_db)


if __name__ == "__main__":
    unittest.main()
