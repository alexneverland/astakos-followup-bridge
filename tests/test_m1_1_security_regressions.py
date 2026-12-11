"""M1.1 Security & Integrity Hardening regression tests (Findings A through H)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from astakos_followup_bridge.authz_bridge import (
    ASTAKOS_SUPPORTED_SCHEMA_VERSION,
    AstakosReadOnlyClient,
    BridgeAccessContext,
    OwnerLinkPolicy,
    can_access_followup,
    can_bind_fact,
    canonical_profile_id,
    load_owner_links,
    normalize_visibility,
    resolve_verified_channel,
    sql_astakos_retrieval_filter,
)
from astakos_followup_bridge.bridge_store import (
    BridgeStore,
    TimezoneDatabaseUnavailableError,
    _tzdb_available,
    compute_delivery_idempotency_key,
    content_sha256,
    normalize_utc_iso,
    validate_timezone,
)


def _create_astakos_v3_fixture(db_path: Path) -> None:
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


def _add_fact_and_log(
    db_path: Path,
    *,
    fact_id: str,
    profile_id: str,
    owner_user_id: str,
    visibility: str,
    session_id: str = "",
    applicable_channel: str | None = None,
    status: str = "active",
    revision: int = 1,
    slot_key: str = "slot.default",
    content: str = "Fact content",
    action: str = "ADD",
    reason: str = "secret_internal_reason_note",
    insert_fact: bool = True,
) -> None:
    ts = "2026-12-10T10:00:00+00:00"
    conn = sqlite3.connect(str(db_path))
    try:
        if insert_fact:
            conn.execute(
                """
                INSERT INTO facts (
                    id, profile_id, owner_user_id, visibility, scope, session_id,
                    applicable_channel, origin_channel, memory_type, slot_key,
                    content, content_folded, status, revision, observed_at,
                    valid_from, valid_until, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'desktop', 'fact', ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
                """,
                (
                    fact_id,
                    profile_id,
                    owner_user_id,
                    visibility,
                    "session" if visibility == "session" else "global",
                    session_id,
                    applicable_channel,
                    slot_key,
                    content,
                    content.lower(),
                    status,
                    revision,
                    ts,
                    ts,
                    ts,
                    ts,
                ),
            )
        conn.execute(
            """
            INSERT INTO curator_log (ts, profile_id, session_id, action, target_id, slot_key, reason, source)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'curator')
            """,
            (ts, profile_id, session_id, action, fact_id, slot_key, reason),
        )
        conn.commit()
    finally:
        conn.close()


class M11SecurityRegressionsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.profile_dir = self.root / "profile_main"
        self.profile_dir.mkdir()
        self.profile_id = canonical_profile_id(self.profile_dir)
        self.other_profile_id = canonical_profile_id(self.root / "profile_other")
        self.astakos_db = self.root / "astakos_memory.db"
        self.bridge_db = self.root / "bridge.db"
        _create_astakos_v3_fixture(self.astakos_db)

        self.now = datetime(2026, 12, 11, 10, 0, tzinfo=timezone.utc)
        self.ctx_desk = BridgeAccessContext(
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            verified_channel="desktop",
            origin_channel="desktop",
            gateway_session_key="agent:main:local:dm:desk",
        )
        self.ctx_tg = BridgeAccessContext(
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            verified_channel="telegram",
            origin_channel="telegram",
            gateway_session_key="agent:main:telegram:dm:111",
        )
        self.ctx_unverified_ch = BridgeAccessContext(
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            verified_channel=None,
            origin_channel="telegram",
        )
        self.ctx_foreign = BridgeAccessContext(
            profile_id=self.profile_id,
            owner_user_id="owner_2",
            verified_channel="telegram",
            origin_channel="telegram",
        )

    def _open_bridge(self, *, astakos_client: AstakosReadOnlyClient | None = None) -> BridgeStore:
        store = BridgeStore(self.bridge_db, astakos_client=astakos_client)
        self.addCleanup(store.close)
        return store

    # -- Finding A: Verified channel enforcement -----------------------------

    def test_finding_a_missing_verified_channel_and_spoofed_delivery_channel_rejected(self) -> None:
        neutral_fact = {
            "id": "f_neutral",
            "profile_id": self.profile_id,
            "owner_user_id": "owner_1",
            "visibility": "user_private",
            "applicable_channel": None,
            "status": "active",
            "content": "Wait for HR email",
            "revision": 1,
        }
        desk_fact = {**neutral_fact, "id": "f_desk_only", "applicable_channel": "desktop"}

        # Missing verified_channel must fail closed everywhere
        ok, reason = can_bind_fact(self.ctx_unverified_ch, neutral_fact, delivery_channel="telegram")
        self.assertFalse(ok)
        self.assertEqual(reason, "missing_or_invalid_verified_channel")

        sql_clause, sql_params = sql_astakos_retrieval_filter(self.ctx_unverified_ch, delivery_channel="desktop")
        self.assertEqual(sql_clause, "0 = 1")
        self.assertEqual(sql_params, ())

        # Spoofed delivery_channel="desktop" on Telegram caller cannot bind or read desktop-only fact
        ok_spoof, reason_spoof = can_bind_fact(self.ctx_tg, desk_fact, delivery_channel="desktop")
        self.assertFalse(ok_spoof)
        self.assertEqual(reason_spoof, "caller_channel_mismatch_denied")

        # resolve_verified_channel rejects group/thread/unknown keys
        self.assertIsNone(resolve_verified_channel("telegram", "agent:main:telegram:group:123"))
        self.assertIsNone(resolve_verified_channel("telegram", ""))
        self.assertEqual(resolve_verified_channel("telegram", "agent:main:telegram:dm:111"), "telegram")
        self.assertEqual(resolve_verified_channel("desktop", "agent:main:local:dm:desk1"), "desktop")
        self.assertEqual(resolve_verified_channel("desktop", ""), "desktop")

        # Store-level enforcement + legitimate cross-channel scheduling preserved
        _add_fact_and_log(
            self.astakos_db,
            fact_id="f_neutral",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="user_private",
            applicable_channel=None,
            content="Wait for HR email",
        )
        _add_fact_and_log(
            self.astakos_db,
            fact_id="f_desk_only",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="user_private",
            applicable_channel="desktop",
            content="Wait for HR email",
        )
        ro = AstakosReadOnlyClient(self.astakos_db)
        self.addCleanup(ro.close)
        store = self._open_bridge(astakos_client=ro)
        rej = store.create_followup(
            ctx=self.ctx_unverified_ch,
            fact=neutral_fact,
            title="Blocked unverified caller",
            trigger_kind="waiting_external",
            next_eval_at=(self.now - timedelta(minutes=5)).isoformat(),
            delivery_channel="telegram",
            now=self.now,
        )
        self.assertEqual(rej["status"], "rejected")
        self.assertEqual(rej["reason"], "missing_or_invalid_verified_channel")

        # Legitimate cross-channel: Desktop creates channel-neutral follow-up with Telegram delivery
        ok_cross = store.create_followup(
            ctx=self.ctx_desk,
            fact=neutral_fact,
            title="Desktop created, Telegram delivered",
            trigger_kind="waiting_external",
            next_eval_at=(self.now - timedelta(minutes=5)).isoformat(),
            delivery_channel="telegram",
            source_channel="desktop",
            now=self.now,
        )
        self.assertEqual(ok_cross["status"], "created")

        # Unverified caller cannot read, list, claim, or bypass via channel='desktop'
        self.assertIsNone(store.get_followup(ok_cross["id"], ctx=self.ctx_unverified_ch, channel="desktop"))
        self.assertEqual(store.list_followups(ctx=self.ctx_unverified_ch), [])
        self.assertEqual(
            store.claim_next_due(ctx=self.ctx_unverified_ch, worker_id="w1", delivery_channel="telegram", now=self.now)["reason"],
            "missing_or_invalid_verified_channel",
        )

        # Telegram caller CAN read & complete channel-neutral follow-up
        got_tg = store.get_followup(ok_cross["id"], ctx=self.ctx_tg)
        self.assertIsNotNone(got_tg)
        done = store.transition_status(ok_cross["id"], "completed", ctx=self.ctx_tg, actor="user_tool", source_channel="telegram")
        self.assertEqual(done["status"], "transitioned")

        # Spoofing check on existing desktop-only follow-up via channel='desktop'
        desk_fu = store.create_followup(
            ctx=self.ctx_desk,
            fact=desk_fact,
            title="Desktop restricted item",
            trigger_kind="waiting_external",
            next_eval_at=(self.now - timedelta(minutes=5)).isoformat(),
            delivery_channel="desktop",
            now=self.now,
        )
        self.assertEqual(desk_fu["status"], "created")
        self.assertFalse(can_access_followup(self.ctx_unverified_ch, store.get_followup(desk_fu["id"], ctx=self.ctx_desk), channel="desktop")[0])
        self.assertFalse(can_access_followup(self.ctx_tg, store.get_followup(desk_fu["id"], ctx=self.ctx_desk), channel="desktop")[0])

    # -- Finding B: Owner Links fail-closed ----------------------------------

    def test_finding_b_owner_links_fail_closed(self) -> None:
        # Missing file -> empty policy, rejects raw UIDs, allows ONLY trusted local desktop identity
        missing_policy = load_owner_links(self.root / "nonexistent-owner-links.json")
        self.assertEqual(
            missing_policy.resolve_owner("telegram", "123456", gateway_session_key="agent:main:telegram:dm:123456"),
            "",
        )
        self.assertEqual(
            missing_policy.resolve_owner("desktop", "attacker_spoof"),
            "",
        )
        self.assertEqual(
            missing_policy.resolve_owner(
                "desktop",
                "local_owner",
                gateway_session_key="agent:main:local:dm:desk1",
                trusted_desktop_owner="local_owner",
            ),
            "local_owner",
        )
        self.assertEqual(
            missing_policy.resolve_owner("desktop", "local_owner", trusted_desktop_owner="local_owner"),
            "local_owner",
        )

        # Empty {} owner-links.json -> rejects raw Telegram/Desktop callers
        empty_obj_file = self.root / "empty_obj_links.json"
        empty_obj_file.write_text("{}", encoding="utf-8")
        empty_policy = load_owner_links(empty_obj_file)
        self.assertEqual(
            empty_policy.resolve_owner("telegram", "999", gateway_session_key="agent:main:telegram:dm:999"),
            "",
        )
        self.assertEqual(empty_policy.resolve_owner("desktop", "raw_desktop_id"), "")

        # Empty string file or malformed JSON/structures raise ValueError
        empty_file = self.root / "empty_links.json"
        empty_file.write_text("   ", encoding="utf-8")
        with self.assertRaises(ValueError):
            load_owner_links(empty_file)

        bad_transport = self.root / "bad_transport.json"
        bad_transport.write_text(json.dumps({"irc": {"u1": "owner_1"}}), encoding="utf-8")
        with self.assertRaises(ValueError):
            load_owner_links(bad_transport)

        bad_bot = self.root / "bad_bot.json"
        bad_bot.write_text(json.dumps({"telegram": {"bot:999": "owner_1"}}), encoding="utf-8")
        with self.assertRaises(ValueError):
            load_owner_links(bad_bot)

        # Valid owner-links.json -> maps DM actors, rejects groups/bots/unmapped/spoof
        valid_file = self.root / "valid_links.json"
        valid_file.write_text(
            json.dumps({"local": {"desk_uid": "owner_1"}, "telegram": {"777": "owner_1"}}),
            encoding="utf-8",
        )
        valid_policy = load_owner_links(valid_file)
        self.assertEqual(
            valid_policy.resolve_owner("telegram", "777", gateway_session_key="agent:main:telegram:dm:777"),
            "owner_1",
        )
        self.assertEqual(
            valid_policy.resolve_owner("desktop", "desk_uid", gateway_session_key="agent:main:local:dm:d1"),
            "owner_1",
        )
        self.assertEqual(
            valid_policy.resolve_owner("telegram", "777", gateway_session_key="agent:main:telegram:group:888"),
            "",
        )
        self.assertEqual(
            valid_policy.resolve_owner("telegram", "777", gateway_session_key="agent:main:telegram:dm:777", is_bot=True),
            "",
        )
        self.assertEqual(
            valid_policy.resolve_owner("telegram", "888", gateway_session_key="agent:main:telegram:dm:888"),
            "",
        )

    # -- Finding C: Curator log authorization --------------------------------

    def test_finding_c_curator_log_authorized_sanitized_and_incremental(self) -> None:
        _add_fact_and_log(
            self.astakos_db,
            fact_id="f_shared",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="user_private",
            applicable_channel=None,
            slot_key="app.acme",
            content="Shared active fact",
            reason="SENSITIVE_RAW_REASON_SHOULD_NOT_LEAK",
        )
        _add_fact_and_log(
            self.astakos_db,
            fact_id="f_foreign",
            profile_id=self.profile_id,
            owner_user_id="owner_2",
            visibility="user_private",
            slot_key="foreign.slot",
            content="Owner 2 secret",
            reason="FOREIGN_REASON",
        )
        _add_fact_and_log(
            self.astakos_db,
            fact_id="f_desk_only",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="user_private",
            applicable_channel="desktop",
            slot_key="desk.slot",
            content="Desktop only fact",
        )
        _add_fact_and_log(
            self.astakos_db,
            fact_id="f_sess",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="session",
            session_id="sess_99",
            slot_key="sess.slot",
            content="Session scoped fact",
        )
        _add_fact_and_log(
            self.astakos_db,
            fact_id="f_purged",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="user_private",
            slot_key="purged.slot",
            insert_fact=False,  # deleted/missing row in facts
            action="PURGE_FORGOTTEN",
        )
        _add_fact_and_log(
            self.astakos_db,
            fact_id="f_superseded",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="user_private",
            applicable_channel=None,
            status="superseded",
            revision=2,
            slot_key="app.acme",
            content="Superseded version",
            action="UPDATE",
        )

        client = AstakosReadOnlyClient(self.astakos_db)
        self.addCleanup(client.close)

        # Unverified channel or missing owner returns empty without moving cursor
        empty_page = client.read_curator_log_since(0, ctx=self.ctx_unverified_ch)
        self.assertEqual(empty_page.entries, [])
        self.assertEqual(empty_page.next_cursor_id, 0)

        # Telegram caller sees ONLY channel-neutral owner_1 facts (active + superseded), NOT foreign/desk-only/session/purged
        tg_page = client.read_curator_log_since(0, ctx=self.ctx_tg, delivery_channel="telegram", limit=3)
        self.assertTrue(tg_page.has_more)
        self.assertEqual(tg_page.next_cursor_id, 3)
        self.assertEqual([e["target_id"] for e in tg_page.entries], ["f_shared"])
        self.assertNotIn("session_id", tg_page.entries[0])
        self.assertNotIn("reason", tg_page.entries[0])

        tg_page2 = client.read_curator_log_since(tg_page.next_cursor_id, ctx=self.ctx_tg, delivery_channel="telegram", limit=10)
        self.assertFalse(tg_page2.has_more)
        self.assertEqual(tg_page2.next_cursor_id, 6)
        self.assertEqual([e["target_id"] for e in tg_page2.entries], ["f_superseded"])
        self.assertEqual(tg_page2.entries[0]["fact_status"], "superseded")
        self.assertEqual(tg_page2.entries[0]["fact_revision"], 2)

        # Foreign owner sees ONLY its own fact (never owner_1's), and third owner sees NOTHING
        foreign_page = client.read_curator_log_since(0, ctx=self.ctx_foreign, delivery_channel="telegram")
        self.assertEqual([e["target_id"] for e in foreign_page.entries], ["f_foreign"])
        self.assertEqual(foreign_page.next_cursor_id, 6)

        ctx_owner3 = BridgeAccessContext(
            profile_id=self.profile_id,
            owner_user_id="owner_3",
            verified_channel="telegram",
            origin_channel="telegram",
        )
        owner3_page = client.read_curator_log_since(0, ctx=ctx_owner3, delivery_channel="telegram")
        self.assertEqual(owner3_page.entries, [])
        self.assertEqual(owner3_page.next_cursor_id, 6)

    # -- Finding D: Delivery attempt invariants ------------------------------

    def test_finding_d_delivery_attempt_invariants_enforced_atomically(self) -> None:
        _add_fact_and_log(
            self.astakos_db,
            fact_id="f_dlv",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="user_private",
            applicable_channel=None,
            content="Order #101 shipping update",
            revision=2,
        )
        _add_fact_and_log(
            self.astakos_db,
            fact_id="f_dlv_uncertain",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="user_private",
            applicable_channel=None,
            content="Order #101 shipping update",
            revision=2,
        )
        ro = AstakosReadOnlyClient(self.astakos_db)
        self.addCleanup(ro.close)
        store = self._open_bridge(astakos_client=ro)
        fact = {
            "id": "f_dlv",
            "profile_id": self.profile_id,
            "owner_user_id": "owner_1",
            "visibility": "user_private",
            "applicable_channel": None,
            "status": "active",
            "content": "Order #101 shipping update",
            "revision": 2,
        }
        created = store.create_followup(
            ctx=self.ctx_desk,
            fact=fact,
            title="Order #101 ETA",
            trigger_kind="waiting_external",
            next_eval_at=(self.now - timedelta(minutes=5)).isoformat(),
            delivery_channel="telegram",
            max_sends=1,
            now=self.now,
        )
        fid = created["id"]

        # Without lease -> rejected
        no_lease = store.claim_delivery_attempt(
            fid,
            ctx=self.ctx_tg,
            worker_id="w1",
            idempotency_key="k0",
            bound_fact_id="f_dlv",
            bound_revision=2,
            target_channel="telegram",
            now=self.now,
        )
        self.assertEqual(no_lease["reason"], "lease_not_held")

        # Acquire lease for w1
        lease = store.claim_due_followup(fid, ctx=self.ctx_tg, worker_id="w1", lease_seconds=60, now=self.now)
        self.assertEqual(lease["status"], "claimed")

        # Wrong worker -> rejected
        self.assertEqual(
            store.claim_delivery_attempt(
                fid,
                ctx=self.ctx_tg,
                worker_id="w2",
                idempotency_key="k_w2",
                bound_fact_id="f_dlv",
                bound_revision=2,
                target_channel="telegram",
                now=self.now,
            )["reason"],
            "lease_not_held",
        )
        # Expired lease -> rejected
        self.assertEqual(
            store.claim_delivery_attempt(
                fid,
                ctx=self.ctx_tg,
                worker_id="w1",
                idempotency_key="k_exp",
                bound_fact_id="f_dlv",
                bound_revision=2,
                target_channel="telegram",
                now=self.now + timedelta(seconds=61),
            )["reason"],
            "lease_expired",
        )
        # Wrong target channel -> rejected
        self.assertEqual(
            store.claim_delivery_attempt(
                fid,
                ctx=self.ctx_desk,
                worker_id="w1",
                idempotency_key="k_ch",
                bound_fact_id="f_dlv",
                bound_revision=2,
                target_channel="desktop",
                now=self.now,
            )["reason"],
            "target_channel_mismatch",
        )
        # Wrong fact ID -> rejected
        self.assertEqual(
            store.claim_delivery_attempt(
                fid,
                ctx=self.ctx_tg,
                worker_id="w1",
                idempotency_key="k_fid",
                bound_fact_id="f_other",
                bound_revision=2,
                target_channel="telegram",
                now=self.now,
            )["reason"],
            "bound_fact_id_mismatch",
        )
        # Wrong revision -> rejected
        self.assertEqual(
            store.claim_delivery_attempt(
                fid,
                ctx=self.ctx_tg,
                worker_id="w1",
                idempotency_key="k_rev",
                bound_fact_id="f_dlv",
                bound_revision=1,
                target_channel="telegram",
                now=self.now,
            )["reason"],
            "bound_revision_mismatch",
        )

        # Valid claim succeeds; second distinct in-flight claim rejected
        c1 = store.claim_delivery_attempt(
            fid,
            ctx=self.ctx_tg,
            worker_id="w1",
            idempotency_key="k_valid_1",
            bound_fact_id="f_dlv",
            bound_revision=2,
            target_channel="telegram",
            now=self.now,
        )
        self.assertEqual(c1["status"], "claimed")
        c_inflight = store.claim_delivery_attempt(
            fid,
            ctx=self.ctx_tg,
            worker_id="w1",
            idempotency_key="k_valid_2",
            bound_fact_id="f_dlv",
            bound_revision=2,
            target_channel="telegram",
            now=self.now,
        )
        self.assertEqual(c_inflight["reason"], "delivery_attempt_in_flight")

        # Finalize sent -> sends_count reaches max_sends (1) -> further attempts blocked
        fin = store.finalize_delivery_attempt(
            c1["attempt_id"],
            status="sent",
            ctx=self.ctx_tg,
            worker_id="w1",
            message_id="msg_101",
            now=self.now,
        )
        self.assertEqual(fin["status"], "finalized")
        store.claim_due_followup(fid, ctx=self.ctx_tg, worker_id="w1b", lease_seconds=60, now=self.now + timedelta(seconds=10))
        self.assertEqual(
            store.claim_delivery_attempt(
                fid,
                ctx=self.ctx_tg,
                worker_id="w1b",
                idempotency_key="k_over_max",
                bound_fact_id="f_dlv",
                bound_revision=2,
                target_channel="telegram",
                now=self.now + timedelta(seconds=10),
            )["reason"],
            "max_sends_reached",
        )

        # Completed follow-up rejects delivery
        store.transition_status(fid, "completed", ctx=self.ctx_tg, actor="user_tool", now=self.now + timedelta(seconds=20))
        self.assertEqual(
            store.claim_delivery_attempt(
                fid,
                ctx=self.ctx_tg,
                worker_id="w1b",
                idempotency_key="k_completed",
                bound_fact_id="f_dlv",
                bound_revision=2,
                target_channel="telegram",
                now=self.now + timedelta(seconds=20),
            )["reason"],
            "followup_not_deliverable:completed",
        )

        # uncertain_sent blocks new delivery attempts
        f2 = store.create_followup(
            ctx=self.ctx_tg,
            fact={**fact, "id": "f_dlv_uncertain"},
            title="Uncertain item",
            trigger_kind="waiting_external",
            next_eval_at=(self.now - timedelta(minutes=5)).isoformat(),
            delivery_channel="telegram",
            max_sends=3,
            now=self.now,
        )["id"]
        store.claim_due_followup(f2, ctx=self.ctx_tg, worker_id="w_unc", lease_seconds=60, now=self.now)
        cu = store.claim_delivery_attempt(
            f2,
            ctx=self.ctx_tg,
            worker_id="w_unc",
            idempotency_key="k_u1",
            bound_fact_id="f_dlv_uncertain",
            bound_revision=2,
            target_channel="telegram",
            now=self.now,
        )
        store.finalize_delivery_attempt(cu["attempt_id"], status="uncertain", ctx=self.ctx_tg, worker_id="w_unc", error_code="timeout", now=self.now)
        self.assertEqual(
            store.claim_delivery_attempt(
                f2,
                ctx=self.ctx_tg,
                worker_id="w_unc",
                idempotency_key="k_u2",
                bound_fact_id="f_dlv_uncertain",
                bound_revision=2,
                target_channel="telegram",
                now=self.now + timedelta(minutes=5),
            )["reason"],
            "followup_not_deliverable:uncertain_sent",
        )

    # -- Finding E: Visibility validation ------------------------------------

    def test_finding_e_invalid_visibility_fails_closed_preserving_legacy_scope(self) -> None:
        self.assertEqual(normalize_visibility("team_only", "global"), "")
        self.assertEqual(normalize_visibility("public", None), "")
        self.assertEqual(normalize_visibility(123, "global"), "")  # type: ignore[arg-type]
        self.assertEqual(normalize_visibility(None, "workspace"), "")
        self.assertEqual(normalize_visibility(None, "global"), "global")
        self.assertEqual(normalize_visibility(None, "user_private"), "user_private")
        self.assertEqual(normalize_visibility("", "session"), "session")

        _add_fact_and_log(
            self.astakos_db,
            fact_id="f_bad_vis",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="org_wide",
            content="Should never become global",
        )
        _add_fact_and_log(
            self.astakos_db,
            fact_id="f_leg_priv",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="user_private",
            content="Legacy private scope works",
        )
        ro = AstakosReadOnlyClient(self.astakos_db)
        self.addCleanup(ro.close)
        store = self._open_bridge(astakos_client=ro)
        bad_vis_fact = {
            "id": "f_bad_vis",
            "profile_id": self.profile_id,
            "owner_user_id": "owner_1",
            "visibility": "org_wide",
            "scope": "global",
            "status": "active",
            "content": "Should never become global",
            "revision": 1,
        }
        ok, reason = can_bind_fact(self.ctx_tg, bad_vis_fact, delivery_channel="telegram")
        self.assertFalse(ok)
        self.assertEqual(reason, "unknown_visibility")

        res = store.create_followup(
            ctx=self.ctx_tg,
            fact=bad_vis_fact,
            title="Bad vis reject",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-18T09:00:00+00:00",
            delivery_channel="telegram",
        )
        self.assertEqual(res["reason"], "primary_fact_unauthorized")

        legacy_private_fact = {
            "id": "f_leg_priv",
            "profile_id": self.profile_id,
            "owner_user_id": "owner_1",
            "visibility": None,
            "scope": "user_private",
            "status": "active",
            "content": "Legacy private scope works",
            "revision": 1,
        }
        ok_leg = store.create_followup(
            ctx=self.ctx_tg,
            fact=legacy_private_fact,
            title="Legacy private",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-18T09:00:00+00:00",
            delivery_channel="telegram",
        )
        self.assertEqual(ok_leg["status"], "created")
        self.assertEqual(store.get_followup(ok_leg["id"], ctx=self.ctx_tg)["visibility"], "user_private")

    # -- Finding F: Content hash integrity -----------------------------------

    def test_finding_f_content_hash_integrity_verified(self) -> None:
        text = "Actual Astakos fact content"
        real_hash = content_sha256(text)
        _add_fact_and_log(
            self.astakos_db,
            fact_id="f_hash_bad",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="user_private",
            content=text,
        )
        _add_fact_and_log(
            self.astakos_db,
            fact_id="f_hash_omit",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="user_private",
            content=text,
        )
        ro = AstakosReadOnlyClient(self.astakos_db)
        self.addCleanup(ro.close)
        store = self._open_bridge(astakos_client=ro)

        # Forged hash rejected
        forged_fact = {
            "id": "f_hash_bad",
            "profile_id": self.profile_id,
            "owner_user_id": "owner_1",
            "visibility": "user_private",
            "status": "active",
            "content": text,
            "content_sha256": "0" * 64,
            "revision": 1,
        }
        rej = store.create_followup(
            ctx=self.ctx_tg,
            fact=forged_fact,
            title="Forged hash",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-18T09:00:00+00:00",
            delivery_channel="telegram",
        )
        self.assertEqual(rej["reason"], "content_hash_mismatch")

        # Empty supplied hash also rejected
        rej_empty = store.create_followup(
            ctx=self.ctx_tg,
            fact={**forged_fact, "content_sha256": ""},
            title="Empty supplied hash",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-18T09:00:00+00:00",
            delivery_channel="telegram",
        )
        self.assertEqual(rej_empty["reason"], "content_hash_mismatch")

        # Omitted hash is computed accurately
        omitted_fact = {
            "id": "f_hash_omit",
            "profile_id": self.profile_id,
            "owner_user_id": "owner_1",
            "visibility": "user_private",
            "status": "active",
            "content": text,
            "revision": 1,
        }
        ok_omit = store.create_followup(
            ctx=self.ctx_tg,
            fact=omitted_fact,
            title="Omitted hash computed",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-18T09:00:00+00:00",
            delivery_channel="telegram",
        )
        self.assertEqual(ok_omit["status"], "created")
        self.assertEqual(store.get_followup(ok_omit["id"], ctx=self.ctx_tg)["bound_content_sha256"], real_hash)

    # -- Finding G: Fact links & dependency authorization --------------------

    def test_finding_g_fact_links_and_dependencies_require_astakos_authz(self) -> None:
        _add_fact_and_log(
            self.astakos_db,
            fact_id="f_primary",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="user_private",
            content="Primary obligation",
            revision=1,
        )
        _add_fact_and_log(
            self.astakos_db,
            fact_id="f_dep_ok",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="user_private",
            content="Authorized dependency",
            revision=3,
        )
        _add_fact_and_log(
            self.astakos_db,
            fact_id="f_dep_foreign",
            profile_id=self.profile_id,
            owner_user_id="owner_2",
            visibility="user_private",
            content="Foreign dependency",
        )
        _add_fact_and_log(
            self.astakos_db,
            fact_id="f_dep_sess",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="session",
            session_id="s1",
            content="Session dependency",
        )
        _add_fact_and_log(
            self.astakos_db,
            fact_id="f_dep_desk",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="user_private",
            applicable_channel="desktop",
            content="Desktop-only dependency",
        )
        _add_fact_and_log(
            self.astakos_db,
            fact_id="f_prev_ok",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="user_private",
            status="superseded",
            revision=1,
            content="Old version of primary",
        )
        _add_fact_and_log(
            self.astakos_db,
            fact_id="f_forgotten",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="user_private",
            status="forgotten",
            content="Forgotten fact",
        )

        ro = AstakosReadOnlyClient(self.astakos_db)
        self.addCleanup(ro.close)

        store_no_verifier = BridgeStore(self.bridge_db)
        self.addCleanup(store_no_verifier.close)

        primary_fact = {
            "id": "f_primary",
            "profile_id": self.profile_id,
            "owner_user_id": "owner_1",
            "visibility": "user_private",
            "status": "active",
            "content": "Primary obligation",
            "revision": 1,
        }

        # Dependency fact without verifier is rejected
        rej_no_ver = store_no_verifier.create_followup(
            ctx=self.ctx_tg,
            fact=primary_fact,
            title="Dep without verifier",
            trigger_kind="dependency_gate",
            next_eval_at="2026-12-18T09:00:00+00:00",
            delivery_channel="telegram",
            dependency_fact_id="f_dep_ok",
        )
        self.assertEqual(rej_no_ver["reason"], "astakos_verifier_required")

        store = BridgeStore(self.bridge_db, astakos_client=ro)
        self.addCleanup(store.close)

        # Unauthorized dependencies (foreign, session, channel mismatch, missing) rejected
        for bad_dep in ("f_dep_foreign", "f_dep_sess", "f_dep_desk", "f_missing"):
            rej = store.create_followup(
                ctx=self.ctx_tg,
                fact=primary_fact,
                title=f"Bad dep {bad_dep}",
                trigger_kind="dependency_gate",
                next_eval_at="2026-12-18T09:00:00+00:00",
                delivery_channel="telegram",
                dependency_fact_id=bad_dep,
            )
            self.assertEqual(rej["status"], "rejected")
            self.assertEqual(rej["reason"], "dependency_fact_unauthorized")

        # Authorized dependency succeeds and records authoritative revision=3
        ok_fu = store.create_followup(
            ctx=self.ctx_tg,
            fact=primary_fact,
            title="Valid dependency",
            trigger_kind="dependency_gate",
            next_eval_at="2026-12-18T09:00:00+00:00",
            delivery_channel="telegram",
            dependency_fact_id="f_dep_ok",
        )
        self.assertEqual(ok_fu["status"], "created")
        self.assertEqual(ok_fu["followup_status"], "blocked")

        # add_fact_link fails closed without verifier and for unauthorized facts
        self.assertEqual(
            store_no_verifier.add_fact_link(ok_fu["id"], "f_prev_ok", role="previous_version", ctx=self.ctx_tg)["reason"],
            "astakos_verifier_required",
        )
        for bad_id in ("f_dep_foreign", "f_dep_sess", "f_dep_desk", "f_missing"):
            self.assertEqual(
                store.add_fact_link(ok_fu["id"], bad_id, role="dependency", ctx=self.ctx_tg)["reason"],
                "fact_not_found_or_unauthorized",
            )
        self.assertEqual(
            store.add_fact_link(ok_fu["id"], "f_forgotten", role="previous_version", ctx=self.ctx_tg)["reason"],
            "fact_status_not_linkable",
        )
        self.assertEqual(
            store.add_fact_link(ok_fu["id"], "f_prev_ok", role="dependency", ctx=self.ctx_tg)["reason"],
            "fact_not_active",
        )
        self.assertEqual(
            store.add_fact_link(ok_fu["id"], "f_prev_ok", role="previous_version", fact_revision=99, ctx=self.ctx_tg)["reason"],
            "fact_revision_mismatch",
        )

        # Valid previous_version link succeeds
        linked = store.add_fact_link(ok_fu["id"], "f_prev_ok", role="previous_version", ctx=self.ctx_tg)
        self.assertEqual(linked["status"], "linked")
        self.assertEqual(linked["fact_revision"], 1)

    # -- Finding H: Timezone validation --------------------------------------

    def test_finding_h_timezone_rejects_fake_zones_even_without_tzdb(self) -> None:
        self.assertEqual(validate_timezone("UTC"), "UTC")
        self.assertEqual(normalize_utc_iso("2026-12-18T09:00:00+02:00", tz_name="UTC"), "2026-12-18T07:00:00+00:00")

        if _tzdb_available():
            self.assertEqual(validate_timezone("Europe/Athens"), "Europe/Athens")
            self.assertEqual(
                normalize_utc_iso("2026-07-01T12:00:00", tz_name="Europe/Athens"),
                "2026-07-01T09:00:00+00:00",
            )
            with self.assertRaises(ValueError):
                validate_timezone("Europe/DefinitelyNotAZone")

        # Controlled fallback when tzdb is unavailable: fake AND unverified non-UTC zones MUST fail closed!
        _add_fact_and_log(
            self.astakos_db,
            fact_id="f_tz",
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            visibility="user_private",
            content="TZ test",
        )
        ro_tz = AstakosReadOnlyClient(self.astakos_db)
        self.addCleanup(ro_tz.close)
        with patch("astakos_followup_bridge.bridge_store._tzdb_available", return_value=False):
            self.assertEqual(validate_timezone("UTC"), "UTC")
            with self.assertRaises(TimezoneDatabaseUnavailableError):
                validate_timezone("Europe/DefinitelyNotAZone")
            with self.assertRaises(TimezoneDatabaseUnavailableError):
                validate_timezone("Europe/Athens")

            store = self._open_bridge(astakos_client=ro_tz)
            rej = store.create_followup(
                ctx=self.ctx_tg,
                fact={
                    "id": "f_tz",
                    "profile_id": self.profile_id,
                    "owner_user_id": "owner_1",
                    "visibility": "user_private",
                    "status": "active",
                    "content": "TZ test",
                    "revision": 1,
                },
                title="Fake TZ rejected",
                trigger_kind="waiting_external",
                next_eval_at="2026-12-18T09:00:00+00:00",
                delivery_channel="telegram",
                timezone_name="Europe/DefinitelyNotAZone",
            )
            self.assertEqual(rej["status"], "rejected")
            self.assertEqual(rej["reason"], "invalid_schedule_or_condition")


if __name__ == "__main__":
    unittest.main()
