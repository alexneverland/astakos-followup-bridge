"""Thread and multi-process concurrency tests for Windows-safe atomic leases & dedup."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from astakos_followup_bridge.authz_bridge import (
    ASTAKOS_SUPPORTED_SCHEMA_VERSION,
    AstakosReadOnlyClient,
    BridgeAccessContext,
    canonical_profile_id,
)
from astakos_followup_bridge.bridge_store import (
    BridgeStore,
    compute_delivery_idempotency_key,
    content_sha256,
)

REPO_ROOT = str(Path(__file__).resolve().parent.parent)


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
        conn.commit()
    finally:
        conn.close()


def _seed_astakos_fact(db_path: Path, profile_id: str, fact: dict) -> None:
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
            ) VALUES (?, ?, ?, ?, 'global', '', ?, ?, 'fact', ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
            """,
            (
                fact["id"],
                profile_id,
                fact.get("owner_user_id", "owner_1"),
                fact.get("visibility", "user_private"),
                fact.get("applicable_channel"),
                fact.get("origin_channel", "desktop"),
                fact.get("slot_key", ""),
                fact["content"],
                fact["content"].lower(),
                fact.get("status", "active"),
                fact.get("revision", 1),
                ts,
                ts,
                ts,
                ts,
            ),
        )
        conn.commit()
    finally:
        conn.close()


class BridgeConcurrencyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db_path = self.root / "bridge.db"
        self.astakos_db = self.root / "astakos_memory.db"
        self.profile_id = canonical_profile_id(self.root / "profile")
        _create_astakos_db(self.astakos_db)
        self.ro_client = AstakosReadOnlyClient(self.astakos_db)
        self.addCleanup(self.ro_client.close)
        self.ctx = BridgeAccessContext(
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            verified_channel="telegram",
        )
        self.now = datetime(2026, 12, 11, 10, 0, tzinfo=timezone.utc)

    def _seed_due_followup(self, store: BridgeStore, fact_id: str = "fact_race") -> str:
        fact = {
            "id": fact_id,
            "profile_id": self.profile_id,
            "owner_user_id": "owner_1",
            "visibility": "user_private",
            "applicable_channel": None,
            "origin_channel": "desktop",
            "status": "active",
            "content": "Check pending vendor reply",
            "content_sha256": content_sha256("Check pending vendor reply"),
            "revision": 1,
        }
        _seed_astakos_fact(self.astakos_db, self.profile_id, fact)
        res = store.create_followup(
            ctx=self.ctx,
            fact=fact,
            title="Vendor reply due",
            trigger_kind="deadline_no_reply",
            next_eval_at=(self.now - timedelta(minutes=10)).isoformat(),
            delivery_channel="telegram",
            now=self.now,
        )
        self.assertEqual(res["status"], "created")
        return res["id"]

    def test_two_thread_workers_race_to_claim_due_followup_across_rounds(self) -> None:
        setup_store = BridgeStore(self.db_path, astakos_client=self.ro_client)
        self.addCleanup(setup_store.close)
        s1 = BridgeStore(self.db_path, astakos_client=self.ro_client)
        s2 = BridgeStore(self.db_path, astakos_client=self.ro_client)
        self.addCleanup(s1.close)
        self.addCleanup(s2.close)

        for round_idx in range(12):
            fid = self._seed_due_followup(setup_store, fact_id=f"fact_round_{round_idx}")
            barrier = threading.Barrier(2)
            results: list[dict] = []
            res_lock = threading.Lock()

            def run_worker(store_obj: BridgeStore, wid: str) -> None:
                barrier.wait(timeout=5)
                out = store_obj.claim_due_followup(
                    fid,
                    ctx=self.ctx,
                    worker_id=wid,
                    lease_seconds=120,
                    now=self.now,
                )
                with res_lock:
                    results.append(out)

            t1 = threading.Thread(target=run_worker, args=(s1, "worker-A"))
            t2 = threading.Thread(target=run_worker, args=(s2, "worker-B"))
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

            self.assertEqual(len(results), 2)
            winners = [r for r in results if r["status"] == "claimed"]
            losers = [r for r in results if r["status"] == "not_claimed"]
            self.assertEqual(len(winners), 1, f"round {round_idx}: {results}")
            self.assertEqual(len(losers), 1, f"round {round_idx}: {results}")

            # Non-owner cannot release another worker's lease
            winner_id = winners[0]["worker_id"]
            loser_id = "worker-B" if winner_id == "worker-A" else "worker-A"
            self.assertEqual(
                s2.release_lease(fid, ctx=self.ctx, worker_id=loser_id)["reason"],
                "not_lease_owner",
            )
            # Mark completed so next round's claim_next_due only sees fresh items
            setup_store.transition_status(
                fid,
                "completed",
                ctx=self.ctx,
                actor=winner_id,
                now=self.now,
            )

    def test_two_independent_subprocesses_claim_next_due_mutually_exclusive(self) -> None:
        setup_store = BridgeStore(self.db_path, astakos_client=self.ro_client)
        fid = self._seed_due_followup(setup_store, fact_id="fact_proc_race")
        setup_store.close()

        go_at = time.time() + 0.6
        worker_code = (
            "import json, sys, time\n"
            "from datetime import datetime, timezone\n"
            f"sys.path.insert(0, {REPO_ROOT!r})\n"
            "from pathlib import Path\n"
            "from astakos_followup_bridge import BridgeAccessContext, BridgeStore\n"
            "db_path, prof, worker_id, go_ts, now_iso = sys.argv[1:6]\n"
            "ctx = BridgeAccessContext(profile_id=prof, owner_user_id='owner_1', verified_channel='telegram')\n"
            "store = BridgeStore(Path(db_path))\n"
            "try:\n"
            "    while time.time() < float(go_ts):\n"
            "        time.sleep(0.005)\n"
            "    res = store.claim_next_due(ctx=ctx, worker_id=worker_id, lease_seconds=120, now=datetime.fromisoformat(now_iso))\n"
            "    print(json.dumps(res))\n"
            "finally:\n"
            "    store.close()\n"
        )

        p1 = subprocess.Popen(
            [sys.executable, "-c", worker_code, str(self.db_path), self.profile_id, "proc-1", str(go_at), self.now.isoformat()],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        p2 = subprocess.Popen(
            [sys.executable, "-c", worker_code, str(self.db_path), self.profile_id, "proc-2", str(go_at), self.now.isoformat()],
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
        statuses = sorted([r1["status"], r2["status"]])
        self.assertEqual(statuses, ["claimed", "none_due"], f"r1={r1}, r2={r2}")
        winner = r1 if r1["status"] == "claimed" else r2
        self.assertEqual(winner["id"], fid)

    def test_expired_lease_reclaim_and_concurrent_dedup_and_delivery_attempt(self) -> None:
        s1 = BridgeStore(self.db_path, astakos_client=self.ro_client)
        s2 = BridgeStore(self.db_path, astakos_client=self.ro_client)
        self.addCleanup(s1.close)
        self.addCleanup(s2.close)

        fact = {
            "id": "fact_shared_race",
            "profile_id": self.profile_id,
            "owner_user_id": "owner_1",
            "visibility": "user_private",
            "applicable_channel": None,
            "origin_channel": "desktop",
            "status": "active",
            "content": "Concurrent create + attempt race",
            "content_sha256": content_sha256("Concurrent create + attempt race"),
            "revision": 1,
        }
        _seed_astakos_fact(self.astakos_db, self.profile_id, fact)

        # Concurrent create_followup with same dedup_key
        barrier = threading.Barrier(2)
        creates: list[dict] = []
        lock = threading.Lock()

        def do_create(st: BridgeStore) -> None:
            barrier.wait(timeout=5)
            out = st.create_followup(
                ctx=self.ctx,
                fact=fact,
                title="Race dedup",
                trigger_kind="waiting_external",
                next_eval_at=(self.now - timedelta(minutes=1)).isoformat(),
                delivery_channel="telegram",
                now=self.now,
            )
            with lock:
                creates.append(out)

        t1 = threading.Thread(target=do_create, args=(s1,))
        t2 = threading.Thread(target=do_create, args=(s2,))
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)

        created = [c for c in creates if c["status"] == "created"]
        rejected = [c for c in creates if c["status"] == "rejected"]
        self.assertEqual(len(created), 1, creates)
        self.assertEqual(len(rejected), 1, creates)
        self.assertEqual(rejected[0]["reason"], "duplicate_open_followup")
        fid = created[0]["id"]

        # Worker A claims lease; before expiry Worker B fails; after expiry Worker B wins
        c_a = s1.claim_due_followup(fid, ctx=self.ctx, worker_id="wA", lease_seconds=60, now=self.now)
        self.assertEqual(c_a["status"], "claimed")
        c_b_early = s2.claim_due_followup(
            fid,
            ctx=self.ctx,
            worker_id="wB",
            lease_seconds=60,
            now=self.now + timedelta(seconds=30),
        )
        self.assertEqual(c_b_early["status"], "not_claimed")
        c_b_expired = s2.claim_due_followup(
            fid,
            ctx=self.ctx,
            worker_id="wB",
            lease_seconds=60,
            now=self.now + timedelta(seconds=61),
        )
        self.assertEqual(c_b_expired["status"], "claimed")

        # Concurrent delivery attempt claim with identical idempotency_key
        ikey = compute_delivery_idempotency_key(fid, fact["id"], 1, "win1")
        b2 = threading.Barrier(2)
        dlv_results: list[dict] = []

        def do_dlv(st: BridgeStore) -> None:
            b2.wait(timeout=5)
            out = st.claim_delivery_attempt(
                fid,
                ctx=self.ctx,
                worker_id="wB",
                idempotency_key=ikey,
                bound_fact_id=fact["id"],
                bound_revision=1,
                target_channel="telegram",
                now=self.now,
            )
            with lock:
                dlv_results.append(out)

        td1 = threading.Thread(target=do_dlv, args=(s1,))
        td2 = threading.Thread(target=do_dlv, args=(s2,))
        td1.start()
        td2.start()
        td1.join(timeout=10)
        td2.join(timeout=10)

        self.assertEqual(sorted(r["status"] for r in dlv_results), ["claimed", "duplicate_attempt"])


if __name__ == "__main__":
    unittest.main()
