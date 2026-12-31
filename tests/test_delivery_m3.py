"""Milestone M3 regression tests: Send Gate, Pre-send Barrier, DeliveryRunner, Shadow Mode, and Late Receipts."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from typing import Any, Callable, Dict, List, Optional

import numpy as np

from astakos_followup_bridge import (
    ASTAKOS_SUPPORTED_SCHEMA_VERSION,
    AstakosReadOnlyClient,
    AutonomousCoexistenceReader,
    BridgeAccessContext,
    BridgeStore,
    DeliveryRunner,
    HermesCliTransport,
    NotificationRenderer,
    OwnerLinkPolicy,
    ParsedTransportResult,
    RecipientAuthorizer,
    Reconciler,
    SCHEMA_VERSION,
    SendGate,
    SendGatePolicy,
    compute_delivery_idempotency_key,
    content_sha256,
    parse_hermes_send_result,
    resolve_gate_tzinfo,
    resolve_hermes_executable,
)
from astakos_followup_bridge.bridge_store import (
    _apply_migration_v1,
    _apply_migration_v2,
    _apply_migration_v3,
)

from os import environ

# Test an explicitly selected Memory checkout, or the installed dependency.
if environ.get("ASTAKOS_MEMORY_REPO"):
    memory_root = str(Path(environ["ASTAKOS_MEMORY_REPO"]).resolve())
    if memory_root not in sys.path:
        sys.path.insert(0, memory_root)

from astakos_memory.authz import AccessContext as AstakosAccessContext  # type: ignore[import-not-found]
from astakos_memory.store import AstakosStore  # type: ignore[import-not-found]


class _SyntheticEmbedder:
    dim = 8
    model_name = "synthetic-m3-test"

    def embed_documents(self, texts: list[str]) -> list[np.ndarray]:
        out: list[np.ndarray] = []
        for text in texts:
            digest = hashlib.sha256((text or "").encode("utf-8")).digest()
            raw = np.array([float(b) + 1.0 for b in digest[: self.dim]], dtype=np.float32)
            norm = float(np.linalg.norm(raw)) or 1.0
            out.append(raw / norm)
        return out

    def embed_query(self, text: str) -> np.ndarray:
        return self.embed_documents([text])[0]


class _MockTransport:
    def __init__(self, handler: Optional[Callable[[Dict[str, Any]], ParsedTransportResult]] = None) -> None:
        self.calls: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        self._handler = handler

    def send(
        self,
        *,
        target: str,
        message: str,
        channel: str,
        idempotency_key: str,
        timeout_seconds: int = 120,
    ) -> ParsedTransportResult:
        req = {
            "target": target,
            "message": message,
            "channel": channel,
            "idempotency_key": idempotency_key,
            "timeout_seconds": timeout_seconds,
        }
        with self._lock:
            self.calls.append(req)
            idx = len(self.calls)
        if self._handler is not None:
            return self._handler(req)
        return ParsedTransportResult(outcome="sent", message_id=f"tg_msg_{idx}")


def _create_synthetic_autonomous_db(
    db_path: Path,
    *,
    last_send: Optional[float] = None,
    active_subjects: List[str] = (),
) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS followups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                key TEXT UNIQUE,
                kind TEXT,
                why TEXT,
                subject TEXT,
                status TEXT DEFAULT 'active'
            )
            """
        )
        conn.execute("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT)")
        if last_send is not None:
            conn.execute("INSERT OR REPLACE INTO kv(k, v) VALUES ('last_send', ?)", (repr(last_send),))
        for i, subj in enumerate(active_subjects):
            conn.execute(
                "INSERT INTO followups(key, kind, why, subject, status) VALUES (?, 'practical', 'utility', ?, 'active')",
                (f"auto:{i}", subj),
            )
        conn.commit()
    finally:
        conn.close()


class M3SendGateAndDeliveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.profile_dir = self.root / "profile"
        self.profile_dir.mkdir()
        self.profile_id = str(self.profile_dir.resolve()).lower() if sys.platform.startswith("win") else str(self.profile_dir.resolve())
        self.astakos_db = self.root / "astakos_memory.db"
        self.bridge_db = self.root / "bridge.db"
        self.auto_db = self.root / "autonomous_followups.db"

        self.embedder = _SyntheticEmbedder()
        self.astakos = AstakosStore(self.astakos_db, self.embedder, profile_id=self.profile_id)  # type: ignore[arg-type]
        self.addCleanup(self.astakos.close)
        self.ro = AstakosReadOnlyClient(self.astakos_db)
        self.addCleanup(self.ro.close)
        self.store = BridgeStore(self.bridge_db, astakos_client=self.ro)
        self.addCleanup(self.store.close)
        self.reconciler = Reconciler(self.store, self.ro)

        self.actx = AstakosAccessContext(
            profile_id=self.profile_id,
            session_id="",
            user_id="owner_1",
            origin_channel="desktop",
            verified_channel="desktop",
        )
        self.bctx_tg = BridgeAccessContext(
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            verified_channel="telegram",
            origin_channel="telegram",
            gateway_session_key="agent:main:telegram:dm:555000111",
        )
        self.bctx_desk = BridgeAccessContext(
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            verified_channel="desktop",
            origin_channel="desktop",
            gateway_session_key="agent:main:local:dm:desk1",
        )
        self.bctx_other = BridgeAccessContext(
            profile_id=self.profile_id,
            owner_user_id="owner_2",
            verified_channel="telegram",
            origin_channel="telegram",
            gateway_session_key="agent:main:telegram:dm:999000222",
        )
        self.owner_links = OwnerLinkPolicy(
            links={
                "desktop": {"owner_1": "owner_1", "owner_2": "owner_2"},
                "telegram": {"555000111": "owner_1", "999000222": "owner_2"},
            },
            linked_owners=frozenset({"owner_1", "owner_2"}),
        )
        self.recipient_auth = RecipientAuthorizer(
            {
                ("owner_1", "telegram"): "telegram:555000111",
                ("owner_1", "desktop"): "desktop:local_main",
                ("owner_2", "telegram"): "telegram:999000222",
            },
            owner_links=self.owner_links,
        )
        self.renderer = NotificationRenderer(default_language="el", max_lines=6, max_chars=1200)
        # 2026-12-11 10:00 EET (UTC+2) = 08:00 UTC -> outside quiet hours (23:00-08:00)
        self.now = datetime(2026, 12, 11, 8, 0, tzinfo=timezone.utc)

    def _add_fact_and_followup(
        self,
        *,
        slot_key: str,
        content: Optional[str] = None,
        title: str = "Παραλαβή SSD από courier",
        trigger_kind: str = "waiting_external",
        next_eval_at: Optional[datetime] = None,
        deadline: Optional[datetime] = None,
        max_sends: int = 2,
        delivery_channel: str = "telegram",
        applicable_channel: Optional[str] = None,
        structured_value: Optional[Dict[str, Any]] = None,
        condition: Optional[Dict[str, Any]] = None,
        dependency_followup_id: Optional[str] = None,
        dependency_fact_id: Optional[str] = None,
        dedup_key: Optional[str] = None,
        initial_status: Optional[str] = None,
        fact_now: Optional[datetime] = None,
        create_ctx: Optional[BridgeAccessContext] = None,
    ) -> tuple[str, str]:
        eff_now = fact_now or (self.now - timedelta(hours=2))
        eff_content = content or f"Παραλαβή SSD από courier [{slot_key}]."
        fact = self.astakos.add_fact(
            eff_content,
            ctx=self.actx,
            slot_key=slot_key,
            entity=title[:30],
            attribute=str((condition or {}).get("category") or "status"),
            visibility="user_private",
            applicable_channel=applicable_channel,
            structured_value=structured_value or {},
            now=eff_now,
        )
        fid_fact = fact["id"]
        eval_dt = next_eval_at or (self.now - timedelta(minutes=5))
        res = self.store.create_followup(
            ctx=create_ctx or self.bctx_tg,
            fact_id=fid_fact,
            title=title,
            trigger_kind=trigger_kind,
            next_eval_at=eval_dt.isoformat(),
            deadline=deadline.isoformat() if deadline else None,
            delivery_channel=delivery_channel,
            max_sends=max_sends,
            condition=condition or {},
            dependency_followup_id=dependency_followup_id,
            dependency_fact_id=dependency_fact_id,
            dedup_key=dedup_key,
            initial_status=initial_status,
            now=eff_now + timedelta(minutes=1),
        )
        self.assertEqual(res["status"], "created", msg=f"Failed to create followup: {res}")
        return fid_fact, res["id"]

    def _make_runner(
        self,
        *,
        policy: Optional[SendGatePolicy] = None,
        transport: Optional[Any] = None,
        live_delivery_enabled: bool = True,
        autonomous_db: Optional[Path] = None,
    ) -> DeliveryRunner:
        reader = AutonomousCoexistenceReader(autonomous_db) if autonomous_db is not None else None
        gate = SendGate(self.store, policy=policy or SendGatePolicy(), autonomous_reader=reader)
        return DeliveryRunner(
            self.store,
            self.ro,
            gate,
            self.renderer,
            self.recipient_auth,
            transport=transport,
            live_delivery_enabled=live_delivery_enabled,
        )

    def test_explicit_memory_suppression_fences_new_and_existing_manual_delivery(self) -> None:
        fact, followup = self._add_fact_and_followup(slot_key="m3.explicit-suppression")
        snap = self.ro.get_fact_lineage_snapshot(fact, self.bctx_tg, delivery_channel="telegram")
        runner = self._make_runner()
        self.assertTrue(runner.verifier.verify(followup, ctx=self.bctx_tg, now=self.now, require_lease=False).ok)

        # Simulate a current binding made by a previous version before it checked suppression.
        snap["structured_value"] = {"followup_v1": {"notification_suppressed": True}}
        with patch.object(self.ro, "get_fact_lineage_snapshot", return_value=snap):
            preview = runner.run_shadow(ctx=self.bctx_tg, now=self.now)
        self.assertEqual(preview.would_send_followup_ids, ())
        self.assertEqual(preview.pre_send_rejected, {followup: "source_notification_suppressed"})

        with patch.object(self.ro, "get_authorized_fact", return_value=snap):
            create = self.store.create_followup(
                ctx=self.bctx_tg, fact_id=fact, title="No rearm", trigger_kind="waiting_external",
                next_eval_at=self.now.isoformat(), delivery_channel="telegram", now=self.now,
            )
        self.assertEqual(create, {"status": "rejected", "reason": "source_notification_suppressed"})
        self.assertEqual(self.store._conn.execute("SELECT COUNT(*) FROM delivery_attempts").fetchone()[0], 0)

    # -- 1. Quiet hours, midnight boundaries & Europe/Athens DST ------------

    def test_quiet_hours_midnight_and_europe_athens_dst(self) -> None:
        _, fid = self._add_fact_and_followup(
            slot_key="m3.dst",
            next_eval_at=datetime(2026, 3, 28, 12, 0, tzinfo=timezone.utc),
            fact_now=datetime(2026, 1, 15, 10, 0, tzinfo=timezone.utc),
        )
        fu = self.store.get_followup(fid, ctx=self.bctx_tg)
        gate = SendGate(self.store, policy=SendGatePolicy(timezone="Europe/Athens", quiet_start_hour=23, quiet_end_hour=8))

        # Winter (EET = UTC+2): 22:59 local = 20:59 UTC (eligible), 23:00 local = 21:00 UTC (held_night),
        # 00:15 local next day = 22:15 UTC (held_night), 07:59 local = 05:59 UTC (held_night), 08:00 local = 06:00 UTC (eligible)
        for utc_dt, exp_decision, exp_hr in [
            (datetime(2026, 12, 11, 20, 59, tzinfo=timezone.utc), "eligible", 22),
            (datetime(2026, 12, 11, 21, 0, tzinfo=timezone.utc), "held_night", 23),
            (datetime(2026, 12, 11, 22, 15, tzinfo=timezone.utc), "held_night", 0),
            (datetime(2026, 12, 12, 5, 59, tzinfo=timezone.utc), "held_night", 7),
            (datetime(2026, 12, 12, 6, 0, tzinfo=timezone.utc), "eligible", 8),
        ]:
            dec = gate.evaluate_followup(fu, ctx=self.bctx_tg, now=utc_dt)
            self.assertEqual(dec.decision, exp_decision, msg=f"Failed at {utc_dt.isoformat()}: {dec}")
            self.assertEqual(dec.local_hour, exp_hr)

        # Spring forward 2026-03-29 (switch at 01:00 UTC: EET UTC+2 -> EEST UTC+3):
        # At 04:30 UTC it is ALREADY 07:30 EEST (held_night), at 05:00 UTC it is ALREADY 08:00 EEST (eligible)!
        dec_pre8_eest = gate.evaluate_followup(fu, ctx=self.bctx_tg, now=datetime(2026, 3, 29, 4, 59, tzinfo=timezone.utc))
        self.assertEqual(dec_pre8_eest.decision, "held_night")
        self.assertEqual(dec_pre8_eest.local_hour, 7)

        dec_8_eest = gate.evaluate_followup(fu, ctx=self.bctx_tg, now=datetime(2026, 3, 29, 5, 0, tzinfo=timezone.utc))
        self.assertEqual(dec_8_eest.decision, "eligible")
        self.assertEqual(dec_8_eest.local_hour, 8)

        # Summer EEST (UTC+3): 20:00 UTC = 23:00 EEST -> held_night
        dec_23_eest = gate.evaluate_followup(fu, ctx=self.bctx_tg, now=datetime(2026, 7, 15, 20, 0, tzinfo=timezone.utc))
        self.assertEqual(dec_23_eest.decision, "held_night")
        self.assertEqual(dec_23_eest.local_hour, 23)

        # Fall back 2026-10-25 (switch at 01:00 UTC: EEST UTC+3 -> EET UTC+2):
        # At 05:30 UTC it is 07:30 EET (held_night), at 06:00 UTC it is 08:00 EET (eligible)
        dec_fb_7 = gate.evaluate_followup(fu, ctx=self.bctx_tg, now=datetime(2026, 10, 25, 5, 30, tzinfo=timezone.utc))
        self.assertEqual(dec_fb_7.decision, "held_night")
        self.assertEqual(dec_fb_7.local_hour, 7)
        dec_fb_8 = gate.evaluate_followup(fu, ctx=self.bctx_tg, now=datetime(2026, 10, 25, 6, 0, tzinfo=timezone.utc))
        self.assertEqual(dec_fb_8.decision, "eligible")
        self.assertEqual(dec_fb_8.local_hour, 8)

        # Fail-closed zone validation remains enforced for unknown/other unbacked zones
        with self.assertRaises(ValueError):
            resolve_gate_tzinfo("Mars/Phobos")

    # -- 2. Cooldown, muted categories, max_sends, due/not-due, deadlines ---

    def test_cooldown_muted_max_sends_due_and_deadline_policy(self) -> None:
        _, fid = self._add_fact_and_followup(
            slot_key="m3.cd",
            condition={"category": "curiosity"},
        )
        gate = SendGate(self.store, policy=SendGatePolicy(cooldown_minutes=90, muted_categories=frozenset({"risk"})))
        fu = self.store.get_followup(fid, ctx=self.bctx_tg)

        # Cooldown boundary: send at now - 89m59s => held_cooldown; at now - 90m00s => eligible
        self.store.set_last_send_ts(self.profile_id, "owner_1", (self.now - timedelta(minutes=89, seconds=59)).timestamp())
        d_hold = gate.evaluate_followup(fu, ctx=self.bctx_tg, now=self.now)
        self.assertEqual(d_hold.decision, "held_cooldown")
        self.assertGreaterEqual(d_hold.cooldown_remaining_seconds, 1)

        self.store.set_last_send_ts(self.profile_id, "owner_1", self.now.timestamp())
        d_pass = gate.evaluate_followup(fu, ctx=self.bctx_tg, now=self.now + timedelta(minutes=90))
        self.assertEqual(d_pass.decision, "eligible")

        # Durable store category mute & unmute
        t_after_cd = self.now + timedelta(minutes=91)
        self.store.set_category_mute(self.profile_id, "owner_1", "curiosity", reason="annoyed", muted=True)
        self.assertEqual(gate.evaluate_followup(fu, ctx=self.bctx_tg, now=t_after_cd).decision, "held_muted")
        self.store.set_category_mute(self.profile_id, "owner_1", "curiosity", muted=False)
        self.assertEqual(gate.evaluate_followup(fu, ctx=self.bctx_tg, now=t_after_cd).decision, "eligible")

        # Future next_eval -> not_due
        _, fid_future = self._add_fact_and_followup(
            slot_key="m3.future",
            next_eval_at=self.now + timedelta(hours=3),
        )
        self.assertEqual(gate.evaluate_followup(self.store.get_followup(fid_future, ctx=self.bctx_tg), ctx=self.bctx_tg, now=self.now + timedelta(minutes=91)).decision, "not_due")

        # Passed deadline WITHOUT send_on_deadline_passed -> expired (never auto-send!)
        _, fid_dl_exp = self._add_fact_and_followup(
            slot_key="m3.dl.exp",
            deadline=self.now + timedelta(minutes=5),
            next_eval_at=self.now - timedelta(minutes=1),
        )
        self.assertEqual(gate.evaluate_followup(self.store.get_followup(fid_dl_exp, ctx=self.bctx_tg), ctx=self.bctx_tg, now=t_after_cd).decision, "expired")

        # deadline_no_reply WITH explicit send_on_deadline_passed=True stays eligible past deadline
        _, fid_dl_send = self._add_fact_and_followup(
            slot_key="m3.dl.send",
            trigger_kind="deadline_no_reply",
            next_eval_at=self.now - timedelta(minutes=1),
            deadline=self.now + timedelta(minutes=5),
            condition={"send_on_deadline_passed": True},
        )
        self.assertEqual(gate.evaluate_followup(self.store.get_followup(fid_dl_send, ctx=self.bctx_tg), ctx=self.bctx_tg, now=t_after_cd).decision, "eligible")

        # max_sends_reached enforcement after 1 confirmed send when max_sends=1
        _, fid_max1 = self._add_fact_and_followup(slot_key="m3.max1", max_sends=1)
        transport = _MockTransport()
        runner = self._make_runner(transport=transport, live_delivery_enabled=True)
        rep1 = runner.deliver_followup(fid_max1, ctx=self.bctx_tg, worker_id="w1", now=t_after_cd)
        self.assertEqual(rep1.status, "sent")
        self.assertEqual(gate.evaluate_followup(self.store.get_followup(fid_max1, ctx=self.bctx_tg), ctx=self.bctx_tg, now=t_after_cd + timedelta(minutes=100)).decision, "max_sends_reached")

    # -- 3. Dependencies, restore divergence, batch limit & channel group ---

    def test_dependencies_restore_divergence_and_batch_limits(self) -> None:
        # Blocked dependency
        f_dep, fid_dep = self._add_fact_and_followup(slot_key="m3.dep.parent")
        _, fid_child = self._add_fact_and_followup(
            slot_key="m3.dep.child",
            trigger_kind="dependency_gate",
            dependency_followup_id=fid_dep,
            dependency_fact_id=f_dep,
        )
        gate = SendGate(self.store)
        self.assertEqual(gate.evaluate_followup(self.store.get_followup(fid_child, ctx=self.bctx_tg), ctx=self.bctx_tg, now=self.now).decision, "held_dependency")

        # Restore divergence hold
        _, fid_rest = self._add_fact_and_followup(slot_key="m3.rest")
        self.store.transition_status(
            fid_rest,
            "needs_recheck",
            ctx=self.bctx_tg,
            actor="reconciler",
            event_type="ASTAKOS_RESTORE_DETECTED",
            reason="backup_restore",
            now=self.now,
        )
        self.assertEqual(gate.evaluate_followup(self.store.get_followup(fid_rest, ctx=self.bctx_tg), ctx=self.bctx_tg, now=self.now).decision, "held_restore_divergence")

        # Batch limit: 4 due Telegram followups + 1 Desktop-restricted followup -> at most 3 in 1 DM, never mixing Desktop!
        ids_tg: List[str] = []
        for idx in range(4):
            _, fid = self._add_fact_and_followup(
                slot_key=f"m3.batch.{idx}",
                title=f"Εκκρεμότητα #{idx} Vega-{8440 + idx}",
                next_eval_at=self.now - timedelta(minutes=30 - idx),
            )
            ids_tg.append(fid)
        _, fid_desk_only = self._add_fact_and_followup(
            slot_key="m3.batch.desk",
            title="Μόνο Desktop εργασία",
            next_eval_at=self.now - timedelta(minutes=2),
            delivery_channel="desktop",
            applicable_channel="desktop",
            create_ctx=self.bctx_desk,
        )

        batch_dec = gate.evaluate_batch(
            [
                self.store.get_followup(i, ctx=self.bctx_tg)
                for i in ids_tg
            ] + [self.store.get_followup(fid_desk_only, ctx=self.bctx_desk)],
            ctx=self.bctx_tg,
            now=self.now,
        )
        self.assertEqual(batch_dec.eligible_ids, tuple(ids_tg[:3]))
        self.assertEqual(batch_dec.deferred_batch_overflow, (ids_tg[3],))
        self.assertEqual(batch_dec.decisions[fid_desk_only].decision, "unauthorized")

        # Live batch delivery sends ONE combined DM (<= 6 lines) for the 3 eligible items and sets cooldown!
        transport = _MockTransport()
        runner = self._make_runner(transport=transport, live_delivery_enabled=True)
        batch_rep = runner.deliver_batch(ctx=self.bctx_tg, worker_id="w_batch", now=self.now)
        self.assertEqual(batch_rep.status, "sent")
        self.assertEqual(batch_rep.followup_ids, tuple(ids_tg[:3]))
        self.assertEqual(len(transport.calls), 1)
        sent_lines = [ln for ln in transport.calls[0]["message"].splitlines() if ln.strip()]
        self.assertLessEqual(len(sent_lines), 6)

    # -- 4. Pre-send barrier: revision, structured change, FORGET, authz, recipient --

    def test_presend_barrier_blocks_stale_changed_forgotten_unauthorized_and_recipient_spoof(self) -> None:
        transport = _MockTransport()
        runner = self._make_runner(transport=transport, live_delivery_enabled=True)

        # 4a: Revision + structured_value change between binding and send (without reconciling yet)
        f_struct, fid_struct = self._add_fact_and_followup(
            slot_key="m3.bar.struct",
            structured_value={"eta": "14:00"},
        )
        self.astakos.update_fact(
            "Παραλαβή SSD από courier στις 16:00.",
            ctx=self.actx,
            replaces_id=f_struct,
            slot_key="m3.bar.struct",
            replace_structured_value=True,
            structured_value={"eta": "16:00"},
            now=self.now - timedelta(minutes=2),
        )
        r_sup = runner.deliver_followup(fid_struct, ctx=self.bctx_tg, worker_id="w_bar", now=self.now)
        self.assertEqual(r_sup.status, "aborted_pre_send")
        self.assertIn("fact_not_active:superseded", r_sup.reason)
        self.assertEqual(r_sup.needs_reconciliation, (fid_struct,))

        # 4b: In-place revision drift and structured_sha256 drift
        f_inplace, fid_inplace = self._add_fact_and_followup(
            slot_key="m3.bar.inplace",
            structured_value={"eta": "10:00"},
        )
        conn = sqlite3.connect(str(self.astakos_db))
        try:
            conn.execute("UPDATE facts SET revision = 2 WHERE id = ?", (f_inplace,))
            conn.commit()
        finally:
            conn.close()
        r_rev = runner.deliver_followup(fid_inplace, ctx=self.bctx_tg, worker_id="w_bar", now=self.now)
        self.assertEqual(r_rev.status, "aborted_pre_send")
        self.assertEqual(r_rev.reason, "fact_revision_changed")
        self.assertEqual(r_rev.needs_reconciliation, (fid_inplace,))

        f_struct_in, fid_struct_in = self._add_fact_and_followup(
            slot_key="m3.bar.struct_in",
            structured_value={"eta": "10:00"},
        )
        conn = sqlite3.connect(str(self.astakos_db))
        try:
            conn.execute(
                "UPDATE facts SET structured_value_json = ? WHERE id = ?",
                (json.dumps({"eta": "12:30"}), f_struct_in),
            )
            conn.commit()
        finally:
            conn.close()
        r_sv = runner.deliver_followup(fid_struct_in, ctx=self.bctx_tg, worker_id="w_bar", now=self.now)
        self.assertEqual(r_sv.status, "aborted_pre_send")
        self.assertEqual(r_sv.reason, "fact_structured_value_changed")

        # 4c: FORGET pre-send
        f_fgt, fid_fgt = self._add_fact_and_followup(slot_key="m3.bar.forget")
        self.astakos.forget_fact(f_fgt, ctx=self.actx, now=self.now - timedelta(minutes=1))
        r_fgt = runner.deliver_followup(fid_fgt, ctx=self.bctx_tg, worker_id="w_bar", now=self.now)
        self.assertEqual(r_fgt.status, "aborted_pre_send")
        self.assertEqual(r_fgt.reason, "fact_not_active:forgotten")
        self.assertEqual(r_fgt.needs_reconciliation, (fid_fgt,))

        # 4d: Foreign owner & wrong delivery channel rejected
        _, fid_own = self._add_fact_and_followup(slot_key="m3.bar.own")
        r_foreign = runner.deliver_followup(fid_own, ctx=self.bctx_other, worker_id="w_bar", now=self.now)
        self.assertEqual(r_foreign.status, "refused")

        # 4e: Recipient spoof/override & recipient change rejected before transport
        r_override = runner.deliver_followup(
            fid_own,
            ctx=self.bctx_tg,
            worker_id="w_bar",
            target_override="telegram:-1009999999",
            now=self.now,
        )
        self.assertEqual(r_override.status, "aborted_pre_send")
        self.assertEqual(r_override.reason, "recipient_mismatch")

        _, fid_rc = self._add_fact_and_followup(
            slot_key="m3.bar.rc",
            condition={"recipient": "telegram:111111111"},
        )
        r_changed = runner.deliver_followup(fid_rc, ctx=self.bctx_tg, worker_id="w_bar", now=self.now)
        self.assertEqual(r_changed.status, "aborted_pre_send")
        self.assertEqual(r_changed.reason, "recipient_changed")

        # Zero external sends happened across ALL barrier aborts!
        self.assertEqual(len(transport.calls), 0)

        # Group/broadcast target rejected by RecipientAuthorizer
        with self.assertRaises(ValueError):
            RecipientAuthorizer({("owner_1", "telegram"): "telegram:-1001234567890"})

    # -- 5. Concurrent claims, transport failures, timeouts & uncertain ------

    def test_concurrent_claims_uncertain_failures_and_proven_not_sent(self) -> None:
        # 5a: Two concurrent workers racing on deliver_followup -> exactly 1 sends!
        _, fid_race = self._add_fact_and_followup(slot_key="m3.race")
        transport_race = _MockTransport()
        runner_race = self._make_runner(transport=transport_race, live_delivery_enabled=True)

        def _worker(wid: str):
            return runner_race.deliver_followup(fid_race, ctx=self.bctx_tg, worker_id=wid, now=self.now)

        with ThreadPoolExecutor(max_workers=2) as pool:
            res_a, res_b = list(pool.map(_worker, ["wA", "wB"]))
        statuses = sorted([res_a.status, res_b.status])
        self.assertEqual(statuses, ["refused", "sent"])
        self.assertEqual(len(transport_race.calls), 1)

        # 5b: Proven failure (rc=2 usage error / delivery='none') -> failed, sends_count=0, no cooldown, retry succeeds!
        t_seq = self.now + timedelta(minutes=120)
        _, fid_fail = self._add_fact_and_followup(slot_key="m3.fail", next_eval_at=t_seq - timedelta(minutes=1))
        fail_transport = _MockTransport(
            lambda _req: parse_hermes_send_result(1, json.dumps({"error": "network unreachable", "delivery": "none", "retryable": True}), "")
        )
        runner_fail = self._make_runner(transport=fail_transport, live_delivery_enabled=True)
        rep_fail = runner_fail.deliver_followup(fid_fail, ctx=self.bctx_tg, worker_id="w_fail", now=t_seq)
        self.assertEqual(rep_fail.status, "failed")
        fu_after_fail = self.store.get_followup(fid_fail, ctx=self.bctx_tg)
        self.assertEqual(fu_after_fail["sends_count"], 0)
        self.assertEqual(fu_after_fail["status"], "active")

        ok_transport = _MockTransport()
        runner_retry = self._make_runner(transport=ok_transport, live_delivery_enabled=True)
        rep_ok = runner_retry.deliver_followup(fid_fail, ctx=self.bctx_tg, worker_id="w_ok", now=t_seq + timedelta(seconds=5))
        self.assertEqual(rep_ok.status, "sent")
        self.assertEqual(rep_ok.message_id, "tg_msg_1")
        self.assertEqual(self.store.get_followup(fid_fail, ctx=self.bctx_tg)["sends_count"], 1)

        # 5c: Ambiguous outcomes -> ALL become uncertain_sent with ZERO automatic resend!
        base_t = t_seq + timedelta(minutes=120)
        ambiguous_cases = [
            ("malformed", lambda _req: parse_hermes_send_result(0, "not json {", "")),
            ("missing_mid", lambda _req: parse_hermes_send_result(0, json.dumps({"success": True}), "")),
            ("partial", lambda _req: parse_hermes_send_result(1, json.dumps({"error": "p", "delivery": "partial", "delivered_message_ids": ["1"]}), "")),
            ("nonzero_rc", lambda _req: parse_hermes_send_result(1, "", "connection reset")),
            ("timeout", lambda _req: parse_hermes_send_result(124, "", "timed out")),
            ("crash", lambda _req: (_ for _ in ()).throw(RuntimeError("boom after send"))),
        ]
        for i, (label, fn) in enumerate(ambiguous_cases):
            cur_t = base_t + timedelta(days=i)
            _, fid_amb = self._add_fact_and_followup(slot_key=f"m3.amb.{label}", next_eval_at=cur_t - timedelta(minutes=1))
            tr = _MockTransport(fn)
            r_amb = self._make_runner(transport=tr, live_delivery_enabled=True)
            rep_amb = r_amb.deliver_followup(fid_amb, ctx=self.bctx_tg, worker_id=f"w_{label}", now=cur_t)
            self.assertEqual(rep_amb.status, "uncertain", msg=f"{label}: {rep_amb}")
            fu_amb = self.store.get_followup(fid_amb, ctx=self.bctx_tg)
            self.assertEqual(fu_amb["status"], "uncertain_sent")
            self.assertEqual(fu_amb["sends_count"], 0)
            # Re-attempting delivery MUST NOT double-send!
            rep_dup = r_amb.deliver_followup(fid_amb, ctx=self.bctx_tg, worker_id="w_retry", now=cur_t + timedelta(minutes=120))
            self.assertEqual(rep_dup.status, "refused")
            self.assertEqual(len(tr.calls), 1)

    # -- 6. Late delivery receipts & append-only evidence -------------------

    def test_late_delivery_receipt_preserves_fencing_and_resolves_safely(self) -> None:
        _, fid = self._add_fact_and_followup(slot_key="m3.late")
        t_claim = self.now
        # Worker A acquires lease (generation=1, ttl=5s) and claims delivery attempt
        clm = self.store.claim_due_followup(fid, ctx=self.bctx_tg, worker_id="worker_A", lease_seconds=5, now=t_claim)
        self.assertEqual(clm["status"], "claimed")
        gen_a = int(clm["lease_generation"])
        idem = compute_delivery_idempotency_key(fid, self.store.get_followup(fid, ctx=self.bctx_tg)["bound_fact_id"], 1, "w1")
        att = self.store.claim_delivery_attempt(
            fid,
            ctx=self.bctx_tg,
            worker_id="worker_A",
            idempotency_key=idem,
            bound_fact_id=self.store.get_followup(fid, ctx=self.bctx_tg)["bound_fact_id"],
            bound_revision=1,
            target_channel="telegram",
            lease_generation=gen_a,
            now=t_claim,
        )
        attempt_id = att["attempt_id"]

        # Lease expires and reclaim_expired_leases quarantines attempt -> uncertain & followup -> uncertain_sent (gen=2)
        t_late = t_claim + timedelta(seconds=30)
        self.store.reclaim_expired_leases(now=t_late)
        fu_unc = self.store.get_followup(fid, ctx=self.bctx_tg)
        self.assertEqual(fu_unc["status"], "uncertain_sent")
        gen_after_reclaim = int(fu_unc["lease_generation"])
        self.assertGreater(gen_after_reclaim, gen_a)

        # Late finalize by Worker A MUST be blocked (quarantined attempt already finalized as uncertain)
        fin_late = self.store.finalize_delivery_attempt(
            attempt_id,
            status="sent",
            ctx=self.bctx_tg,
            worker_id="worker_A",
            lease_generation=gen_a,
            message_id="tg_late_777",
            now=t_late,
        )
        self.assertEqual(fin_late["status"], "already_finalized")
        self.assertEqual(fin_late["attempt_status"], "uncertain")

        # Forged worker / forged generation rejected on late evidence too
        self.assertEqual(
            self.store.record_late_delivery_evidence(
                attempt_id,
                ctx=self.bctx_tg,
                worker_id="forged_worker",
                lease_generation=gen_a,
                message_id="tg_late_777",
                now=t_late,
            )["reason"],
            "attempt_worker_mismatch",
        )
        self.assertEqual(
            self.store.record_late_delivery_evidence(
                attempt_id,
                ctx=self.bctx_tg,
                worker_id="worker_A",
                lease_generation=99,
                message_id="tg_late_777",
                now=t_late,
            )["reason"],
            "attempt_generation_mismatch",
        )
        self.assertEqual(
            self.store.record_late_delivery_evidence(
                attempt_id,
                ctx=self.bctx_tg,
                worker_id="worker_A",
                lease_generation=gen_a,
                message_id="sk-proj-abcdefghijklmnopqrstuvwxyz1234",
                now=t_late,
            )["reason"],
            "secret_detected",
        )

        # Genuine Worker A records append-only late receipt without altering lifecycle, fencing, or sends_count!
        ev_res = self.store.record_late_delivery_evidence(
            attempt_id,
            ctx=self.bctx_tg,
            worker_id="worker_A",
            lease_generation=gen_a,
            evidence_kind="late_confirmed_receipt",
            message_id="tg_late_777",
            target_recipient="telegram:555000111",
            raw_outcome="sent:delayed_response",
            observed_at=t_late,
            now=t_late,
        )
        self.assertEqual(ev_res["status"], "recorded")
        ev_id = ev_res["evidence_id"]
        fu_still_unc = self.store.get_followup(fid, ctx=self.bctx_tg)
        self.assertEqual(fu_still_unc["status"], "uncertain_sent")
        self.assertEqual(fu_still_unc["lease_generation"], gen_after_reclaim)
        self.assertEqual(fu_still_unc["sends_count"], 0)

        # Immutability triggers block UPDATE / DELETE on delivery_receipt_evidence
        with self.store._lock:
            with self.assertRaises(sqlite3.DatabaseError):
                self.store._conn.execute("UPDATE delivery_receipt_evidence SET message_id = 'hacked' WHERE id = ?", (ev_id,))
            with self.assertRaises(sqlite3.DatabaseError):
                self.store._conn.execute("DELETE FROM delivery_receipt_evidence WHERE id = ?", (ev_id,))

        # Explicit resolution settles uncertain_sent -> completed with the confirmed message_id
        settled = self.store.resolve_uncertain_delivery(
            fid,
            ctx=self.bctx_tg,
            resolution="confirm_sent",
            evidence_id=ev_id,
            now=t_late + timedelta(minutes=1),
        )
        self.assertEqual(settled["status"], "resolved")
        self.assertEqual(settled["new_status"], "completed")
        fu_done = self.store.get_followup(fid, ctx=self.bctx_tg)
        self.assertEqual(fu_done["last_sent_msg_id"], "tg_late_777")
        self.assertEqual(fu_done["sends_count"], 1)

        # Even if late receipt arrives AFTER terminal completion (and simulated live delivery timeout mid-flight),
        # late evidence still records cleanly and NEVER re-opens terminal state!
        ev2 = self.store.record_late_delivery_evidence(
            attempt_id,
            ctx=self.bctx_tg,
            worker_id="worker_A",
            lease_generation=gen_a,
            evidence_kind="late_confirmed_receipt",
            message_id="tg_late_777",
            now=t_late + timedelta(minutes=2),
        )
        self.assertEqual(ev2["status"], "already_recorded")
        self.assertEqual(self.store.get_followup(fid, ctx=self.bctx_tg)["status"], "completed")

        # Simulate DeliveryRunner late evidence path when transport finishes after lease expiry
        t_runner_late = t_late + timedelta(minutes=120)
        _, fid_rl = self._add_fact_and_followup(slot_key="m3.runner.late", next_eval_at=t_runner_late - timedelta(minutes=1))
        def _slow_send(_req):
            # Force lease expiry inside bridge DB before transport finishes!
            with self.store._lock:
                self.store._conn.execute(
                    "UPDATE followups SET lease_until_utc = ? WHERE id = ?",
                    ((t_runner_late - timedelta(seconds=10)).isoformat(), fid_rl),
                )
            return ParsedTransportResult(outcome="sent", message_id="tg_arrived_late_888")

        runner_late = self._make_runner(transport=_MockTransport(_slow_send), live_delivery_enabled=True)
        rep_rl = runner_late.deliver_followup(fid_rl, ctx=self.bctx_tg, worker_id="w_slow", now=t_runner_late)
        self.assertEqual(rep_rl.status, "late_evidence_recorded")
        self.assertEqual(len(rep_rl.late_evidence_ids), 1)

    # -- 7. Windows executable resolution & HermesCliTransport default off --

    def test_windows_executable_resolution_and_transport_default_disabled(self) -> None:
        fake_path_dir = self.root / "bin_on_path"
        fake_venv_dir = self.root / "venv" / "Scripts"
        fake_path_dir.mkdir(parents=True)
        fake_venv_dir.mkdir(parents=True)

        # Neither exists -> not found
        exe_none, err_none = resolve_hermes_executable(path_env="", trusted_venv_scripts=[fake_venv_dir])
        self.assertIsNone(exe_none)
        self.assertEqual(err_none, "hermes_executable_not_found")

        # Fallback to trusted venv Scripts directory when PATH is empty
        venv_exe = fake_venv_dir / "hermes.exe"
        venv_exe.write_text("", encoding="utf-8")
        exe_venv, err_venv = resolve_hermes_executable(path_env="", trusted_venv_scripts=[fake_venv_dir])
        self.assertEqual(exe_venv, venv_exe.resolve())
        self.assertEqual(err_venv, "")

        # PATH takes precedence over venv when present
        path_exe = fake_path_dir / "hermes.exe"
        path_exe.write_text("", encoding="utf-8")
        # POSIX shutil.which requires the fixture to be executable.
        path_exe.chmod(0o700)
        exe_path, err_path = resolve_hermes_executable(path_env=str(fake_path_dir), trusted_venv_scripts=[fake_venv_dir])
        self.assertEqual(exe_path, path_exe.resolve())
        self.assertEqual(err_path, "")

        # HermesCliTransport refuses to send by default when live_delivery_enabled=False
        tr_default = HermesCliTransport()
        res_off = tr_default.send(target="telegram:555000111", message="hi", channel="telegram", idempotency_key="k1")
        self.assertEqual(res_off.outcome, "failed")
        self.assertEqual(res_off.error_code, "live_delivery_disabled")

        # DeliveryRunner refuses live delivery by default
        runner_default = self._make_runner(live_delivery_enabled=False)
        _, fid = self._add_fact_and_followup(slot_key="m3.off")
        rep_off = runner_default.deliver_followup(fid, ctx=self.bctx_tg, worker_id="w_off", now=self.now)
        self.assertEqual(rep_off.status, "refused")
        self.assertEqual(rep_off.reason, "live_delivery_disabled")

    # -- 8. Coexistence with synthetic Autonomous DB ------------------------

    def test_coexistence_with_synthetic_autonomous_db(self) -> None:
        _, fid = self._add_fact_and_followup(
            slot_key="m3.auto.coexist",
            title="Παραλαβή SSD από courier",
        )
        # Recent Autonomous send (20m ago) -> Bridge holds for cooldown + reports topic overlap!
        _create_synthetic_autonomous_db(
            self.auto_db,
            last_send=(self.now - timedelta(minutes=20)).timestamp(),
            active_subjects=["Παραλαβή SSD"],
        )
        reader = AutonomousCoexistenceReader(self.auto_db)
        gate_cool = SendGate(self.store, policy=SendGatePolicy(cooldown_minutes=90), autonomous_reader=reader)
        dec_cool = gate_cool.evaluate_followup(self.store.get_followup(fid, ctx=self.bctx_tg), ctx=self.bctx_tg, now=self.now)
        self.assertEqual(dec_cool.decision, "held_cooldown")
        self.assertIn("autonomous", dec_cool.reason)

        # Past 90m cooldown -> eligible with non-empty topic overlap hint!
        dec_ok = gate_cool.evaluate_followup(
            self.store.get_followup(fid, ctx=self.bctx_tg),
            ctx=self.bctx_tg,
            now=self.now + timedelta(minutes=75),
        )
        self.assertEqual(dec_ok.decision, "eligible")
        self.assertIn("Παραλαβή SSD", dec_ok.topic_overlap_hints)

        # Absent Autonomous DB degrades gracefully to local cooldown
        absent_gate = SendGate(
            self.store,
            autonomous_reader=AutonomousCoexistenceReader(self.root / "missing_auto.db"),
        )
        self.assertEqual(absent_gate.evaluate_followup(self.store.get_followup(fid, ctx=self.bctx_tg), ctx=self.bctx_tg, now=self.now).decision, "eligible")

        # Corrupt Autonomous DB: degrade_local allows, fail_closed holds!
        corrupt_db = self.root / "corrupt_auto.db"
        corrupt_db.write_bytes(b"not a sqlite db")
        corrupt_reader = AutonomousCoexistenceReader(corrupt_db)
        self.assertEqual(corrupt_reader.read_snapshot().status, "read_error")

        gate_degrade = SendGate(self.store, policy=SendGatePolicy(autonomous_fail_mode="degrade_local"), autonomous_reader=corrupt_reader)
        self.assertEqual(gate_degrade.evaluate_followup(self.store.get_followup(fid, ctx=self.bctx_tg), ctx=self.bctx_tg, now=self.now).decision, "eligible")

        gate_strict = SendGate(self.store, policy=SendGatePolicy(autonomous_fail_mode="fail_closed"), autonomous_reader=corrupt_reader)
        self.assertEqual(gate_strict.evaluate_followup(self.store.get_followup(fid, ctx=self.bctx_tg), ctx=self.bctx_tg, now=self.now).decision, "held_cooldown")

    # -- 9. Shadow Mode zero-side-effects & Greek/Greeklish/secret rendering --

    def test_shadow_mode_zero_side_effects_and_greek_greeklish_rendering(self) -> None:
        _, fid1 = self._add_fact_and_followup(
            slot_key="m3.sh.toned",
            content="Ανανέωση πιστοποιητικού Vega-Test-8442.",
            title="Πιστοποιητικό Vega-Test-8442",
            next_eval_at=self.now - timedelta(minutes=10),
        )
        _, fid2 = self._add_fact_and_followup(
            slot_key="m3.sh.atona",
            content="Παραδοση τιμολογιου SKL-990 χωρις τονους.",
            title="Παραδοση τιμολογιου SKL-990",
            trigger_kind="deadline_no_reply",
            next_eval_at=self.now - timedelta(minutes=6),
        )
        _, fid3 = self._add_fact_and_followup(
            slot_key="m3.sh.greeklish",
            content="Paradosi dematos SKL-991 sto grafeio.",
            title="Paradosi dematos SKL-991",
            trigger_kind="deadline_no_reply",
            next_eval_at=self.now - timedelta(minutes=5),
        )
        f_stale, fid_stale = self._add_fact_and_followup(
            slot_key="m3.sh.stale",
            title="Αλλαγμένη εγγραφή εκτός συγχρονισμού",
            next_eval_at=self.now - timedelta(minutes=2),
        )
        self.astakos.forget_fact(f_stale, ctx=self.actx, now=self.now - timedelta(minutes=1))

        def _db_snapshot() -> Dict[str, Any]:
            with self.store._lock:
                return {
                    "followups": [dict(r) for r in self.store._conn.execute("SELECT * FROM followups ORDER BY id").fetchall()],
                    "delivery_attempts": [dict(r) for r in self.store._conn.execute("SELECT * FROM delivery_attempts ORDER BY attempt_id").fetchall()],
                    "followup_events": [dict(r) for r in self.store._conn.execute("SELECT * FROM followup_events ORDER BY id").fetchall()],
                    "delivery_receipt_evidence": [dict(r) for r in self.store._conn.execute("SELECT * FROM delivery_receipt_evidence ORDER BY id").fetchall()],
                    "kv": [dict(r) for r in self.store._conn.execute("SELECT * FROM kv ORDER BY k").fetchall()],
                }

        before_snap = _db_snapshot()
        transport = _MockTransport()
        # Even if live_delivery_enabled=True on runner, run_shadow() MUST have ZERO side effects!
        runner = self._make_runner(
            policy=SendGatePolicy(max_batch_size=4),
            transport=transport,
            live_delivery_enabled=True,
        )
        shadow = runner.run_shadow(ctx=self.bctx_tg, now=self.now)
        after_snap = _db_snapshot()

        self.assertEqual(before_snap, after_snap)
        self.assertEqual(len(transport.calls), 0)
        self.assertFalse(shadow.live_delivery_executed)
        self.assertEqual(shadow.would_send_followup_ids, (fid1, fid2, fid3))
        self.assertEqual(shadow.pre_send_rejected, {fid_stale: "fact_not_active:forgotten"})
        self.assertEqual(shadow.authorized_target, "telegram:555000111")
        self.assertIsNotNone(shadow.rendered_message)
        self.assertIn("Vega-Test-8442", shadow.rendered_message)
        self.assertIn("SKL-990", shadow.rendered_message)
        self.assertIn("SKL-991", shadow.rendered_message)
        self.assertLessEqual(shadow.rendered_line_count, 6)
        self.assertNotIn("δεν παραδόθηκε", shadow.rendered_message.lower())

        # English configurable rendering
        en_msg = self.renderer.render([self.store.get_followup(fid1, ctx=self.bctx_tg)], language="en")
        self.assertIn("Vega-Test-8442", en_msg.text)
        self.assertIn("Checking on", en_msg.text)

        # Secret filtering in renderer
        with self.assertRaises(ValueError):
            self.renderer.render([{"id": "x", "title": "Token ghp_1234567890abcdefghijklmnop"}])

    # -- 10. Schema v3 -> v4 upgrade + rollback on fault -------------------

    def test_v3_to_v4_migration_and_rollback_on_fault(self) -> None:
        v3_db = self.root / "legacy_v3.db"
        now_iso = self.now.isoformat()
        raw = sqlite3.connect(str(v3_db))
        try:
            raw.execute("PRAGMA journal_mode=WAL")
            raw.execute("PRAGMA foreign_keys=ON")
            raw.execute("BEGIN IMMEDIATE")
            _apply_migration_v1(raw, now_iso)
            _apply_migration_v2(raw, now_iso)
            _apply_migration_v3(raw, now_iso)
            raw.execute(
                """
                INSERT INTO followups (
                    id, dedup_key, profile_id, owner_user_id, visibility,
                    origin_channel, applicable_channel, delivery_channel,
                    root_fact_id, bound_fact_id, bound_revision, bound_slot_key,
                    bound_content_sha256, title, trigger_kind, condition_json,
                    timezone, next_eval_at_utc, status, lease_generation, state_version,
                    created_at_utc, updated_at_utc
                ) VALUES (
                    'fu_v3', 'fu:v3', ?, 'owner_1', 'user_private',
                    'desktop', NULL, 'telegram',
                    'fact_v3', 'fact_v3', 1, 'slot.v3',
                    ?, 'Legacy v3 item', 'waiting_external', '{}',
                    'Europe/Athens', ?, 'active', 1, 1, ?, ?
                )
                """,
                (self.profile_id, content_sha256("Legacy v3"), now_iso, now_iso, now_iso),
            )
            raw.execute("COMMIT")
        finally:
            raw.close()

        upgraded = BridgeStore(v3_db, astakos_client=self.ro)
        self.addCleanup(upgraded.close)
        self.assertEqual(upgraded.get_schema_version(), SCHEMA_VERSION)
        self.assertGreaterEqual(SCHEMA_VERSION, 4)
        self.assertEqual(upgraded.quick_check(), "ok")
        self.assertIsNotNone(upgraded.get_followup("fu_v3", ctx=self.bctx_tg))

        # Fault during v3 -> v4 upgrade rolls back cleanly to v3
        v3_fault_db = self.root / "fault_v3.db"
        raw2 = sqlite3.connect(str(v3_fault_db))
        try:
            raw2.execute("BEGIN IMMEDIATE")
            _apply_migration_v1(raw2, now_iso)
            _apply_migration_v2(raw2, now_iso)
            _apply_migration_v3(raw2, now_iso)
            raw2.execute("COMMIT")
        finally:
            raw2.close()

        orig_open = BridgeStore.__init__
        with self.assertRaises(RuntimeError):
            def _inject_fault(_stage: str) -> None:
                pass
            from unittest.mock import patch
            with patch("astakos_followup_bridge.bridge_store._apply_migration_v4", side_effect=RuntimeError("v4_boom")):
                BridgeStore(v3_fault_db, astakos_client=self.ro)
        _ = orig_open

        chk = sqlite3.connect(str(v3_fault_db))
        try:
            ver = chk.execute("SELECT value FROM cursor_meta WHERE key = 'schema_version'").fetchone()[0]
            self.assertEqual(ver, "3")
        finally:
            chk.close()


if __name__ == "__main__":
    unittest.main()
