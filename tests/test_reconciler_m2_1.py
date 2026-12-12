"""Milestone M2.1 Hardening tests using real AstakosStore beta.4 and deterministic Reconciler."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

import numpy as np

from astakos_followup_bridge import (
    AstakosReadOnlyClient,
    AstakosReadOnlyError,
    BridgeAccessContext,
    BridgeStore,
    Reconciler,
    SCHEMA_VERSION,
    canonical_profile_id,
    canonical_structured_sha256,
    content_sha256,
    extract_json_path,
)
from astakos_followup_bridge.bridge_store import (
    _apply_migration_v1,
    _apply_migration_v2,
    _tzdb_available,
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
    """Fast deterministic local embedder strictly for synthetic AstakosStore test writes."""

    dim = 8
    model_name = "synthetic-m21-test"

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


class M21ReconciliationHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.profile_dir = self.root / "profile"
        self.profile_dir.mkdir()
        self.profile_id = canonical_profile_id(self.profile_dir)
        self.astakos_db = self.root / "astakos_memory.db"
        self.bridge_db = self.root / "bridge.db"

        self.embedder = _SyntheticEmbedder()
        self.astakos = AstakosStore(
            self.astakos_db,
            self.embedder,  # type: ignore[arg-type]
            profile_id=self.profile_id,
        )
        self.addCleanup(self.astakos.close)

        self.ro = AstakosReadOnlyClient(self.astakos_db)
        self.addCleanup(self.ro.close)
        self.store = BridgeStore(self.bridge_db, astakos_client=self.ro)
        self.addCleanup(self.store.close)
        self.reconciler = Reconciler(self.store, self.ro)

        self.now = datetime(2026, 12, 11, 10, 0, tzinfo=timezone.utc)
        self.tz_name = "Europe/Athens" if _tzdb_available() else "UTC"
        self.tz_offset = "+02:00" if self.tz_name == "Europe/Athens" else "+00:00"

        self.actx_desk = AstakosAccessContext(
            profile_id=self.profile_id,
            session_id="",
            user_id="owner_1",
            origin_channel="desktop",
            verified_channel="desktop",
        )
        self.bctx_desk = BridgeAccessContext(
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            verified_channel="desktop",
            origin_channel="desktop",
            gateway_session_key="agent:main:local:dm:desk1",
        )
        self.bctx_tg = BridgeAccessContext(
            profile_id=self.profile_id,
            owner_user_id="owner_1",
            verified_channel="telegram",
            origin_channel="telegram",
            gateway_session_key="agent:main:telegram:dm:111",
        )

    # -- 1. Real rescheduling 09:30 -> 11:00 using real AstakosStore ----------

    def test_real_astakos_reschedule_0930_to_1100(self) -> None:
        add_res = self.astakos.add_fact(
            "Client architecture review meeting scheduled for 10:00.",
            ctx=self.actx_desk,
            slot_key="meeting.client_review",
            entity="ClientReview",
            attribute="schedule",
            memory_type="event",
            visibility="user_private",
            structured_value={"event": {"start_at": f"2026-12-18T10:00:00{self.tz_offset}"}},
            valid_until=f"2026-12-18T10:00:00{self.tz_offset}",
            now=self.now,
        )
        self.assertEqual(add_res["status"], "added")
        f1_id = add_res["id"]

        created = self.store.create_followup(
            ctx=self.bctx_desk,
            fact_id=f1_id,
            title="Client review reminder",
            trigger_kind="scheduled_recheck",
            next_eval_at=f"2026-12-18T09:30:00{self.tz_offset}",
            delivery_channel="telegram",
            timezone_name=self.tz_name,
            condition={
                "binding": {
                    "field_path": "event.start_at",
                    "value_type": "datetime",
                    "rule": "reschedule_event",
                    "timezone": self.tz_name,
                    "reminder_offset_minutes": -30,
                }
            },
            now=self.now,
        )
        self.assertEqual(created["status"], "created")
        fid = created["id"]
        before = self.store.get_followup(fid, ctx=self.bctx_tg)
        self.assertEqual(
            before["next_eval_at_utc"],
            "2026-12-18T07:30:00+00:00" if self.tz_name == "Europe/Athens" else "2026-12-18T09:30:00+00:00",
        )

        upd_res = self.astakos.update_fact(
            "Client architecture review meeting moved to 11:30.",
            ctx=self.actx_desk,
            replaces_id=f1_id,
            reschedule=True,
            replace_structured_value=True,
            slot_key="meeting.client_review",
            entity="ClientReview",
            attribute="schedule",
            memory_type="event",
            structured_value={"event": {"start_at": f"2026-12-18T11:30:00{self.tz_offset}"}},
            valid_until=f"2026-12-18T11:30:00{self.tz_offset}",
            now=self.now + timedelta(minutes=10),
        )
        self.assertEqual(upd_res["status"], "updated")
        f2_id = upd_res["id"]

        rep = self.reconciler.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(minutes=11))
        self.assertEqual(rep.errors, [])
        self.assertEqual(len(rep.actions), 1)
        self.assertEqual(rep.actions[0].action, "rebound_rescheduled")

        after = self.store.get_followup(fid, ctx=self.bctx_tg)
        self.assertEqual(after["id"], fid)
        self.assertEqual(after["bound_fact_id"], f2_id)
        self.assertEqual(after["bound_revision"], 2)
        self.assertEqual(after["status"], "active")
        expected_eval = (
            "2026-12-18T09:00:00+00:00" if self.tz_name == "Europe/Athens" else "2026-12-18T11:00:00+00:00"
        )
        self.assertEqual(after["next_eval_at_utc"], expected_eval)
        self.assertEqual(after["condition"]["binding"]["field_path"], "event.start_at")

        # Strict idempotency on repeat reconcile: no second event appended
        events_before = self.store.get_events(fid, ctx=self.bctx_tg)
        rep2 = self.reconciler.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(minutes=12))
        self.assertEqual(rep2.actions, [])
        self.assertEqual(len(self.store.get_events(fid, ctx=self.bctx_tg)), len(events_before))

    # -- 2. Delivery date change, ETA & deadline ----------------------------

    def test_delivery_date_eta_and_deadline_rescheduling(self) -> None:
        add_res = self.astakos.add_fact(
            "Supplier order SK-77 delivery scheduled for 2026-12-20.",
            ctx=self.actx_desk,
            slot_key="order.sk77",
            entity="OrderSK77",
            attribute="eta",
            visibility="user_private",
            structured_value={"delivery": {"eta_date": "2026-12-20"}},
            now=self.now,
        )
        f1 = add_res["id"]
        created = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f1,
            title="Check SK-77 delivery ETA",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-20T12:00:00+00:00",
            deadline="2026-12-21T14:00:00+00:00",
            delivery_channel="telegram",
            condition={
                "binding": {
                    "field_path": "delivery.eta_date",
                    "value_type": "date",
                    "rule": "reschedule_eta",
                    "timezone": "UTC",
                    "default_time": "14:00",
                    "reminder_offset_minutes": -120,
                    "update_deadline": True,
                    "deadline_offset_minutes": 1440,
                }
            },
            now=self.now,
        )
        fid = created["id"]

        upd = self.astakos.update_fact(
            "Supplier order SK-77 delivery pushed to 2026-12-23.",
            ctx=self.actx_desk,
            replaces_id=f1,
            replace_structured_value=True,
            structured_value={"delivery": {"eta_date": "2026-12-23"}},
            now=self.now + timedelta(minutes=5),
        )
        self.assertEqual(upd["status"], "updated")

        rep = self.reconciler.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(minutes=6))
        self.assertEqual(rep.actions[0].action, "rebound_rescheduled")
        fu = self.store.get_followup(fid, ctx=self.bctx_tg)
        self.assertEqual(fu["next_eval_at_utc"], "2026-12-23T12:00:00+00:00")
        self.assertEqual(fu["deadline_utc"], "2026-12-24T14:00:00+00:00")
        self.assertEqual(fu["status"], "active")

    # -- 3. Numeric threshold, structured completion, nested JSON & malformed -

    def test_numeric_condition_structured_completion_nested_and_malformed_fields(self) -> None:
        # 3a: Numeric threshold -> completes follow-up
        f_num = self.astakos.add_fact(
            "Completed 2 of 5 review approvals.",
            ctx=self.actx_desk,
            slot_key="approvals.count",
            entity="ReleaseGate",
            attribute="approvals",
            visibility="user_private",
            structured_value={"approvals": {"count": 2}},
            now=self.now,
        )["id"]
        fid_num = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f_num,
            title="Track approvals count",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-20T09:00:00+00:00",
            delivery_channel="telegram",
            condition={
                "binding": {
                    "field_path": "approvals.count",
                    "value_type": "number",
                    "rule": "track_number",
                    "number_condition": {"op": "gte", "target": 5, "on_match": "complete"},
                }
            },
            now=self.now,
        )["id"]
        self.astakos.update_fact(
            "Completed 5 of 5 review approvals.",
            ctx=self.actx_desk,
            replaces_id=f_num,
            replace_structured_value=True,
            structured_value={"approvals": {"count": 5}},
            now=self.now + timedelta(minutes=5),
        )

        # 3b: Structured status transition pending -> delivered => completed
        f_st = self.astakos.add_fact(
            "Courier shipment status is pending.",
            ctx=self.actx_desk,
            slot_key="courier.status",
            entity="Shipment99",
            attribute="status",
            visibility="user_private",
            structured_value={"shipment": {"status": "pending"}},
            now=self.now,
        )["id"]
        fid_st = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f_st,
            title="Track shipment delivery",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-20T09:00:00+00:00",
            delivery_channel="telegram",
            condition={
                "binding": {
                    "field_path": "shipment.status",
                    "value_type": "status",
                    "rule": "track_status",
                    "allowed_transitions": {"pending": ["shipped", "delivered"]},
                    "complete_on_values": ["delivered", "completed"],
                    "cancel_on_values": ["cancelled"],
                }
            },
            now=self.now,
        )["id"]
        self.astakos.update_fact(
            "Courier shipment status is delivered.",
            ctx=self.actx_desk,
            replaces_id=f_st,
            replace_structured_value=True,
            structured_value={"shipment": {"status": "delivered"}},
            now=self.now + timedelta(minutes=5),
        )

        # 3c: Same-ID nested structured JSON change even when content & revision stay unchanged!
        f_nested = self.astakos.add_fact(
            "Vendor quote reminder stays pending.",
            ctx=self.actx_desk,
            slot_key="vendor.nested",
            entity="VendorQ",
            attribute="eta",
            visibility="user_private",
            structured_value={"meta": {"nested": {"at": "2026-12-19T10:00:00+00:00"}}},
            now=self.now,
        )["id"]
        fid_nested = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f_nested,
            title="Vendor nested ETA",
            trigger_kind="scheduled_recheck",
            next_eval_at="2026-12-19T10:00:00+00:00",
            delivery_channel="telegram",
            condition={
                "binding": {
                    "field_path": "meta.nested.at",
                    "value_type": "datetime",
                    "rule": "reschedule_event",
                    "reminder_offset_minutes": -60,
                }
            },
            now=self.now,
        )["id"]
        # Update only structured_value_json in-place without changing content or revision
        raw_conn = sqlite3.connect(str(self.astakos_db))
        try:
            raw_conn.execute(
                "UPDATE facts SET structured_value_json = ? WHERE id = ?",
                ('{"meta":{"nested":{"at":"2026-12-21T15:00:00+00:00"}}}', f_nested),
            )
            raw_conn.commit()
        finally:
            raw_conn.close()

        # 3d: Missing / malformed bound field -> needs_recheck (never parse free text!)
        f_bad = self.astakos.add_fact(
            "Call tomorrow at 10:00",
            ctx=self.actx_desk,
            slot_key="call.bad",
            entity="CallBad",
            attribute="time",
            visibility="user_private",
            structured_value={"call": {"at": "2026-12-19T10:00:00+00:00"}},
            now=self.now,
        )["id"]
        fid_bad = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f_bad,
            title="Call reminder",
            trigger_kind="scheduled_recheck",
            next_eval_at="2026-12-19T09:00:00+00:00",
            delivery_channel="telegram",
            condition={
                "binding": {
                    "field_path": "call.at",
                    "value_type": "datetime",
                    "rule": "reschedule_event",
                    "reminder_offset_minutes": -30,
                }
            },
            now=self.now,
        )["id"]
        self.astakos.update_fact(
            "Rescheduled meeting to 2026-12-22 14:00 (only in free text!)",
            ctx=self.actx_desk,
            replaces_id=f_bad,
            replace_structured_value=True,
            structured_value={"call": {"other_field": "2026-12-22T14:00:00+00:00"}},  # bound field missing
            now=self.now + timedelta(minutes=5),
        )

        rep = self.reconciler.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(minutes=10))
        self.assertEqual(rep.errors, [])

        self.assertEqual(self.store.get_followup(fid_num, ctx=self.bctx_tg)["status"], "completed")
        self.assertEqual(self.store.get_followup(fid_st, ctx=self.bctx_tg)["status"], "completed")
        fu_nested = self.store.get_followup(fid_nested, ctx=self.bctx_tg)
        self.assertEqual(fu_nested["status"], "active")
        self.assertEqual(fu_nested["next_eval_at_utc"], "2026-12-21T14:00:00+00:00")
        fu_bad = self.store.get_followup(fid_bad, ctx=self.bctx_tg)
        self.assertEqual(fu_bad["status"], "needs_recheck")
        self.assertEqual(fu_bad["next_eval_at_utc"], "2026-12-19T09:00:00+00:00")

    # -- 4. Semantic continuity: SPLIT w/ 1 unrelated survivor & MERGE loss ---

    def test_semantic_continuity_guards_on_split_merge_and_update(self) -> None:
        # 4a: SPLIT_UPDATE where 1 child is forgotten and the remaining 1 child is semantically unrelated
        f_split_parent = self.astakos.add_fact(
            "Handle Server-Alpha migration and Router-Beta firmware.",
            ctx=self.actx_desk,
            slot_key="infra.server_alpha",
            entity="ServerAlpha",
            attribute="migration",
            visibility="user_private",
            now=self.now,
        )["id"]
        fid_split = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f_split_parent,
            title="ServerAlpha migration check",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-18T10:00:00+00:00",
            delivery_channel="telegram",
            now=self.now,
        )["id"]
        split_res = self.astakos.split_update_fact(
            f_split_parent,
            [
                {
                    "content": "Server-Alpha migration pending DBA signoff.",
                    "entity": "ServerAlpha",
                    "attribute": "migration",
                    "slot_key": "infra.server_alpha",
                },
                {
                    "content": "Router-Beta firmware check scheduled.",
                    "entity": "RouterBeta",
                    "attribute": "firmware",
                    "slot_key": "infra.router_beta",
                },
            ],
            ctx=self.actx_desk,
            now=self.now + timedelta(minutes=2),
        )
        self.assertEqual(split_res["status"], "split_updated")
        c_alpha, c_beta = split_res["new_ids"]
        # Forget ServerAlpha child -> ONLY unrelated RouterBeta child remains active!
        self.assertTrue(self.astakos.forget_fact(c_alpha, ctx=self.actx_desk, now=self.now + timedelta(minutes=3)))

        # 4b: MERGE where bound structured field is NOT preserved in merged fact
        f_m1 = self.astakos.add_fact(
            "Supplier A invoice ETA 2026-12-20.",
            ctx=self.actx_desk,
            slot_key="inv.a",
            entity="SupplierA",
            attribute="invoice",
            visibility="user_private",
            structured_value={"invoice": {"due_at": "2026-12-20T09:00:00+00:00"}},
            now=self.now,
        )["id"]
        f_m2 = self.astakos.add_fact(
            "Supplier A account notes.",
            ctx=self.actx_desk,
            slot_key="inv.notes",
            entity="SupplierA",
            attribute="notes",
            visibility="user_private",
            structured_value={"note": "preferred"},
            now=self.now,
        )["id"]
        fid_merge = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f_m1,
            title="SupplierA invoice due",
            trigger_kind="scheduled_recheck",
            next_eval_at="2026-12-20T08:00:00+00:00",
            delivery_channel="telegram",
            condition={
                "binding": {
                    "field_path": "invoice.due_at",
                    "value_type": "datetime",
                    "rule": "reschedule_deadline",
                    "reminder_offset_minutes": -60,
                }
            },
            now=self.now,
        )["id"]
        merge_res = self.astakos.merge_facts(
            [f_m1, f_m2],
            "Supplier A general account record.",
            ctx=self.actx_desk,
            slot_key="inv.general",
            entity="SupplierA",
            attribute="account",
            structured_value={"note": "preferred"},  # invoice.due_at dropped!
            now=self.now + timedelta(minutes=4),
        )
        self.assertEqual(merge_res["status"], "merged")

        # 4c: UPDATE where entity/slot meaning drifts -> needs_rebind_review
        f_u_orig = self.astakos.add_fact(
            "Project Phoenix deployment due.",
            ctx=self.actx_desk,
            slot_key="proj.phoenix",
            entity="ProjectPhoenix",
            attribute="deploy",
            visibility="user_private",
            now=self.now,
        )["id"]
        fid_u = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f_u_orig,
            title="Phoenix deploy",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-18T10:00:00+00:00",
            delivery_channel="telegram",
            now=self.now,
        )["id"]
        f_unrelated_owner = self.astakos.add_fact(
            "Unrelated same-owner fact.",
            ctx=self.actx_desk,
            slot_key="unrelated.same_owner",
            entity="OtherProject",
            visibility="user_private",
            now=self.now,
        )["id"]
        self.astakos.update_fact(
            "Project Hydra billing follow-up.",
            ctx=self.actx_desk,
            replaces_id=f_u_orig,
            slot_key="proj.hydra",
            entity="ProjectHydra",
            attribute="billing",
            now=self.now + timedelta(minutes=5),
        )

        rep = self.reconciler.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(minutes=6))
        self.assertEqual(rep.errors, [])

        # All 3 must stop safely at needs_rebind_review, NEVER silently auto-rebound!
        fu_sp = self.store.get_followup(fid_split, ctx=self.bctx_tg)
        self.assertEqual(fu_sp["status"], "needs_rebind_review")
        self.assertEqual(fu_sp["bound_fact_id"], f_split_parent)
        self.assertEqual(
            [l["fact_id"] for l in self.store.get_fact_links(fid_split, ctx=self.bctx_tg) if l["role"] == "split_candidate"],
            [c_beta],
        )

        fu_mg = self.store.get_followup(fid_merge, ctx=self.bctx_tg)
        self.assertEqual(fu_mg["status"], "needs_rebind_review")
        self.assertEqual(fu_mg["bound_fact_id"], f_m1)

        fu_up = self.store.get_followup(fid_u, ctx=self.bctx_tg)
        self.assertEqual(fu_up["status"], "needs_rebind_review")
        self.assertEqual(fu_up["bound_fact_id"], f_u_orig)

        # resolve_rebind_review rejects arbitrary same-owner fact not in lineage
        bad_res = self.reconciler.resolve_rebind_review(fid_u, f_unrelated_owner, ctx=self.bctx_tg, now=self.now + timedelta(minutes=7))
        self.assertEqual(bad_res["status"], "rejected")
        self.assertEqual(bad_res["reason"], "target_not_in_split_candidates")

    # -- 5. Unauthorized intermediate lineage --------------------------------

    def test_unauthorized_intermediate_lineage_rejected(self) -> None:
        f1 = self.astakos.add_fact("V1 fact", ctx=self.actx_desk, slot_key="mid.slot", visibility="user_private", now=self.now)["id"]
        f_other = self.astakos.add_fact(
            "Foreign owner intermediate fact",
            ctx=AstakosAccessContext(profile_id=self.profile_id, user_id="owner_2", origin_channel="desktop", verified_channel="desktop"),
            slot_key="other.mid",
            visibility="user_private",
            now=self.now,
        )["id"]
        f2 = self.astakos.update_fact("V2 fact", ctx=self.actx_desk, replaces_id=f1, now=self.now + timedelta(minutes=1))["id"]

        # Create follow-up on f1 first? f1 is superseded so seed fresh follow-up on f2 and test intermediate rejection
        fid = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f2,
            title="Test intermediate rejection",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-18T10:00:00+00:00",
            delivery_channel="telegram",
            now=self.now + timedelta(minutes=2),
        )["id"]
        f3 = self.astakos.update_fact("V3 fact", ctx=self.actx_desk, replaces_id=f2, now=self.now + timedelta(minutes=3))["id"]

        rej = self.store.rebind_followup(
            fid,
            f3,
            ctx=self.bctx_tg,
            actor="reconciler",
            intermediate_fact_ids=[(f_other, 1)],
            astakos_client=self.ro,
            now=self.now + timedelta(minutes=4),
        )
        self.assertEqual(rej["status"], "rejected")
        self.assertEqual(rej["reason"], "unauthorized_intermediate_fact")
        self.assertEqual(self.store.get_followup(fid, ctx=self.bctx_tg)["bound_fact_id"], f2)

    # -- 6. Crash before checkpoint, transient read errors & cursor monotonicity

    def test_crash_before_cursor_checkpoint_and_transient_error_safe_retry(self) -> None:
        f1 = self.astakos.add_fact("Checkpoint test v1", ctx=self.actx_desk, slot_key="chk.slot", visibility="user_private", now=self.now)["id"]
        fid = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f1,
            title="Checkpoint follow-up",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-18T10:00:00+00:00",
            delivery_channel="telegram",
            now=self.now,
        )["id"]
        f2 = self.astakos.update_fact("Checkpoint test v2", ctx=self.actx_desk, replaces_id=f1, now=self.now + timedelta(minutes=1))["id"]

        # Simulated crash right before cursor checkpoint transaction commits
        def fail_cp(op: str) -> None:
            if op == "checkpoint_reconcile_cursors":
                raise RuntimeError("simulated crash during checkpoint")

        self.store._fault_hook = fail_cp
        with self.assertRaises(RuntimeError):
            self.reconciler.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(minutes=2))
        self.store._fault_hook = None

        # Follow-up rebound atomically, but cursor stayed at 0 -> replay is safe & idempotent!
        cursor_key = self.reconciler._cursor_key(self.bctx_tg)
        self.assertEqual(int(self.store.get_cursor(cursor_key) or "0"), 0)
        self.assertEqual(self.store.get_followup(fid, ctx=self.bctx_tg)["bound_fact_id"], f2)
        ev_count = len(self.store.get_events(fid, ctx=self.bctx_tg))

        rep_replay = self.reconciler.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(minutes=3))
        self.assertEqual(rep_replay.errors, [])
        self.assertEqual(rep_replay.actions, [])
        self.assertGreater(rep_replay.cursor_after, 0)
        self.assertEqual(len(self.store.get_events(fid, ctx=self.bctx_tg)), ev_count)

        # Monotonic cursor refuses regression from parallel stale reconciler
        saved_cursor = rep_replay.cursor_after
        self.assertEqual(self.store.advance_cursor_monotonic(cursor_key, 1), saved_cursor)

        # Transient read error on Astakos does NOT mark follow-up as FORGOTTEN or advance cursor
        f3 = self.astakos.add_fact("Transient error fact", ctx=self.actx_desk, slot_key="tr.slot", visibility="user_private", now=self.now)["id"]
        fid_tr = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f3,
            title="Transient follow-up",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-18T10:00:00+00:00",
            delivery_channel="telegram",
            now=self.now,
        )["id"]
        _ = f2
        with patch.object(self.ro, "get_fact_lineage_snapshot", side_effect=AstakosReadOnlyError("transient busy")):
            rep_err = self.reconciler.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(minutes=4))
        self.assertGreaterEqual(len(rep_err.errors), 1)
        self.assertEqual(rep_err.cursor_after, saved_cursor)
        self.assertEqual(self.store.get_followup(fid_tr, ctx=self.bctx_tg)["status"], "active")

    # -- 7. Pagination > 500 open follow-ups --------------------------------

    def test_pagination_reconciles_more_than_500_open_followups(self) -> None:
        # Seed 515 active follow-ups via fast direct insert + 1 real updated fact via AstakosStore
        total = 515
        f_live = self.astakos.add_fact(
            "Fact #515 initial",
            ctx=self.actx_desk,
            slot_key="bulk.515",
            visibility="user_private",
            now=self.now,
        )["id"]
        fid_last = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f_live,
            title="Bulk #515",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-18T10:00:00+00:00",
            delivery_channel="telegram",
            now=self.now,
        )["id"]

        # Seed remaining 514 open follow-ups tied to another active fact quickly in bulk SQL
        f_bulk = self.astakos.add_fact(
            "Shared bulk fact",
            ctx=self.actx_desk,
            slot_key="bulk.shared",
            visibility="user_private",
            now=self.now,
        )["id"]
        now_iso = self.now.isoformat()
        bulk_sha = content_sha256("Shared bulk fact")
        bulk_struct_sha = canonical_structured_sha256({})
        with self.store._lock:
            self.store._conn.execute("BEGIN IMMEDIATE")
            for i in range(total - 1):
                bid = f"zzzz_{i:04d}" if i % 2 == 0 else f"aaaa_{i:04d}"
                self.store._conn.execute(
                    """
                    INSERT INTO followups (
                        id, dedup_key, profile_id, owner_user_id, visibility,
                        origin_channel, applicable_channel, delivery_channel,
                        root_fact_id, bound_fact_id, bound_revision, bound_slot_key,
                        bound_content_sha256, bound_valid_from_utc, bound_valid_until_utc,
                        bound_structured_sha256, bound_entity, bound_attribute, state_version,
                        title, trigger_kind, condition_json, timezone, next_eval_at_utc,
                        status, close_reason, closed_from_channel, sends_count, max_sends,
                        created_at_utc, updated_at_utc
                    ) VALUES (?, ?, ?, 'owner_1', 'user_private', 'desktop', NULL, 'telegram',
                              ?, ?, 1, 'bulk.shared', ?, ?, NULL, ?, '', '', 1,
                              ?, 'waiting_external', '{}', 'UTC', ?, 'active', '', '', 0, 2, ?, ?)
                    """,
                    (
                        bid,
                        f"fu:bulk:{i}",
                        self.profile_id,
                        f_bulk,
                        f_bulk,
                        bulk_sha,
                        now_iso,
                        bulk_struct_sha,
                        f"Bulk {i}",
                        now_iso,
                        now_iso,
                        now_iso,
                    ),
                )
            self.store._conn.execute("COMMIT")

        # Update fact #515 in Astakos -> must be reached regardless of UUID sort order (> 500 items!)
        f_live_v2 = self.astakos.update_fact("Fact #515 updated", ctx=self.actx_desk, replaces_id=f_live, now=self.now + timedelta(minutes=1))["id"]
        rep = self.reconciler.reconcile(ctx=self.bctx_tg, followup_page_size=100, now=self.now + timedelta(minutes=2))
        self.assertEqual(rep.errors, [])
        self.assertEqual(rep.processed_followups, total)
        fu_last = self.store.get_followup(fid_last, ctx=self.bctx_tg)
        self.assertEqual(fu_last["bound_fact_id"], f_live_v2)
        self.assertEqual(fu_last["status"], "needs_recheck")

    # -- 8. Astakos backup restore & mutation_seq regression ----------------

    def test_astakos_backup_restore_and_mutation_seq_regression_detected(self) -> None:
        f1 = self.astakos.add_fact("Before restore v1", ctx=self.actx_desk, slot_key="rest.slot", visibility="user_private", now=self.now)["id"]
        f2 = self.astakos.update_fact("Before restore v2", ctx=self.actx_desk, replaces_id=f1, now=self.now + timedelta(minutes=1))["id"]
        fid = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f2,
            title="Restore guarded follow-up",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-18T10:00:00+00:00",
            delivery_channel="telegram",
            now=self.now + timedelta(minutes=2),
        )["id"]

        rep1 = self.reconciler.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(minutes=3))
        self.assertGreater(rep1.cursor_after, 0)

        # Simulate backup restore: mutation_seq drops & newer f2 row is absent from older backup
        conn = sqlite3.connect(str(self.astakos_db))
        try:
            conn.execute("DELETE FROM facts WHERE id = ?", (f2,))
            conn.execute("UPDATE facts SET status = 'active', superseded_by = NULL, superseded_by_ids_json = '[]' WHERE id = ?", (f1,))
            conn.execute("DELETE FROM curator_log WHERE id >= ?", (rep1.cursor_after,))
            conn.execute("UPDATE schema_meta SET value = '1' WHERE key = 'mutation_seq'")
            conn.commit()
        finally:
            conn.close()

        rep_restore = self.reconciler.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(minutes=4))
        self.assertTrue(rep_restore.restore_detected)
        self.assertEqual(rep_restore.errors, [])
        fu = self.store.get_followup(fid, ctx=self.bctx_tg)
        # MUST NOT falsely mark as FORGOTTEN (cancelled); instead needs_recheck!
        self.assertEqual(fu["status"], "needs_recheck")
        self.assertEqual(self.store.get_events(fid, ctx=self.bctx_tg)[-1]["event_type"], "ASTAKOS_RESTORE_DETECTED")

    # -- 9. Concurrent CAS, active lease, claimed attempt & target stale -----

    def test_cas_and_active_lease_in_flight_attempt_protection(self) -> None:
        # 9a: Active lease and claimed attempt defer reconciliation cleanly
        f_lease = self.astakos.add_fact("Leased v1", ctx=self.actx_desk, slot_key="lease.rec", visibility="user_private", now=self.now)["id"]
        fid_lease = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f_lease,
            title="Leased item",
            trigger_kind="waiting_external",
            next_eval_at=(self.now - timedelta(minutes=5)).isoformat(),
            delivery_channel="telegram",
            now=self.now,
        )["id"]
        self.store.claim_due_followup(fid_lease, ctx=self.bctx_tg, worker_id="w_live", lease_seconds=120, now=self.now)
        self.store.claim_delivery_attempt(
            fid_lease,
            ctx=self.bctx_tg,
            worker_id="w_live",
            idempotency_key="k_live_dlv",
            bound_fact_id=f_lease,
            bound_revision=1,
            target_channel="telegram",
            lease_generation=1,
            now=self.now,
        )
        f_lease_v2 = self.astakos.update_fact("Leased v2", ctx=self.actx_desk, replaces_id=f_lease, now=self.now + timedelta(seconds=10))["id"]

        rep_def = self.reconciler.reconcile(ctx=self.bctx_tg, reclaim_leases=False, now=self.now + timedelta(seconds=20))
        self.assertEqual(rep_def.deferred_count, 1)
        self.assertEqual(rep_def.actions, [])
        fu_l = self.store.get_followup(fid_lease, ctx=self.bctx_tg)
        self.assertEqual(fu_l["lease_owner"], "w_live")
        self.assertEqual(fu_l["bound_fact_id"], f_lease)

        # 9b: Stale CAS conflict when user concurrently completes or another reconciler advances state_version
        f_cas1 = self.astakos.add_fact("CAS v1", ctx=self.actx_desk, slot_key="cas.slot", visibility="user_private", now=self.now)["id"]
        fid_cas = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f_cas1,
            title="CAS item",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-18T10:00:00+00:00",
            delivery_channel="telegram",
            now=self.now,
        )["id"]
        stale_snapshot = self.store.get_followup(fid_cas, ctx=self.bctx_tg)
        f_cas2 = self.astakos.update_fact("CAS v2", ctx=self.actx_desk, replaces_id=f_cas1, now=self.now + timedelta(minutes=1))["id"]

        # User concurrently completes follow-up
        self.store.transition_status(fid_cas, "completed", ctx=self.bctx_tg, actor="user_tool", now=self.now + timedelta(minutes=2))

        cas_rej = self.store.rebind_followup(
            fid_cas,
            f_cas2,
            ctx=self.bctx_tg,
            actor="reconciler",
            expected_bound_fact_id=stale_snapshot["bound_fact_id"],
            expected_bound_revision=stale_snapshot["bound_revision"],
            expected_status=stale_snapshot["status"],
            expected_state_version=stale_snapshot["state_version"],
            now=self.now + timedelta(minutes=2),
        )
        self.assertEqual(cas_rej["status"], "rejected")
        self.assertEqual(cas_rej["reason"], "cas_conflict")
        self.assertEqual(self.store.get_followup(fid_cas, ctx=self.bctx_tg)["status"], "completed")

        # 9c: Astakos changes target fact revision between read & Bridge update -> target_fact_stale
        f_st1 = self.astakos.add_fact("Target stale v1", ctx=self.actx_desk, slot_key="tstale", visibility="user_private", now=self.now)["id"]
        fid_st2 = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f_st1,
            title="Target stale test",
            trigger_kind="waiting_external",
            next_eval_at="2026-12-18T10:00:00+00:00",
            delivery_channel="telegram",
            now=self.now,
        )["id"]
        f_st2 = self.astakos.update_fact("Target stale v2", ctx=self.actx_desk, replaces_id=f_st1, now=self.now + timedelta(minutes=1))["id"]
        target_stale_rej = self.store.rebind_followup(
            fid_st2,
            f_st2,
            ctx=self.bctx_tg,
            actor="reconciler",
            expected_target_revision=99,  # stale snapshot
            now=self.now + timedelta(minutes=2),
        )
        self.assertEqual(target_stale_rej["reason"], "target_fact_stale")
        _ = f_lease_v2

    # -- 10. Future valid_from without valid_until & dependency cycles / conds -

    def test_future_valid_from_without_valid_until_dependency_cycles_and_structured_dep(self) -> None:
        # 10a: Future valid_from without valid_until -> blocked -> active once reached
        f_fut = self.astakos.add_fact(
            "Future policy starts Dec 15",
            ctx=self.actx_desk,
            slot_key="policy.future",
            visibility="user_private",
            now=self.now,
        )["id"]
        fid_fut = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f_fut,
            title="Future policy check",
            trigger_kind="scheduled_recheck",
            next_eval_at="2026-12-16T09:00:00+00:00",
            delivery_channel="telegram",
            now=self.now,
        )["id"]
        future_vf = (self.now + timedelta(days=4)).isoformat()
        conn = sqlite3.connect(str(self.astakos_db))
        try:
            conn.execute("UPDATE facts SET valid_from = ?, valid_until = NULL WHERE id = ?", (future_vf, f_fut))
            conn.commit()
        finally:
            conn.close()

        rep_fut = self.reconciler.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(hours=1))
        self.assertEqual(self.store.get_followup(fid_fut, ctx=self.bctx_tg)["status"], "blocked")
        self.assertEqual(self.store.get_events(fid_fut, ctx=self.bctx_tg)[-1]["event_type"], "FACT_FUTURE_VALID")
        _ = rep_fut

        # Once now >= valid_from -> transitions to active (FACT_BECAME_VALID)
        self.reconciler.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(days=5))
        self.assertEqual(self.store.get_followup(fid_fut, ctx=self.bctx_tg)["status"], "active")
        self.assertEqual(self.store.get_events(fid_fut, ctx=self.bctx_tg)[-1]["event_type"], "FACT_BECAME_VALID")

        # 10b: Structured dependency condition
        f_dep_order = self.astakos.add_fact(
            "Budget approval pending.",
            ctx=self.actx_desk,
            slot_key="budget.approval",
            entity="Budget",
            attribute="status",
            visibility="user_private",
            structured_value={"approval": {"state": "pending"}},
            now=self.now,
        )["id"]
        f_main = self.astakos.add_fact(
            "Purchase hardware after budget approval.",
            ctx=self.actx_desk,
            slot_key="hardware.purchase",
            visibility="user_private",
            now=self.now,
        )["id"]
        fid_dep_cond = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f_main,
            title="Purchase hardware",
            trigger_kind="dependency_gate",
            next_eval_at="2026-12-20T09:00:00+00:00",
            delivery_channel="telegram",
            dependency_fact_id=f_dep_order,
            condition={
                "dependency": {
                    "field_path": "approval.state",
                    "value_type": "status",
                    "op": "eq",
                    "target": "approved",
                }
            },
            now=self.now,
        )["id"]
        self.assertEqual(self.store.get_followup(fid_dep_cond, ctx=self.bctx_tg)["status"], "blocked")

        # While still pending -> remains blocked
        self.reconciler.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(minutes=5))
        self.assertEqual(self.store.get_followup(fid_dep_cond, ctx=self.bctx_tg)["status"], "blocked")

        # Update approval -> approved => unblocks to active!
        self.astakos.update_fact(
            "Budget approval approved.",
            ctx=self.actx_desk,
            replaces_id=f_dep_order,
            slot_key="budget.approval",
            entity="Budget",
            attribute="status",
            replace_structured_value=True,
            structured_value={"approval": {"state": "approved"}},
            now=self.now + timedelta(minutes=10),
        )
        self.reconciler.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(minutes=11))
        self.assertEqual(self.store.get_followup(fid_dep_cond, ctx=self.bctx_tg)["status"], "active")
        self.assertEqual(self.store.get_events(fid_dep_cond, ctx=self.bctx_tg)[-1]["event_type"], "DEPENDENCY_CONDITION_SATISFIED")

        # 10c: Circular dependency detection (A -> B -> A)
        fa_cyc = self.astakos.add_fact("Cycle A", ctx=self.actx_desk, slot_key="cyc.a", visibility="user_private", now=self.now)["id"]
        fb_cyc = self.astakos.add_fact("Cycle B", ctx=self.actx_desk, slot_key="cyc.b", visibility="user_private", now=self.now)["id"]
        fid_a = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=fa_cyc,
            title="Cycle A",
            trigger_kind="dependency_gate",
            next_eval_at="2026-12-20T09:00:00+00:00",
            delivery_channel="telegram",
            initial_status="blocked",
            now=self.now,
        )["id"]
        fid_b = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=fb_cyc,
            title="Cycle B",
            trigger_kind="dependency_gate",
            next_eval_at="2026-12-20T09:00:00+00:00",
            delivery_channel="telegram",
            dependency_followup_id=fid_a,
            now=self.now,
        )["id"]
        with self.store._lock:
            self.store._conn.execute("BEGIN IMMEDIATE")
            self.store._conn.execute("UPDATE followups SET dependency_followup_id = ? WHERE id = ?", (fid_b, fid_a))
            self.store._conn.execute("COMMIT")

        self.reconciler.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(minutes=12))
        self.assertEqual(self.store.get_followup(fid_a, ctx=self.bctx_tg)["status"], "needs_recheck")
        self.assertEqual(self.store.get_events(fid_a, ctx=self.bctx_tg)[-1]["event_type"], "DEPENDENCY_CYCLE_DETECTED")

    # -- 11. Schema v2 -> v3 upgrade -----------------------------------------

    def test_v2_to_v3_migration_preserves_existing_rows_and_adds_v3_columns(self) -> None:
        v2_db = self.root / "legacy_v2.db"
        now_iso = self.now.isoformat()
        raw = sqlite3.connect(str(v2_db))
        try:
            raw.execute("PRAGMA journal_mode=WAL")
            raw.execute("PRAGMA foreign_keys=ON")
            raw.execute("BEGIN IMMEDIATE")
            _apply_migration_v1(raw, now_iso)
            _apply_migration_v2(raw, now_iso)
            raw.execute(
                """
                INSERT INTO followups (
                    id, dedup_key, profile_id, owner_user_id, visibility,
                    origin_channel, applicable_channel, delivery_channel,
                    root_fact_id, bound_fact_id, bound_revision, bound_slot_key,
                    bound_content_sha256, title, trigger_kind, condition_json,
                    timezone, next_eval_at_utc, status, lease_generation,
                    created_at_utc, updated_at_utc
                ) VALUES (
                    'fu_v2', 'fu:v2', ?, 'owner_1', 'user_private',
                    'desktop', NULL, 'telegram',
                    'fact_v2', 'fact_v2', 1, 'slot.v2',
                    ?, 'Legacy v2 item', 'waiting_external', '{}',
                    'UTC', ?, 'active', 2, ?, ?
                )
                """,
                (self.profile_id, content_sha256("Legacy v2"), now_iso, now_iso, now_iso),
            )
            raw.execute("COMMIT")
        finally:
            raw.close()

        upgraded = BridgeStore(v2_db, astakos_client=self.ro)
        self.addCleanup(upgraded.close)
        self.assertEqual(upgraded.get_schema_version(), SCHEMA_VERSION)
        self.assertEqual(upgraded.quick_check(), "ok")
        fu = upgraded.get_followup("fu_v2", ctx=self.bctx_tg)
        self.assertIsNotNone(fu)
        self.assertEqual(fu["state_version"], 1)
        self.assertEqual(fu["bound_structured_sha256"], "")
        self.assertEqual(fu["lease_generation"], 2)

    # -- 12. Persistent restore protection across cycles & restarts ----------

    def test_restore_protection_persists_across_cycles_and_bridge_restart_until_resolved(self) -> None:
        # 1) Fact deleted by backup restore
        f_orig = self.astakos.add_fact("Original slot v1", ctx=self.actx_desk, slot_key="rest.persist.a", visibility="user_private", now=self.now)["id"]
        f_post = self.astakos.update_fact("Post-backup slot v2", ctx=self.actx_desk, replaces_id=f_orig, now=self.now + timedelta(minutes=1))["id"]
        fid_missing = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f_post,
            title="Deleted by restore",
            trigger_kind="waiting_external",
            next_eval_at=(self.now - timedelta(minutes=1)).isoformat(),
            delivery_channel="telegram",
            now=self.now + timedelta(minutes=2),
        )["id"]

        # 2) Fact whose revision regresses in backup restore (rev 2 -> rev 1)
        f_reg = self.astakos.add_fact("Regressed fact rev 1", ctx=self.actx_desk, slot_key="rest.persist.b", visibility="user_private", now=self.now)["id"]
        conn = sqlite3.connect(str(self.astakos_db))
        try:
            conn.execute("UPDATE facts SET revision = 2, content = 'Regressed fact rev 2' WHERE id = ?", (f_reg,))
            conn.commit()
        finally:
            conn.close()
        fid_regressed = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f_reg,
            title="Revision regressed by restore",
            trigger_kind="waiting_external",
            next_eval_at=(self.now - timedelta(minutes=1)).isoformat(),
            delivery_channel="telegram",
            now=self.now + timedelta(minutes=2),
        )["id"]

        # 3) uncertain_sent follow-up whose fact is missing after backup restore
        f_unc = self.astakos.add_fact("Uncertain follow-up post-backup fact", ctx=self.actx_desk, slot_key="rest.persist.unc", visibility="user_private", now=self.now + timedelta(minutes=2))["id"]
        fid_uncertain = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f_unc,
            title="Uncertain restore item",
            trigger_kind="waiting_external",
            next_eval_at=(self.now - timedelta(minutes=1)).isoformat(),
            delivery_channel="telegram",
            now=self.now + timedelta(minutes=2),
        )["id"]
        clm_u = self.store.claim_due_followup(fid_uncertain, ctx=self.bctx_tg, worker_id="w_unc", lease_seconds=5, now=self.now + timedelta(minutes=2))
        self.store.claim_delivery_attempt(
            fid_uncertain,
            ctx=self.bctx_tg,
            worker_id="w_unc",
            idempotency_key="k_unc_restore",
            bound_fact_id=f_unc,
            bound_revision=1,
            target_channel="telegram",
            lease_generation=clm_u["lease_generation"],
            now=self.now + timedelta(minutes=2),
        )
        # Reclaim after expiry -> quarantines to uncertain_sent
        self.store.reclaim_expired_leases(now=self.now + timedelta(minutes=3))
        self.assertEqual(self.store.get_followup(fid_uncertain, ctx=self.bctx_tg)["status"], "uncertain_sent")

        rep0 = self.reconciler.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(minutes=3))
        self.assertGreater(rep0.cursor_after, 0)

        # Restore Astakos DB to older backup: f_post & f_unc vanish, f_reg regresses rev 2 -> rev 1, mutation_seq & log drop
        conn = sqlite3.connect(str(self.astakos_db))
        try:
            conn.execute("DELETE FROM facts WHERE id IN (?, ?)", (f_post, f_unc))
            conn.execute("UPDATE facts SET status = 'active', superseded_by = NULL, superseded_by_ids_json = '[]' WHERE id = ?", (f_orig,))
            conn.execute("UPDATE facts SET revision = 1, content = 'Regressed fact rev 1' WHERE id = ?", (f_reg,))
            conn.execute("DELETE FROM curator_log WHERE id >= ?", (rep0.cursor_after,))
            conn.execute("UPDATE schema_meta SET value = '1' WHERE key = 'mutation_seq'")
            conn.commit()
        finally:
            conn.close()

        # Cycle 1 after restore: detects restore and protects all 3
        rep1 = self.reconciler.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(minutes=4))
        self.assertTrue(rep1.restore_detected)
        self.assertEqual(rep1.errors, [])
        self.assertEqual(self.store.get_followup(fid_missing, ctx=self.bctx_tg)["status"], "needs_recheck")
        self.assertEqual(self.store.get_followup(fid_regressed, ctx=self.bctx_tg)["status"], "needs_recheck")
        self.assertEqual(self.store.get_followup(fid_regressed, ctx=self.bctx_tg)["bound_revision"], 2)
        self.assertEqual(self.store.get_followup(fid_uncertain, ctx=self.bctx_tg)["status"], "uncertain_sent")

        # Claim/send blocked while restore divergence is pending
        self.assertEqual(self.store.claim_due_followup(fid_missing, ctx=self.bctx_tg, worker_id="w2", now=self.now + timedelta(minutes=5))["status"], "not_claimed")
        self.assertEqual(self.store.claim_due_followup(fid_regressed, ctx=self.bctx_tg, worker_id="w2", now=self.now + timedelta(minutes=5))["status"], "not_claimed")

        # Cycle 2 & Cycle 3 (restore_detected is now False): MUST remain needs_recheck / uncertain_sent, NEVER cancelled or downgraded!
        for step in (5, 6):
            rep_next = self.reconciler.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(minutes=step))
            self.assertFalse(rep_next.restore_detected)
            self.assertEqual(rep_next.errors, [])
            self.assertEqual(self.store.get_followup(fid_missing, ctx=self.bctx_tg)["status"], "needs_recheck")
            self.assertEqual(self.store.get_followup(fid_regressed, ctx=self.bctx_tg)["status"], "needs_recheck")
            self.assertEqual(self.store.get_followup(fid_regressed, ctx=self.bctx_tg)["bound_revision"], 2)
            self.assertEqual(self.store.get_followup(fid_uncertain, ctx=self.bctx_tg)["status"], "uncertain_sent")

        # Simulate full Bridge restart (close + reopen SQLite + new Reconciler), run Cycle 4
        self.store.close()
        self.ro.close()
        ro2 = AstakosReadOnlyClient(self.astakos_db)
        self.addCleanup(ro2.close)
        store2 = BridgeStore(self.bridge_db, astakos_client=ro2)
        self.addCleanup(store2.close)
        rec2 = Reconciler(store2, ro2)

        rep_restart = rec2.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(minutes=7))
        self.assertFalse(rep_restart.restore_detected)
        self.assertEqual(rep_restart.errors, [])
        self.assertEqual(store2.get_followup(fid_missing, ctx=self.bctx_tg)["status"], "needs_recheck")
        self.assertEqual(store2.get_followup(fid_regressed, ctx=self.bctx_tg)["status"], "needs_recheck")
        self.assertEqual(store2.get_followup(fid_regressed, ctx=self.bctx_tg)["bound_revision"], 2)
        self.assertEqual(store2.get_followup(fid_uncertain, ctx=self.bctx_tg)["status"], "uncertain_sent")

        # Transient read error preserves divergence hold cleanly without false cancellation
        with patch.object(ro2, "get_fact_lineage_snapshot", side_effect=AstakosReadOnlyError("db_busy")):
            rep_err = rec2.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(minutes=8))
            self.assertTrue(len(rep_err.errors) >= 1)
            self.assertEqual(store2.get_followup(fid_missing, ctx=self.bctx_tg)["status"], "needs_recheck")

        # Genuine explicit FORGET still cancels even when restore divergence hold existed
        self.astakos.forget_fact(f_reg, ctx=self.actx_desk, now=self.now + timedelta(minutes=9))
        rec2.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(minutes=10))
        self.assertEqual(store2.get_followup(fid_regressed, ctx=self.bctx_tg)["status"], "cancelled")
        self.assertEqual(store2.get_events(fid_regressed, ctx=self.bctx_tg)[-1]["event_type"], "FACT_FORGOTTEN")

        # Explicit reverify while fact is still missing rejects safely
        rej_rev = rec2.resolve_restore_divergence(fid_missing, ctx=self.bctx_tg, resolution="reverify", now=self.now + timedelta(minutes=11))
        self.assertEqual(rej_rev["status"], "rejected")
        self.assertEqual(rej_rev["reason"], "restore_divergence_still_present")

        # Resolve fid_missing onto a valid replacement fact -> clears divergence and becomes active!
        f_replacement = self.astakos.add_fact("Replacement slot after restore", ctx=self.actx_desk, slot_key="rest.persist.a.new", visibility="user_private", now=self.now + timedelta(minutes=12))["id"]
        res_ok = rec2.resolve_restore_divergence(
            fid_missing,
            ctx=self.bctx_tg,
            resolution="rebind",
            target_fact_id=f_replacement,
            target_status="active",
            now=self.now + timedelta(minutes=13),
        )
        self.assertEqual(res_ok["status"], "rebound")
        self.assertEqual(res_ok["new_status"], "active")
        self.assertFalse(store2.has_pending_restore_divergence(fid_missing, ctx=self.bctx_tg))
        rep_clean = rec2.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(minutes=14))
        self.assertEqual(rep_clean.errors, [])
        self.assertEqual(store2.get_followup(fid_missing, ctx=self.bctx_tg)["status"], "active")

    def test_parallel_reconciler_checkpoint_cas_prevents_stale_reset(self) -> None:
        ck = "reconciler_last_log_id:p:o:telegram"
        sk = "reconciler_astakos_mutation_seq:p"
        self.store.checkpoint_reconcile_cursors(cursor_key=ck, cursor_value=50, seq_key=sk, seq_value=12, allow_reset=False, now=self.now)

        # Winner reconciler observes restore (50, 12) and resets to (10, 3)
        c1, s1 = self.store.checkpoint_reconcile_cursors(
            cursor_key=ck,
            cursor_value=10,
            seq_key=sk,
            seq_value=3,
            allow_reset=True,
            expected_cursor=50,
            expected_seq=12,
            now=self.now + timedelta(seconds=1),
        )
        self.assertEqual((c1, s1), (10, 3))

        # Stale parallel reconciler still holding (50, 12) tries to reset to (0, 1) -> CAS blocks clobbering!
        c2, s2 = self.store.checkpoint_reconcile_cursors(
            cursor_key=ck,
            cursor_value=0,
            seq_key=sk,
            seq_value=1,
            allow_reset=True,
            expected_cursor=50,
            expected_seq=12,
            now=self.now + timedelta(seconds=2),
        )
        self.assertEqual((c2, s2), (10, 3))

        # Non-reset checkpoint also keeps seq monotonic if a slower worker reports seq=2
        c3, s3 = self.store.checkpoint_reconcile_cursors(
            cursor_key=ck,
            cursor_value=8,
            seq_key=sk,
            seq_value=2,
            allow_reset=False,
            now=self.now + timedelta(seconds=3),
        )
        self.assertEqual((c3, s3), (10, 3))

    # -- 13. Manual rebind structured rescheduling 10:00 -> 11:30 ------------

    def test_manual_rebind_reevaluates_structured_rule_and_reschedules_1000_to_1130(self) -> None:
        appt_10 = f"2026-12-15T10:00:00{self.tz_offset}"
        appt_1130 = f"2026-12-15T11:30:00{self.tz_offset}"
        f1 = self.astakos.add_fact(
            "Dentist appointment at 10:00.",
            ctx=self.actx_desk,
            slot_key="appt.dentist",
            entity="Dentist",
            attribute="schedule",
            visibility="user_private",
            structured_value={"appointment_at": appt_10},
            now=self.now,
        )["id"]
        rule = {
            "field_path": "appointment_at",
            "value_type": "datetime",
            "rule": "reschedule_event",
            "timezone": self.tz_name,
            "reminder_offset_minutes": -30,
        }
        initial_eval = f"2026-12-15T09:30:00{self.tz_offset}"
        fid_ok = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f1,
            dedup_key="dentist:split:ok",
            title="Dentist reminder (valid split choice)",
            trigger_kind="scheduled_recheck",
            next_eval_at=initial_eval,
            timezone_name=self.tz_name,
            delivery_channel="telegram",
            condition={"binding": rule},
            now=self.now,
        )["id"]
        fid_bad = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f1,
            dedup_key="dentist:split:bad",
            title="Dentist reminder (invalid split choice)",
            trigger_kind="scheduled_recheck",
            next_eval_at=initial_eval,
            timezone_name=self.tz_name,
            delivery_channel="telegram",
            condition={"binding": rule},
            now=self.now,
        )["id"]

        # SPLIT_UPDATE into valid 11:30 candidate and malformed candidate
        cand_good = self.astakos.add_fact(
            "Dentist appointment moved to 11:30.",
            ctx=self.actx_desk,
            slot_key="appt.dentist.good",
            entity="Dentist",
            attribute="schedule",
            visibility="user_private",
            structured_value={"appointment_at": appt_1130},
            now=self.now + timedelta(minutes=1),
        )["id"]
        cand_missing = self.astakos.add_fact(
            "Dentist appointment time TBD.",
            ctx=self.actx_desk,
            slot_key="appt.dentist.tbd",
            entity="Dentist",
            attribute="schedule",
            visibility="user_private",
            structured_value={"appointment_at": "not-a-timestamp"},
            now=self.now + timedelta(minutes=1),
        )["id"]
        conn = sqlite3.connect(str(self.astakos_db))
        try:
            import json as _json
            conn.execute(
                "UPDATE facts SET status = 'superseded', superseded_by = ?, superseded_by_ids_json = ? WHERE id = ?",
                (cand_good, _json.dumps([cand_good, cand_missing]), f1),
            )
            conn.commit()
        finally:
            conn.close()

        self.reconciler.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(minutes=2))
        self.assertEqual(self.store.get_followup(fid_ok, ctx=self.bctx_tg)["status"], "needs_rebind_review")
        self.assertEqual(self.store.get_followup(fid_bad, ctx=self.bctx_tg)["status"], "needs_rebind_review")

        # Resolving onto malformed candidate keeps needs_recheck (never arbitrarily activates!)
        bad_res = self.reconciler.resolve_rebind_review(
            fid_bad,
            cand_missing,
            ctx=self.bctx_tg,
            target_status="active",
            now=self.now + timedelta(minutes=3),
        )
        self.assertEqual(bad_res["status"], "rebound")
        self.assertEqual(bad_res["new_status"], "needs_recheck")
        self.assertEqual(self.store.get_followup(fid_bad, ctx=self.bctx_tg)["status"], "needs_recheck")

        # Resolving onto 11:30 atomically activates AND reschedules 09:30 -> 11:00 on the same follow-up ID!
        good_res = self.reconciler.resolve_rebind_review(
            fid_ok,
            cand_good,
            ctx=self.bctx_tg,
            target_status="active",
            now=self.now + timedelta(minutes=3),
        )
        self.assertEqual(good_res["status"], "rebound")
        self.assertEqual(good_res["id"], fid_ok)
        self.assertEqual(good_res["new_status"], "active")
        fu_ok = self.store.get_followup(fid_ok, ctx=self.bctx_tg)
        self.assertEqual(fu_ok["bound_fact_id"], cand_good)
        self.assertEqual(fu_ok["status"], "active")
        expected_1100_utc = datetime(2026, 12, 15, 11, 0, tzinfo=timezone.utc) - (
            timedelta(hours=2) if self.tz_name == "Europe/Athens" else timedelta(0)
        )
        self.assertEqual(fu_ok["next_eval_at_utc"], expected_1100_utc.isoformat())
        self.assertEqual(self.store.get_events(fid_ok, ctx=self.bctx_tg)[-1]["event_type"], "REBIND_RESOLVED_RESCHEDULED")

    # -- 14. Lifecycle activation guard --------------------------------------

    def test_lifecycle_activation_guard_protects_proposed_recheck_terminal_and_uncertain_sent(self) -> None:
        appt_10 = f"2026-12-15T10:00:00{self.tz_offset}"
        appt_1130 = f"2026-12-15T11:30:00{self.tz_offset}"
        rule = {
            "field_path": "appointment_at",
            "value_type": "datetime",
            "rule": "reschedule_event",
            "timezone": self.tz_name,
            "reminder_offset_minutes": -30,
        }
        initial_eval = f"2026-12-15T09:30:00{self.tz_offset}"
        expected_1100_utc = datetime(2026, 12, 15, 11, 0, tzinfo=timezone.utc) - (
            timedelta(hours=2) if self.tz_name == "Europe/Athens" else timedelta(0)
        )

        # 14a: proposed follow-up updates binding & schedule deterministically, but NEVER auto-activates!
        f_prop1 = self.astakos.add_fact(
            "Proposed meeting at 10:00.",
            ctx=self.actx_desk,
            slot_key="prop.appt",
            entity="PropMeeting",
            attribute="schedule",
            visibility="user_private",
            structured_value={"appointment_at": appt_10},
            now=self.now,
        )["id"]
        fid_prop = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f_prop1,
            title="Proposed meeting",
            trigger_kind="scheduled_recheck",
            next_eval_at=initial_eval,
            timezone_name=self.tz_name,
            delivery_channel="telegram",
            condition={"binding": rule},
            initial_status="proposed",
            now=self.now,
        )["id"]

        # 14b: needs_recheck follow-up with valid structured update stays needs_recheck (no auto-activation)
        f_rec1 = self.astakos.add_fact(
            "Recheck meeting at 10:00.",
            ctx=self.actx_desk,
            slot_key="rec.appt",
            entity="RecMeeting",
            attribute="schedule",
            visibility="user_private",
            structured_value={"appointment_at": appt_10},
            now=self.now,
        )["id"]
        fid_rec = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f_rec1,
            title="Needs recheck meeting",
            trigger_kind="scheduled_recheck",
            next_eval_at=initial_eval,
            timezone_name=self.tz_name,
            delivery_channel="telegram",
            condition={"binding": rule},
            now=self.now,
        )["id"]
        self.store.transition_status(
            fid_rec,
            "needs_recheck",
            ctx=self.bctx_tg,
            actor="reconciler",
            reason="initial_needs_recheck",
            now=self.now,
        )

        # 14c: completed terminal follow-up stays immutable
        f_term1 = self.astakos.add_fact(
            "Completed meeting at 10:00.",
            ctx=self.actx_desk,
            slot_key="term.appt",
            entity="TermMeeting",
            attribute="schedule",
            visibility="user_private",
            structured_value={"appointment_at": appt_10},
            now=self.now,
        )["id"]
        fid_term = self.store.create_followup(
            ctx=self.bctx_tg,
            fact_id=f_term1,
            title="Completed meeting",
            trigger_kind="scheduled_recheck",
            next_eval_at=initial_eval,
            timezone_name=self.tz_name,
            delivery_channel="telegram",
            condition={"binding": rule},
            now=self.now,
        )["id"]
        self.store.transition_status(fid_term, "completed", ctx=self.bctx_tg, actor="user_tool", reason="done", now=self.now)

        f_prop2 = self.astakos.update_fact(
            "Proposed meeting at 11:30.",
            ctx=self.actx_desk,
            replaces_id=f_prop1,
            slot_key="prop.appt",
            entity="PropMeeting",
            attribute="schedule",
            replace_structured_value=True,
            structured_value={"appointment_at": appt_1130},
            now=self.now + timedelta(minutes=1),
        )["id"]
        f_rec2 = self.astakos.update_fact(
            "Recheck meeting at 11:30.",
            ctx=self.actx_desk,
            replaces_id=f_rec1,
            slot_key="rec.appt",
            entity="RecMeeting",
            attribute="schedule",
            replace_structured_value=True,
            structured_value={"appointment_at": appt_1130},
            now=self.now + timedelta(minutes=1),
        )["id"]
        self.astakos.update_fact(
            "Completed meeting at 11:30.",
            ctx=self.actx_desk,
            replaces_id=f_term1,
            slot_key="term.appt",
            entity="TermMeeting",
            attribute="schedule",
            replace_structured_value=True,
            structured_value={"appointment_at": appt_1130},
            now=self.now + timedelta(minutes=1),
        )

        rep = self.reconciler.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(minutes=2))
        self.assertEqual(rep.errors, [])

        fu_prop = self.store.get_followup(fid_prop, ctx=self.bctx_tg)
        self.assertEqual(fu_prop["bound_fact_id"], f_prop2)
        self.assertEqual(fu_prop["next_eval_at_utc"], expected_1100_utc.isoformat())
        self.assertEqual(fu_prop["status"], "proposed")
        self.assertEqual(
            self.store.claim_due_followup(fid_prop, ctx=self.bctx_tg, worker_id="w_guard", now=expected_1100_utc + timedelta(minutes=1))["status"],
            "not_claimed",
        )

        # Future valid_from on proposed ALSO must stay proposed (not turn into blocked -> active)
        conn = sqlite3.connect(str(self.astakos_db))
        try:
            conn.execute("UPDATE facts SET valid_from = ? WHERE id = ?", ((self.now + timedelta(days=5)).isoformat(), f_prop2))
            conn.commit()
        finally:
            conn.close()
        self.reconciler.reconcile(ctx=self.bctx_tg, now=self.now + timedelta(minutes=3))
        self.assertEqual(self.store.get_followup(fid_prop, ctx=self.bctx_tg)["status"], "proposed")

        fu_rec = self.store.get_followup(fid_rec, ctx=self.bctx_tg)
        self.assertEqual(fu_rec["bound_fact_id"], f_rec2)
        self.assertEqual(fu_rec["next_eval_at_utc"], expected_1100_utc.isoformat())
        self.assertEqual(fu_rec["status"], "needs_recheck")

        fu_term = self.store.get_followup(fid_term, ctx=self.bctx_tg)
        self.assertEqual(fu_term["bound_fact_id"], f_term1)
        self.assertEqual(fu_term["status"], "completed")


if __name__ == "__main__":
    unittest.main()
