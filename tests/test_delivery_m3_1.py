"""Milestone M3.1 Delivery Hardening regression tests."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from typing import Any, Dict, List, Optional

import numpy as np

from astakos_followup_bridge import (
    AstakosReadOnlyClient,
    BridgeAccessContext,
    BridgeStore,
    DeliveryRunner,
    HermesCliTransport,
    NotificationRenderer,
    OwnerLinkPolicy,
    ParsedTransportResult,
    RecipientAuthorizer,
    SCHEMA_VERSION,
    SendGate,
    SendGatePolicy,
    compute_delivery_idempotency_key,
    content_sha256,
    parse_hermes_send_result,
    redact_secrets,
    validate_transport_message_id,
)
from astakos_followup_bridge.bridge_store import (
    _apply_migration_v1,
    _apply_migration_v2,
    _apply_migration_v3,
    _apply_migration_v4,
)
from astakos_followup_bridge.delivery import PreSendVerifier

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
    model_name = "synthetic-m31-test"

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


class _RecordingTransport:
    def __init__(self, handler=None) -> None:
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
        return ParsedTransportResult(outcome="sent", message_id=f"tg_m31_{idx}")


class M31DeliveryHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.profile_dir = self.root / "profile"
        self.profile_dir.mkdir()
        self.profile_id = str(self.profile_dir.resolve()).lower() if sys.platform.startswith("win") else str(self.profile_dir.resolve())
        self.astakos_db = self.root / "astakos_memory.db"
        self.bridge_db = self.root / "bridge.db"

        self.embedder = _SyntheticEmbedder()
        self.astakos = AstakosStore(self.astakos_db, self.embedder, profile_id=self.profile_id)  # type: ignore[arg-type]
        self.addCleanup(self.astakos.close)
        self.ro = AstakosReadOnlyClient(self.astakos_db)
        self.addCleanup(self.ro.close)
        self.store = BridgeStore(self.bridge_db, astakos_client=self.ro)
        self.addCleanup(self.store.close)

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
        self.owner_links = OwnerLinkPolicy(
            links={
                "desktop": {"owner_1": "owner_1"},
                "telegram": {"555000111": "owner_1"},
            },
            linked_owners=frozenset({"owner_1"}),
        )
        self.recip_auth = RecipientAuthorizer(
            {
                ("owner_1", "telegram"): "telegram:555000111",
                ("owner_1", "desktop"): "desktop:owner_1",
            },
            owner_links=self.owner_links,
        )
        # 2026-12-11 10:00 EET (UTC+2) = 08:00 UTC (outside quiet hours)
        self.now = datetime(2026, 12, 11, 8, 0, tzinfo=timezone.utc)

    def _seed(
        self,
        *,
        slot_key: str,
        title: str,
        delivery_channel: str = "telegram",
        next_eval_at: Optional[datetime] = None,
        dependency_followup_id: Optional[str] = None,
        structured_value: Optional[Dict[str, Any]] = None,
        condition: Optional[Dict[str, Any]] = None,
        ctx_create: Optional[BridgeAccessContext] = None,
    ) -> tuple[str, str]:
        fact_id = self.astakos.add_fact(
            f"{title} [{slot_key}]",
            ctx=self.actx,
            slot_key=slot_key,
            entity=title[:24],
            visibility="user_private",
            structured_value=structured_value or {},
            now=self.now - timedelta(hours=2),
        )["id"]
        fu_res = self.store.create_followup(
            ctx=ctx_create or self.bctx_tg,
            fact_id=fact_id,
            title=title,
            trigger_kind="waiting_external",
            next_eval_at=(next_eval_at or (self.now - timedelta(minutes=5))).isoformat(),
            delivery_channel=delivery_channel,
            dependency_followup_id=dependency_followup_id,
            condition=condition or {},
            now=self.now - timedelta(hours=1),
        )
        self.assertEqual(fu_res["status"], "created", msg=f"Create failed: {fu_res}")
        return fact_id, fu_res["id"]

    # -- 1. Renderer bounded batching & exact membership --------------------

    def test_custom_batch_bullets_preserve_canonical_order(self):
        import hashlib
        items = [{"id": "a", "title": "Alpha task", "trigger_kind": "waiting_external"},
                 {"id": "b", "title": "Beta task", "trigger_kind": "waiting_external"}]
        for prefix in ("- ", "* ", "\u2022 ", ""):
            with self.subTest(prefix=prefix):
                renderer = NotificationRenderer(default_language="en", max_lines=6, max_chars=1200,
                    custom_templates={"en": {"bullet_waiting_external": prefix + "{label} -- Any update?"}})
                rendered, deferred = renderer.render_bounded(items)
                self.assertEqual(deferred, ())
                self.assertEqual(rendered.followup_ids, ("a", "b"))
                self.assertEqual(rendered.text.splitlines()[1:],
                    ["\u2022 #1 Alpha task -- Any update?", "\u2022 #2 Beta task -- Any update?"])
                self.assertEqual(rendered.message_sha256,
                    hashlib.sha256(" ".join(rendered.text.split()).encode("utf-8")).hexdigest())

    def test_renderer_bounded_batch_no_silent_truncation_and_custom_templates(self) -> None:
        items = [
            {"id": "a", "title": "Alpha task", "trigger_kind": "waiting_external"},
            {"id": "b", "title": "Beta task", "trigger_kind": "waiting_external"},
            {"id": "c", "title": "Gamma task", "trigger_kind": "waiting_external"},
        ]
        renderer = NotificationRenderer(default_language="en", max_lines=2, max_chars=1200)

        # Strict render MUST reject instead of dropping Beta & Gamma silently!
        with self.assertRaises(ValueError):
            renderer.render(items, max_lines=2)

        # Bounded render MUST include ONLY Alpha and defer Beta & Gamma
        rendered, deferred = renderer.render_bounded(items, max_lines=2)
        self.assertIsNotNone(rendered)
        assert rendered is not None
        self.assertEqual(rendered.followup_ids, ("a",))
        self.assertEqual(deferred, ("b", "c"))
        self.assertEqual(rendered.line_count, 1)
        self.assertIn("Alpha task", rendered.text)
        self.assertNotIn("Beta task", rendered.text)
        self.assertNotIn("Gamma task", rendered.text)

        # Live batch & shadow mode with max_lines=2 on real SQLite items
        _, fid_a = self._seed(slot_key="m31.r.a", title="Alpha order", next_eval_at=self.now - timedelta(minutes=30))
        _, fid_b = self._seed(slot_key="m31.r.b", title="Beta order", next_eval_at=self.now - timedelta(minutes=20))
        _, fid_c = self._seed(slot_key="m31.r.c", title="Gamma order", next_eval_at=self.now - timedelta(minutes=10))

        transport = _RecordingTransport()
        policy = SendGatePolicy(max_batch_size=3, max_message_lines=2, max_message_chars=1200)
        runner = DeliveryRunner(
            self.store,
            self.ro,
            SendGate(self.store, policy=policy),
            renderer,
            self.recip_auth,
            transport=transport,
            live_delivery_enabled=True,
        )

        # Shadow mode matches exact render_bounded membership
        sh = runner.run_shadow(ctx=self.bctx_tg, now=self.now)
        self.assertEqual(sh.would_send_followup_ids, (fid_a,))
        self.assertEqual(sh.deferred_batch_overflow, (fid_b, fid_c))

        # Live deliver_batch sends ONLY Alpha; Beta & Gamma have 0 sends and 0 orphaned attempts!
        rep = runner.deliver_batch(ctx=self.bctx_tg, worker_id="w_ren", now=self.now)
        self.assertEqual(rep.status, "sent")
        self.assertEqual(rep.followup_ids, (fid_a,))
        self.assertEqual(len(transport.calls), 1)
        self.assertIn("Alpha order", transport.calls[0]["message"])
        self.assertNotIn("Beta order", transport.calls[0]["message"])
        self.assertEqual(self.store.get_followup(fid_a, ctx=self.bctx_tg)["sends_count"], 1)
        self.assertEqual(self.store.get_followup(fid_b, ctx=self.bctx_tg)["sends_count"], 0)
        self.assertEqual(self.store.get_followup(fid_c, ctx=self.bctx_tg)["sends_count"], 0)
        self.assertEqual(self.store.get_followup(fid_b, ctx=self.bctx_tg)["lease_owner"], None)
        self.assertEqual(self.store.get_delivery_attempts(fid_b, ctx=self.bctx_tg), [])
        self.assertEqual(self.store.get_delivery_attempts(fid_c, ctx=self.bctx_tg), [])

        # Next cycle after cooldown picks up Beta!
        rep2 = runner.deliver_batch(ctx=self.bctx_tg, worker_id="w_ren2", now=self.now + timedelta(minutes=95))
        self.assertEqual(rep2.status, "sent")
        self.assertEqual(rep2.followup_ids, (fid_b,))

        # Multi-line custom template exceeding max_lines -> render_bounded returns None & zero sends!
        tall_renderer = NotificationRenderer(
            default_language="custom_tall",
            max_lines=2,
            max_chars=1200,
            custom_templates={"custom_tall": {"waiting_external": "L1\nL2\n{label}"}},
        )
        tall_out, tall_def = tall_renderer.render_bounded(items[:1], max_lines=2)
        self.assertIsNone(tall_out)
        self.assertEqual(tall_def, ("a",))

        # Tight max_chars budget exceeding single template overhead -> aborts cleanly without orphaned attempts
        _, fid_tight = self._seed(slot_key="m31.r.tight", title="Tight char budget item", next_eval_at=self.now)
        tight_policy = SendGatePolicy(max_batch_size=3, max_message_lines=6, max_message_chars=40)
        tight_transport = _RecordingTransport()
        tight_runner = DeliveryRunner(
            self.store,
            self.ro,
            SendGate(self.store, policy=tight_policy),
            tall_renderer,
            self.recip_auth,
            transport=tight_transport,
            live_delivery_enabled=True,
        )
        t_rep = tight_runner.deliver_followup(
            fid_tight,
            ctx=self.bctx_tg,
            worker_id="w_tight",
            language="en",
            now=self.now + timedelta(minutes=200),
        )
        self.assertEqual(t_rep.status, "aborted_pre_send")
        self.assertEqual(len(tight_transport.calls), 0)
        self.assertEqual(self.store.get_delivery_attempts(fid_tight, ctx=self.bctx_tg), [])

    # -- 2. Strict transport receipt parsing --------------------------------

    def test_strict_transport_receipt_parsing_all_contradictory_and_invalid_ids(self) -> None:
        # Boolean / dict / list / 0 / sentinel / malformed message_ids -> NEVER 'sent'!
        bad_id_payloads = [
            False,
            True,
            {"unexpected": 1},
            ["123"],
            0,
            -5,
            "",
            "null",
            "None",
            "bad id with spaces",
            "msg\nnewline",
            "sk-proj-abcdefghijklmnopqrstuvwxyz1234",
        ]
        for bad_id in bad_id_payloads:
            mid, err = validate_transport_message_id(bad_id)
            self.assertIsNone(mid, msg=f"Accepted invalid id {bad_id!r}")
            self.assertTrue(bool(err))
            parsed = parse_hermes_send_result(0, json.dumps({"success": True, "message_id": bad_id}), "")
            self.assertEqual(parsed.outcome, "uncertain", msg=f"Should be uncertain for {bad_id!r}: {parsed}")

        # Contradictory / partial / ambiguous error shapes -> NEVER 'failed'!
        contradictory_cases = [
            (1, json.dumps({"success": False, "retryable": True, "delivery": "landed", "message_id": "123"}), ""),
            (1, json.dumps({"success": False, "retryable": True}), ""),  # retryable without delivery='none'!
            (0, json.dumps({"success": False, "delivery": "partial", "retryable": True}), ""),
            (1, json.dumps({"success": False, "message_id": "999", "error": "post-hook err"}), ""),
            (0, json.dumps({"success": True, "skipped": True, "message_id": "55"}), ""),
            (0, json.dumps({"success": True, "delivery": "uncertain", "message_id": "55"}), ""),
            (126, "", "permission denied"),
            (127, "", "not found in subshell"),
            (124, "", "timed out"),
            (2, json.dumps({"error": "some server output", "message_id": "77"}), ""),
        ]
        for rc, out, err in contradictory_cases:
            res = parse_hermes_send_result(rc, out, err)
            self.assertEqual(res.outcome, "uncertain", msg=f"Case {(rc, out, err)} gave {res}")

        # Local usage error pre-dispatch (rc=2, no stdout, cli error on stderr) -> 'failed'
        usage_res = parse_hermes_send_result(2, "", "hermes send: --to PLATFORM[:channel] is required")
        self.assertEqual(usage_res.outcome, "failed")
        self.assertEqual(usage_res.error_code, "cli_usage_error")

        # Proven delivery='none' without landed markers -> 'failed'
        none_res = parse_hermes_send_result(1, json.dumps({"success": False, "retryable": True, "delivery": "none", "error": "DNS fail"}), "")
        self.assertEqual(none_res.outcome, "failed")
        self.assertEqual(none_res.error_code, "proven_not_sent")

        # Clean skip -> 'refused'
        skip_res = parse_hermes_send_result(0, json.dumps({"success": False, "skipped": True, "reason": "duplicate"}), "")
        self.assertEqual(skip_res.outcome, "refused")

        # Genuine confirmed receipts (Telegram numeric int/str, Slack ts, Matrix event id) -> 'sent'
        for ok_id in (987654, "987654", "1733900000.000100", "$ev_abc:matrix.org", "wamid.HBgM123=="):
            res_ok = parse_hermes_send_result(0, json.dumps({"success": True, "message_id": ok_id}), "")
            self.assertEqual(res_ok.outcome, "sent", msg=f"Valid id {ok_id!r} failed: {res_ok}")
            self.assertEqual(res_ok.message_id, str(ok_id))

        # Pre-spawn missing executable or disabled transport -> 'failed' directly in HermesCliTransport
        tr_missing = HermesCliTransport(live_delivery_enabled=True, path_env="", trusted_venv_scripts=[self.root / "empty"])
        self.assertEqual(tr_missing.send(target="telegram:555000111", message="hi", channel="telegram", idempotency_key="k").outcome, "failed")

    # -- 3. Owner-level concurrency & crash recovery ------------------------

    def test_owner_level_concurrency_enforces_shared_cooldown_and_crash_recovery(self) -> None:
        _, fid_tg = self._seed(slot_key="m31.own.tg", title="Telegram item")
        _, fid_desk = self._seed(
            slot_key="m31.own.desk",
            title="Desktop item",
            delivery_channel="desktop",
            ctx_create=self.bctx_desk,
        )

        # Synchronize two workers trying to deliver DIFFERENT follow-ups on DIFFERENT channels for the SAME owner!
        barrier = threading.Barrier(2)
        in_flight_hold = threading.Event()
        transport = _RecordingTransport(
            lambda _req: (in_flight_hold.wait(timeout=1.0), ParsedTransportResult(outcome="sent", message_id="tg_sync_1"))[1]
        )
        runner = DeliveryRunner(
            self.store,
            self.ro,
            SendGate(self.store, policy=SendGatePolicy(cooldown_minutes=90)),
            NotificationRenderer(),
            self.recip_auth,
            transport=transport,
            live_delivery_enabled=True,
        )

        def _run_tg():
            barrier.wait(timeout=3.0)
            return runner.deliver_followup(fid_tg, ctx=self.bctx_tg, worker_id="w_tg", now=self.now)

        def _run_desk():
            barrier.wait(timeout=3.0)
            return runner.deliver_followup(fid_desk, ctx=self.bctx_desk, worker_id="w_desk", now=self.now)

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_run_tg)
            f2 = pool.submit(_run_desk)
            in_flight_hold.set()
            r1 = f1.result(timeout=5.0)
            r2 = f2.result(timeout=5.0)

        statuses = sorted([r1.status, r2.status])
        self.assertEqual(statuses, ["refused", "sent"], msg=f"Expected 1 sent + 1 refused, got {(r1, r2)}")
        self.assertEqual(len(transport.calls), 1)
        loser = r1 if r1.status == "refused" else r2
        self.assertIn(loser.reason, {"owner_delivery_busy", "owner_cooldown_active"})

        # Next attempt on the other follow-up within 90m is still blocked by shared cooldown
        _, fid_tg2 = self._seed(slot_key="m31.own.tg2", title="Second Telegram item")
        r_cd = runner.deliver_followup(fid_tg2, ctx=self.bctx_tg, worker_id="w_cd", now=self.now + timedelta(minutes=30))
        self.assertEqual(r_cd.status, "refused")
        self.assertEqual(r_cd.reason, "owner_cooldown_active")

        # Reservation crash recovery:
        # 3a) Pre-dispatch crash ('reserved' expired) -> safely reclaimed WITHOUT cooldown
        t_crash = self.now + timedelta(hours=3)
        res_pre = self.store.acquire_owner_delivery_reservation(
            ctx=self.bctx_tg,
            worker_id="w_pre_crash",
            delivery_channel="telegram",
            lease_seconds=10,
            cooldown_seconds=5400,
            now=t_crash,
        )
        self.assertEqual(res_pre["status"], "reserved")
        # Stale worker cannot release after another worker replaces or with wrong token
        self.assertEqual(
            self.store.finish_owner_delivery_reservation(
                ctx=self.bctx_tg,
                worker_id="other_worker",
                reservation_token=res_pre["reservation_token"],
                reservation_gen=res_pre["reservation_gen"],
                outcome="released",
                now=t_crash,
            )["reason"],
            "stale_owner_reservation",
        )
        res_reclaim = self.store.acquire_owner_delivery_reservation(
            ctx=self.bctx_tg,
            worker_id="w_healthy",
            delivery_channel="telegram",
            lease_seconds=30,
            cooldown_seconds=5400,
            now=t_crash + timedelta(seconds=20),
        )
        self.assertEqual(res_reclaim["status"], "reserved")

        # 3b) In-flight crash ('dispatched' expired) -> quarantines & engages cooldown!
        d_res = self.store.mark_owner_reservation_dispatched(
            ctx=self.bctx_tg,
            worker_id="w_healthy",
            reservation_token=res_reclaim["reservation_token"],
            reservation_gen=res_reclaim["reservation_gen"],
            now=t_crash + timedelta(seconds=21),
        )
        self.assertEqual(d_res["status"], "dispatched")
        q_res = self.store.acquire_owner_delivery_reservation(
            ctx=self.bctx_tg,
            worker_id="w_next",
            delivery_channel="telegram",
            lease_seconds=30,
            cooldown_seconds=5400,
            now=t_crash + timedelta(minutes=2),
        )
        self.assertEqual(q_res["status"], "rejected")
        self.assertEqual(q_res["reason"], "owner_reservation_quarantined_after_crash")
        # Subsequent attempt inside cooldown is blocked by owner_cooldown_active
        cd_res = self.store.acquire_owner_delivery_reservation(
            ctx=self.bctx_tg,
            worker_id="w_next",
            delivery_channel="telegram",
            lease_seconds=30,
            cooldown_seconds=5400,
            now=t_crash + timedelta(minutes=10),
        )
        self.assertEqual(cd_res["reason"], "owner_cooldown_active")

    # -- 4. Final pre-send barrier with evolving clock & mid-prep mutations --

    def test_final_presend_barrier_with_evolving_clock_catches_mid_prep_mutations(self) -> None:
        class _Clock:
            def __init__(self, t0: datetime) -> None:
                self.t = t0

            def __call__(self) -> datetime:
                return self.t

        # 4a: Fact mutates AFTER render_bounded (right before final barrier) -> aborts cleanly!
        f_mut, fid_mut = self._seed(slot_key="m31.bar.mut", title="Mid-prep mutated fact")
        transport = _RecordingTransport()
        clk = _Clock(self.now)
        renderer = NotificationRenderer()
        runner = DeliveryRunner(
            self.store,
            self.ro,
            SendGate(self.store),
            renderer,
            self.recip_auth,
            transport=transport,
            live_delivery_enabled=True,
            clock=clk,
        )

        orig_render = renderer.render_bounded

        def _mutate_during_render(*args, **kwargs):
            out = orig_render(*args, **kwargs)
            self.astakos.forget_fact(f_mut, ctx=self.actx, now=clk.t + timedelta(seconds=1))
            return out

        with patch.object(renderer, "render_bounded", side_effect=_mutate_during_render):
            rep_fgt = runner.deliver_followup(fid_mut, ctx=self.bctx_tg, worker_id="w_mut")
        self.assertEqual(rep_fgt.status, "aborted_pre_send")
        self.assertEqual(rep_fgt.reason, "fact_not_active:forgotten")
        self.assertEqual(rep_fgt.needs_reconciliation, (fid_mut,))
        self.assertEqual(len(transport.calls), 0)
        self.assertEqual(self.store.get_delivery_attempts(fid_mut, ctx=self.bctx_tg), [])

        # 4b: Fact content/revision updates right before final barrier -> aborted with needs_reconciliation
        f_upd, fid_upd = self._seed(
            slot_key="m31.bar.upd",
            title="Mid-prep updated fact",
            structured_value={"eta": "10:00"},
        )

        def _update_during_render(*args, **kwargs):
            out = orig_render(*args, **kwargs)
            self.astakos.update_fact(
                "Changed mid-flight",
                ctx=self.actx,
                replaces_id=f_upd,
                slot_key="m31.bar.upd",
                replace_structured_value=True,
                structured_value={"eta": "12:00"},
                now=clk.t + timedelta(seconds=1),
            )
            return out

        with patch.object(renderer, "render_bounded", side_effect=_update_during_render):
            rep_upd = runner.deliver_followup(fid_upd, ctx=self.bctx_tg, worker_id="w_upd")
        self.assertEqual(rep_upd.status, "aborted_pre_send")
        self.assertIn("fact_not_active:superseded", rep_upd.reason)
        self.assertEqual(rep_upd.needs_reconciliation, (fid_upd,))
        self.assertEqual(len(transport.calls), 0)

        # 4c: Lease expires during batch preparation (clock advances +150s inside render!) -> aborts!
        _, fid_exp1 = self._seed(slot_key="m31.bar.exp1", title="Batch item 1")
        _, fid_exp2 = self._seed(slot_key="m31.bar.exp2", title="Batch item 2")

        def _expire_lease_during_render(*args, **kwargs):
            out = orig_render(*args, **kwargs)
            clk.t = clk.t + timedelta(seconds=150)  # lease_seconds=120 -> expired now!
            return out

        with patch.object(renderer, "render_bounded", side_effect=_expire_lease_during_render):
            rep_exp = runner.deliver_batch(ctx=self.bctx_tg, worker_id="w_exp", lease_seconds=120)
        self.assertEqual(rep_exp.status, "aborted_pre_send")
        self.assertIn("lease_expired", rep_exp.reason)
        self.assertEqual(len(transport.calls), 0)
        self.assertEqual(self.store.get_delivery_attempts(fid_exp1, ctx=self.bctx_tg), [])
        self.assertEqual(self.store.get_delivery_attempts(fid_exp2, ctx=self.bctx_tg), [])

        # Reclaim expired leases and advance clock for clean state
        self.store.reclaim_expired_leases(now=clk.t + timedelta(seconds=1))
        clk.t = clk.t + timedelta(minutes=5)

        # 4d: Dependency turns back to active mid-prep OR recipient changes mid-prep -> whole batch aborts!
        f_parent, fid_parent = self._seed(slot_key="m31.bar.dep_p", title="Parent dep")
        self.store.transition_status(fid_parent, "completed", ctx=self.bctx_tg, actor="user", reason="done", now=clk.t)
        _, fid_child = self._seed(
            slot_key="m31.bar.dep_c",
            title="Child dep",
            dependency_followup_id=fid_parent,
        )

        def _break_dep_during_render(*args, **kwargs):
            out = orig_render(*args, **kwargs)
            with self.store._lock:
                self.store._conn.execute("BEGIN IMMEDIATE")
                self.store._conn.execute("UPDATE followups SET status = 'active' WHERE id = ?", (fid_parent,))
                self.store._conn.execute("COMMIT")
            return out

        with patch.object(renderer, "render_bounded", side_effect=_break_dep_during_render):
            rep_dep = runner.deliver_followup(fid_child, ctx=self.bctx_tg, worker_id="w_dep")
        self.assertEqual(rep_dep.status, "aborted_pre_send")
        self.assertEqual(rep_dep.reason, "dependency_followup_not_completed")
        self.assertEqual(len(transport.calls), 0)

        # Recipient change mid-prep
        self.store.transition_status(fid_parent, "completed", ctx=self.bctx_tg, actor="user", reason="done_again", now=clk.t)
        self.store.transition_status(fid_exp1, "cancelled", ctx=self.bctx_tg, actor="user", reason="skip", now=clk.t)
        self.store.transition_status(fid_exp2, "cancelled", ctx=self.bctx_tg, actor="user", reason="skip", now=clk.t)

        def _change_recip_during_render(*args, **kwargs):
            out = orig_render(*args, **kwargs)
            self.recip_auth._targets[("owner_1", "telegram")] = "telegram:888777666"
            return out

        with patch.object(renderer, "render_bounded", side_effect=_change_recip_during_render):
            rep_rec = runner.deliver_followup(fid_child, ctx=self.bctx_tg, worker_id="w_rec")
        self.assertEqual(rep_rec.status, "aborted_pre_send")
        self.assertEqual(rep_rec.reason, "recipient_owner_mismatch")
        self.assertEqual(len(transport.calls), 0)

    # -- 5. Late receipt integrity, rejection handling & secret redaction ---

    def test_late_receipt_integrity_failure_modes_and_credential_redaction(self) -> None:
        _, fid = self._seed(slot_key="m31.late.int", title="Late integrity item")
        transport = _RecordingTransport()
        runner = DeliveryRunner(
            self.store,
            self.ro,
            SendGate(self.store),
            NotificationRenderer(),
            self.recip_auth,
            transport=transport,
            live_delivery_enabled=True,
        )

        # 5a: Force lease expiry mid-send AND force record_late_delivery_evidence rejection ->
        # MUST return late_evidence_failed (NOT late_evidence_recorded!), quarantine owner reservation, zero resend!
        def _slow_and_expire(req):
            with self.store._lock:
                self.store._conn.execute(
                    "UPDATE followups SET lease_until_utc = ? WHERE id = ?",
                    ((self.now - timedelta(seconds=10)).isoformat(), fid),
                )
            return ParsedTransportResult(outcome="sent", message_id="tg_late_good_1")

        transport._handler = _slow_and_expire
        with patch.object(
            self.store,
            "record_late_delivery_evidence",
            return_value={"status": "rejected", "reason": "forced_rejection"},
        ):
            rep_rej = runner.deliver_followup(fid, ctx=self.bctx_tg, worker_id="w_late_1", now=self.now)
        self.assertEqual(rep_rej.status, "late_evidence_failed")
        self.assertEqual(rep_rej.reason, "forced_rejection")
        self.assertEqual(rep_rej.late_evidence_ids, ())
        res_row = self.store.get_owner_delivery_reservation(profile_id=self.profile_id, owner_user_id="owner_1")
        self.assertEqual(res_row["status"], "quarantined")

        # 5b: SQLite write failure during record_late_delivery_evidence -> late_evidence_failed without crashing!
        t2 = self.now + timedelta(hours=3)
        self.store.reclaim_expired_leases(now=t2)
        _, fid2 = self._seed(slot_key="m31.late.db_err", title="Late SQLite error item")

        def _slow2(req):
            with self.store._lock:
                self.store._conn.execute(
                    "UPDATE followups SET lease_until_utc = ? WHERE id = ?",
                    ((t2 - timedelta(seconds=10)).isoformat(), fid2),
                )
            return ParsedTransportResult(outcome="sent", message_id="tg_late_good_2")

        transport2 = _RecordingTransport(_slow2)
        runner2 = DeliveryRunner(
            self.store,
            self.ro,
            SendGate(self.store),
            NotificationRenderer(),
            self.recip_auth,
            transport=transport2,
            live_delivery_enabled=True,
        )
        with patch.object(self.store, "record_late_delivery_evidence", side_effect=sqlite3.OperationalError("disk full")):
            rep_db = runner2.deliver_followup(fid2, ctx=self.bctx_tg, worker_id="w_late_2", now=t2)
        self.assertEqual(rep_db.status, "late_evidence_failed")
        self.assertIn("OperationalError", rep_db.reason)

        # 5c: Recipient mismatch & conflicting late receipt & duplicate idempotency
        t3 = t2 + timedelta(hours=3)
        self.store.reclaim_expired_leases(now=t3)
        _, fid3 = self._seed(slot_key="m31.late.rec", title="Late recipient check")
        clm3 = self.store.claim_due_followup(fid3, ctx=self.bctx_tg, worker_id="w3", lease_seconds=5, now=t3)
        att3 = self.store.claim_delivery_attempt(
            fid3,
            ctx=self.bctx_tg,
            worker_id="w3",
            idempotency_key=compute_delivery_idempotency_key(fid3, self.store.get_followup(fid3, ctx=self.bctx_tg)["bound_fact_id"], 1, "win"),
            bound_fact_id=self.store.get_followup(fid3, ctx=self.bctx_tg)["bound_fact_id"],
            bound_revision=1,
            target_channel="telegram",
            target_recipient="telegram:555000111",
            lease_generation=clm3["lease_generation"],
            now=t3,
        )
        att_id3 = att3["attempt_id"]
        self.store.reclaim_expired_leases(now=t3 + timedelta(seconds=20))

        # Recipient mismatch rejected!
        bad_recip = self.store.record_late_delivery_evidence(
            att_id3,
            ctx=self.bctx_tg,
            worker_id="w3",
            lease_generation=clm3["lease_generation"],
            message_id="tg_m31_valid_1",
            target_recipient="telegram:999888777",
            now=t3 + timedelta(seconds=25),
        )
        self.assertEqual(bad_recip["reason"], "attempt_recipient_mismatch")

        # First valid late receipt succeeds
        ok_ev = self.store.record_late_delivery_evidence(
            att_id3,
            ctx=self.bctx_tg,
            worker_id="w3",
            lease_generation=clm3["lease_generation"],
            message_id="tg_m31_valid_1",
            target_recipient="telegram:555000111",
            now=t3 + timedelta(seconds=25),
        )
        self.assertEqual(ok_ev["status"], "recorded")

        # Exact duplicate returns already_recorded with valid evidence_id
        dup_ev = self.store.record_late_delivery_evidence(
            att_id3,
            ctx=self.bctx_tg,
            worker_id="w3",
            lease_generation=clm3["lease_generation"],
            message_id="tg_m31_valid_1",
            target_recipient="telegram:555000111",
            now=t3 + timedelta(seconds=26),
        )
        self.assertEqual(dup_ev["status"], "already_recorded")
        self.assertEqual(dup_ev["evidence_id"], ok_ev["evidence_id"])

        # Conflicting message_id on same attempt rejected!
        conf_ev = self.store.record_late_delivery_evidence(
            att_id3,
            ctx=self.bctx_tg,
            worker_id="w3",
            lease_generation=clm3["lease_generation"],
            message_id="tg_m31_different_999",
            target_recipient="telegram:555000111",
            now=t3 + timedelta(seconds=27),
        )
        self.assertEqual(conf_ev["reason"], "conflicting_late_receipt")

        # 5d: Transport errors carrying Telegram bot tokens or API keys are redacted BEFORE storage!
        tg_bot_tok = "123456789:AAHfakeTelegramBotTokenSecret12345678"
        api_key = "sk-proj-fakeSecretApiKeyValue1234567890"
        noisy_json = json.dumps({
            "error": f"POST https://api.telegram.org/bot{tg_bot_tok}/sendMessage failed; auth={api_key}",
            "delivery": "uncertain",
        })
        parsed_err = parse_hermes_send_result(1, noisy_json, "")
        self.assertEqual(parsed_err.outcome, "uncertain")
        self.assertNotIn(tg_bot_tok, parsed_err.detail)
        self.assertNotIn(api_key, parsed_err.detail)
        self.assertIn("[REDACTED_SECRET]", parsed_err.detail)

        t4 = t3 + timedelta(hours=3)
        _, fid4 = self._seed(slot_key="m31.late.redact", title="Secret error sanitize")
        tr_sec = _RecordingTransport(lambda _req: parsed_err)
        runner_sec = DeliveryRunner(
            self.store,
            self.ro,
            SendGate(self.store),
            NotificationRenderer(),
            self.recip_auth,
            transport=tr_sec,
            live_delivery_enabled=True,
        )
        runner_sec.deliver_followup(fid4, ctx=self.bctx_tg, worker_id="w_sec", now=t4)
        # Verify raw Bridge SQLite dump contains ZERO credentials
        with self.store._lock:
            raw_dump = json.dumps([
                [dict(r) for r in self.store._conn.execute("SELECT * FROM delivery_attempts").fetchall()],
                [dict(r) for r in self.store._conn.execute("SELECT * FROM followup_events").fetchall()],
                [dict(r) for r in self.store._conn.execute("SELECT * FROM delivery_receipt_evidence").fetchall()],
            ])
        self.assertNotIn(tg_bot_tok, raw_dump)
        self.assertNotIn(api_key, raw_dump)

    # -- 6. Schema v4 -> v5 migration & rollback ----------------------------

    def test_v4_to_v5_migration_preserves_rows_and_rolls_back_on_fault(self) -> None:
        v4_db = self.root / "legacy_v4.db"
        now_iso = self.now.isoformat()
        raw = sqlite3.connect(str(v4_db))
        try:
            raw.execute("PRAGMA journal_mode=WAL")
            raw.execute("PRAGMA foreign_keys=ON")
            raw.execute("BEGIN IMMEDIATE")
            _apply_migration_v1(raw, now_iso)
            _apply_migration_v2(raw, now_iso)
            _apply_migration_v3(raw, now_iso)
            _apply_migration_v4(raw, now_iso)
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
                    'fu_v4', 'fu:v4', ?, 'owner_1', 'user_private',
                    'desktop', NULL, 'telegram',
                    'fact_v4', 'fact_v4', 1, 'slot.v4',
                    ?, 'Legacy v4 item', 'waiting_external', '{}',
                    'Europe/Athens', ?, 'active', 1, 1, ?, ?
                )
                """,
                (self.profile_id, content_sha256("Legacy v4"), now_iso, now_iso, now_iso),
            )
            raw.execute("COMMIT")
        finally:
            raw.close()

        upgraded = BridgeStore(v4_db, astakos_client=self.ro)
        self.addCleanup(upgraded.close)
        self.assertEqual(upgraded.get_schema_version(), SCHEMA_VERSION)
        self.assertGreaterEqual(SCHEMA_VERSION, 5)
        self.assertEqual(upgraded.quick_check(), "ok")
        self.assertIsNotNone(upgraded.get_followup("fu_v4", ctx=self.bctx_tg))

        # Fault during v4 -> v5 rolls back cleanly to v4
        v4_fault_db = self.root / "fault_v4.db"
        raw2 = sqlite3.connect(str(v4_fault_db))
        try:
            raw2.execute("BEGIN IMMEDIATE")
            _apply_migration_v1(raw2, now_iso)
            _apply_migration_v2(raw2, now_iso)
            _apply_migration_v3(raw2, now_iso)
            _apply_migration_v4(raw2, now_iso)
            raw2.execute("COMMIT")
        finally:
            raw2.close()

        with self.assertRaises(RuntimeError):
            with patch("astakos_followup_bridge.bridge_store._apply_migration_v5", side_effect=RuntimeError("v5_boom")):
                BridgeStore(v4_fault_db, astakos_client=self.ro)

        chk = sqlite3.connect(str(v4_fault_db))
        try:
            ver = chk.execute("SELECT value FROM cursor_meta WHERE key = 'schema_version'").fetchone()[0]
            self.assertEqual(ver, "4")
        finally:
            chk.close()

    # -- 7. Post-claim dispatch barrier regressions -------------------------

    def test_post_claim_fact_forget_and_update_abort_cleanly_before_transport(self) -> None:
        # 7a: Exact audit reproduction — astakos.forget_fact() immediately after claim_delivery_attempt()
        f_fgt, fid_fgt = self._seed(slot_key="m31.post.forget", title="Forget after attempt claim")
        transport = _RecordingTransport()
        runner = DeliveryRunner(
            self.store,
            self.ro,
            SendGate(self.store),
            NotificationRenderer(),
            self.recip_auth,
            transport=transport,
            live_delivery_enabled=True,
            clock=lambda: self.now,
        )

        orig_claim = self.store.claim_delivery_attempt

        def _forget_after_claim(*args, **kwargs):
            res = orig_claim(*args, **kwargs)
            if res.get("status") == "claimed":
                self.astakos.forget_fact(f_fgt, ctx=self.actx, now=self.now + timedelta(seconds=1))
            return res

        with patch.object(self.store, "claim_delivery_attempt", side_effect=_forget_after_claim):
            rep_fgt = runner.deliver_followup(fid_fgt, ctx=self.bctx_tg, worker_id="w_post_fgt")

        self.assertEqual(rep_fgt.status, "aborted_pre_send")
        self.assertEqual(rep_fgt.reason, "fact_not_active:forgotten")
        self.assertEqual(rep_fgt.needs_reconciliation, (fid_fgt,))
        self.assertEqual(len(rep_fgt.attempt_ids), 1)
        self.assertEqual(len(transport.calls), 0)

        attempts_fgt = self.store.get_delivery_attempts(fid_fgt, ctx=self.bctx_tg)
        self.assertEqual(len(attempts_fgt), 1)
        self.assertEqual(attempts_fgt[0]["status"], "failed")
        self.assertIsNone(attempts_fgt[0]["message_id"])
        self.assertTrue(str(attempts_fgt[0]["error_code"]).startswith("pre_dispatch_aborted:"))

        fu_fgt = self.store.get_followup(fid_fgt, ctx=self.bctx_tg)
        self.assertIsNotNone(fu_fgt)
        self.assertEqual(fu_fgt["sends_count"], 0)
        self.assertIsNone(fu_fgt["last_sent_msg_id"])
        self.assertIsNone(fu_fgt["lease_owner"])
        self.assertIsNone(fu_fgt["lease_until_utc"])
        res_row = self.store.get_owner_delivery_reservation(profile_id=self.profile_id, owner_user_id="owner_1")
        self.assertIsNotNone(res_row)
        self.assertEqual(res_row["status"], "released")
        self.assertIsNone(self.store.get_last_send_ts(self.profile_id, "owner_1"))

        # 7b: astakos.update_fact() immediately after claim_delivery_attempt()
        f_upd, fid_upd = self._seed(
            slot_key="m31.post.update",
            title="Update after attempt claim",
            structured_value={"eta": "10:00"},
        )

        def _update_after_claim(*args, **kwargs):
            res = orig_claim(*args, **kwargs)
            if res.get("status") == "claimed":
                self.astakos.update_fact(
                    "Updated right after attempt claim",
                    ctx=self.actx,
                    replaces_id=f_upd,
                    slot_key="m31.post.update",
                    replace_structured_value=True,
                    structured_value={"eta": "14:00"},
                    now=self.now + timedelta(seconds=1),
                )
            return res

        with patch.object(self.store, "claim_delivery_attempt", side_effect=_update_after_claim):
            rep_upd = runner.deliver_followup(fid_upd, ctx=self.bctx_tg, worker_id="w_post_upd")

        self.assertEqual(rep_upd.status, "aborted_pre_send")
        self.assertEqual(rep_upd.reason, "fact_not_active:superseded")
        self.assertEqual(rep_upd.needs_reconciliation, (fid_upd,))
        self.assertEqual(len(rep_upd.attempt_ids), 1)
        self.assertEqual(len(transport.calls), 0)

        attempts_upd = self.store.get_delivery_attempts(fid_upd, ctx=self.bctx_tg)
        self.assertEqual(len(attempts_upd), 1)
        self.assertEqual(attempts_upd[0]["status"], "failed")
        self.assertIsNone(attempts_upd[0]["message_id"])

        fu_upd = self.store.get_followup(fid_upd, ctx=self.bctx_tg)
        self.assertEqual(fu_upd["sends_count"], 0)
        self.assertIsNone(fu_upd["lease_owner"])
        self.assertEqual(self.store.get_owner_delivery_reservation(profile_id=self.profile_id, owner_user_id="owner_1")["status"], "released")
        self.assertIsNone(self.store.get_last_send_ts(self.profile_id, "owner_1"))

    def test_post_claim_batch_item_mutation_aborts_entire_batch_cleanly(self) -> None:
        _, fid_a = self._seed(slot_key="m31.batch.a", title="Batch item A")
        f_b, fid_b = self._seed(slot_key="m31.batch.b", title="Batch item B")
        transport = _RecordingTransport()
        runner = DeliveryRunner(
            self.store,
            self.ro,
            SendGate(self.store),
            NotificationRenderer(),
            self.recip_auth,
            transport=transport,
            live_delivery_enabled=True,
            clock=lambda: self.now,
        )

        orig_claim = self.store.claim_delivery_attempt
        claims_seen = 0

        def _mutate_second_item_after_claim(*args, **kwargs):
            nonlocal claims_seen
            res = orig_claim(*args, **kwargs)
            if res.get("status") == "claimed":
                claims_seen += 1
                if claims_seen == 2:
                    self.astakos.forget_fact(f_b, ctx=self.actx, now=self.now + timedelta(seconds=1))
            return res

        with patch.object(self.store, "claim_delivery_attempt", side_effect=_mutate_second_item_after_claim):
            rep_batch = runner.deliver_batch(ctx=self.bctx_tg, worker_id="w_batch_mut")

        self.assertEqual(rep_batch.status, "aborted_pre_send")
        self.assertIn(f"{fid_b}:fact_not_active:forgotten", rep_batch.reason)
        self.assertIn(fid_b, rep_batch.needs_reconciliation)
        self.assertEqual(len(rep_batch.attempt_ids), 2)
        self.assertEqual(len(transport.calls), 0)

        for fid in (fid_a, fid_b):
            atts = self.store.get_delivery_attempts(fid, ctx=self.bctx_tg)
            self.assertEqual(len(atts), 1)
            self.assertEqual(atts[0]["status"], "failed")
            self.assertIsNone(atts[0]["message_id"])
            fu = self.store.get_followup(fid, ctx=self.bctx_tg)
            self.assertEqual(fu["sends_count"], 0)
            self.assertIsNone(fu["lease_owner"])
        self.assertEqual(self.store.get_owner_delivery_reservation(profile_id=self.profile_id, owner_user_id="owner_1")["status"], "released")
        self.assertIsNone(self.store.get_last_send_ts(self.profile_id, "owner_1"))

        # Once B is cleanly cancelled, A remains unharmed and delivers cleanly
        self.store.transition_status(fid_b, "cancelled", ctx=self.bctx_tg, actor="reconciler", reason="fact_forgotten", now=self.now)
        rep_ok = runner.deliver_batch(ctx=self.bctx_tg, worker_id="w_batch_ok")
        self.assertEqual(rep_ok.status, "sent")
        self.assertEqual(rep_ok.followup_ids, (fid_a,))
        self.assertEqual(len(transport.calls), 1)
        self.assertEqual(self.store.get_followup(fid_a, ctx=self.bctx_tg)["sends_count"], 1)

    def test_post_claim_lease_expiry_and_lifecycle_change_preserve_uncertain_protection(self) -> None:
        class _Clock:
            def __init__(self, t0: datetime) -> None:
                self.t = t0

            def __call__(self) -> datetime:
                return self.t

        clk = _Clock(self.now)
        transport = _RecordingTransport()
        runner = DeliveryRunner(
            self.store,
            self.ro,
            SendGate(self.store),
            NotificationRenderer(),
            self.recip_auth,
            transport=transport,
            live_delivery_enabled=True,
            clock=clk,
        )

        # 8a: Lease expires right after mark_owner_reservation_dispatched() (before transport)
        _, fid_exp = self._seed(slot_key="m31.post.exp", title="Post-claim lease expiry")
        orig_mark = self.store.mark_owner_reservation_dispatched

        def _expire_after_dispatch_mark(*args, **kwargs):
            res = orig_mark(*args, **kwargs)
            if res.get("status") == "dispatched":
                clk.t = clk.t + timedelta(seconds=150)  # lease_seconds=120 -> expired
            return res

        with patch.object(self.store, "mark_owner_reservation_dispatched", side_effect=_expire_after_dispatch_mark):
            rep_exp = runner.deliver_followup(fid_exp, ctx=self.bctx_tg, worker_id="w_post_exp", lease_seconds=120)

        self.assertEqual(rep_exp.status, "aborted_pre_send")
        self.assertEqual(rep_exp.reason, "lease_expired")
        self.assertEqual(len(transport.calls), 0)
        att_exp = self.store.get_delivery_attempts(fid_exp, ctx=self.bctx_tg)[0]
        self.assertEqual(att_exp["status"], "failed")
        self.assertIsNone(self.store.get_followup(fid_exp, ctx=self.bctx_tg)["lease_owner"])
        self.assertEqual(self.store.get_followup(fid_exp, ctx=self.bctx_tg)["sends_count"], 0)
        self.assertEqual(self.store.get_owner_delivery_reservation(profile_id=self.profile_id, owner_user_id="owner_1")["status"], "released")

        clk.t = clk.t + timedelta(minutes=5)
        self.store.transition_status(fid_exp, "cancelled", ctx=self.bctx_tg, actor="test", reason="cleanup", now=clk.t)

        # 8b: Terminal ('cancelled') and non-terminal ('needs_recheck') lifecycle transitions after claim
        orig_claim = self.store.claim_delivery_attempt
        for target_status, slot_sfx in (("cancelled", "cancel"), ("needs_recheck", "recheck")):
            _, fid_lc = self._seed(
                slot_key=f"m31.post.{slot_sfx}",
                title=f"Post-claim {target_status}",
                next_eval_at=clk.t - timedelta(minutes=1),
            )

            def _transition_after_claim(*args, _fid=fid_lc, _st=target_status, **kwargs):
                res = orig_claim(*args, **kwargs)
                if res.get("status") == "claimed":
                    self.store.transition_status(
                        _fid,
                        _st,
                        ctx=self.bctx_tg,
                        actor="external",
                        reason=f"mid_claim_{_st}",
                        now=clk.t,
                    )
                return res

            with patch.object(self.store, "claim_delivery_attempt", side_effect=_transition_after_claim):
                rep_lc = runner.deliver_followup(fid_lc, ctx=self.bctx_tg, worker_id=f"w_{slot_sfx}")

            self.assertEqual(rep_lc.status, "aborted_pre_send")
            self.assertEqual(rep_lc.reason, f"followup_not_active:{target_status}")
            self.assertEqual(len(transport.calls), 0)
            att_lc = self.store.get_delivery_attempts(fid_lc, ctx=self.bctx_tg)[0]
            self.assertEqual(att_lc["status"], "failed")
            fu_lc = self.store.get_followup(fid_lc, ctx=self.bctx_tg)
            self.assertEqual(fu_lc["status"], target_status)
            self.assertIsNone(fu_lc["lease_owner"])
            self.assertEqual(fu_lc["sends_count"], 0)
            self.assertEqual(self.store.get_owner_delivery_reservation(profile_id=self.profile_id, owner_user_id="owner_1")["status"], "released")

        # 8c: Concurrent reclaim_expired_leases() during dispatch wait preserves uncertain_sent quarantine!
        _, fid_unc = self._seed(
            slot_key="m31.post.unc_reclaim",
            title="Concurrent reclaim preserves uncertain",
            next_eval_at=clk.t - timedelta(minutes=1),
        )

        def _expire_and_reclaim(*args, **kwargs):
            res = orig_mark(*args, **kwargs)
            if res.get("status") == "dispatched":
                clk.t = clk.t + timedelta(seconds=150)
                self.store.reclaim_expired_leases(now=clk.t)
            return res

        with patch.object(self.store, "mark_owner_reservation_dispatched", side_effect=_expire_and_reclaim):
            rep_unc = runner.deliver_followup(fid_unc, ctx=self.bctx_tg, worker_id="w_unc", lease_seconds=120)

        self.assertEqual(rep_unc.status, "aborted_pre_send")
        self.assertEqual(rep_unc.reason, "followup_not_active:uncertain_sent")
        self.assertEqual(len(transport.calls), 0)
        att_unc = self.store.get_delivery_attempts(fid_unc, ctx=self.bctx_tg)[0]
        self.assertEqual(att_unc["status"], "uncertain")
        fu_unc = self.store.get_followup(fid_unc, ctx=self.bctx_tg)
        self.assertEqual(fu_unc["status"], "uncertain_sent")
        self.assertIsNone(fu_unc["lease_owner"])
        self.assertEqual(self.store.get_owner_delivery_reservation(profile_id=self.profile_id, owner_user_id="owner_1")["status"], "quarantined")

    def test_verifier_recognizes_own_claimed_attempt_and_blocks_foreign_worker_and_owner_tamper(self) -> None:
        fact_id, fid = self._seed(slot_key="m31.post.ver", title="Verifier attempt check")
        verifier = PreSendVerifier(self.store, self.ro, SendGate(self.store), self.recip_auth)

        claim = self.store.claim_due_followup(fid, ctx=self.bctx_tg, worker_id="w1", lease_seconds=120, now=self.now)
        self.assertEqual(claim["status"], "claimed")
        lgen = int(claim["lease_generation"])
        fu = self.store.get_followup(fid, ctx=self.bctx_tg)
        sv = int(fu["state_version"])
        idem = compute_delivery_idempotency_key(fid, fact_id, 1, str(fu["next_eval_at_utc"]))

        att = self.store.claim_delivery_attempt(
            fid,
            ctx=self.bctx_tg,
            worker_id="w1",
            idempotency_key=idem,
            bound_fact_id=fact_id,
            bound_revision=1,
            target_channel="telegram",
            target_recipient="telegram:555000111",
            lease_generation=lgen,
            now=self.now,
        )
        self.assertEqual(att["status"], "claimed")
        att_id = str(att["attempt_id"])

        # Pre-claim call (expected_attempt_id=None) rejects while attempt is in flight
        chk_no_att = verifier.verify(
            fid,
            ctx=self.bctx_tg,
            worker_id="w1",
            expected_lease_generation=lgen,
            expected_state_version=sv,
            now=self.now,
        )
        self.assertFalse(chk_no_att.ok)
        self.assertEqual(chk_no_att.reason, "delivery_attempt_in_flight")

        # Post-claim call for the owning worker's exact claimed attempt succeeds
        chk_own = verifier.verify(
            fid,
            ctx=self.bctx_tg,
            worker_id="w1",
            expected_lease_generation=lgen,
            expected_state_version=sv,
            expected_attempt_id=att_id,
            expected_idempotency_key=idem,
            expected_bound_fact_id=fact_id,
            expected_bound_revision=1,
            expected_target_channel="telegram",
            expected_target_recipient="telegram:555000111",
            now=self.now,
        )
        self.assertTrue(chk_own.ok, msg=f"Own claimed attempt should pass: {chk_own}")

        # Foreign worker or mismatched attempt/recipient is still rejected
        chk_foreign = verifier.verify(
            fid,
            ctx=self.bctx_tg,
            worker_id="w2",
            expected_lease_generation=lgen,
            expected_attempt_id=att_id,
            now=self.now,
        )
        self.assertFalse(chk_foreign.ok)
        self.assertEqual(chk_foreign.reason, "lease_not_held")

        chk_wrong_att = verifier.verify(
            fid,
            ctx=self.bctx_tg,
            worker_id="w1",
            expected_lease_generation=lgen,
            expected_attempt_id="wrong_attempt_id",
            now=self.now,
        )
        self.assertFalse(chk_wrong_att.ok)
        self.assertEqual(chk_wrong_att.reason, "claimed_attempt_mismatch")

        chk_wrong_recip = verifier.verify(
            fid,
            ctx=self.bctx_tg,
            worker_id="w1",
            expected_lease_generation=lgen,
            expected_attempt_id=att_id,
            expected_target_recipient="telegram:999999999",
            now=self.now,
        )
        self.assertFalse(chk_wrong_recip.ok)
        self.assertEqual(chk_wrong_recip.reason, "claimed_attempt_recipient_mismatch")

        # Clean up this manual attempt before testing owner-reservation tamper on deliver_followup
        ab = self.store.abort_pre_dispatch_attempt(
            att_id,
            ctx=self.bctx_tg,
            worker_id="w1",
            lease_generation=lgen,
            error_code="pre_dispatch_aborted:manual_test",
            now=self.now,
        )
        self.assertEqual(ab["status"], "aborted")

        # Owner reservation tampered after mark_owner_reservation_dispatched -> aborted pre-send, 0 sends
        transport = _RecordingTransport()
        runner = DeliveryRunner(
            self.store,
            self.ro,
            SendGate(self.store),
            NotificationRenderer(),
            self.recip_auth,
            transport=transport,
            live_delivery_enabled=True,
            clock=lambda: self.now,
        )
        orig_mark = self.store.mark_owner_reservation_dispatched

        def _tamper_owner_res(*args, **kwargs):
            res = orig_mark(*args, **kwargs)
            if res.get("status") == "dispatched":
                with self.store._lock:
                    self.store._conn.execute("BEGIN IMMEDIATE")
                    self.store._conn.execute(
                        "UPDATE owner_delivery_reservations SET status = 'quarantined' WHERE profile_id = ? AND owner_user_id = ?",
                        (self.profile_id, "owner_1"),
                    )
                    self.store._conn.execute("COMMIT")
            return res

        with patch.object(self.store, "mark_owner_reservation_dispatched", side_effect=_tamper_owner_res):
            rep_tamper = runner.deliver_followup(fid, ctx=self.bctx_tg, worker_id="w_tamper")

        self.assertEqual(rep_tamper.status, "aborted_pre_send")
        self.assertEqual(rep_tamper.reason, "invalid_owner_reservation_status:quarantined")
        self.assertEqual(len(transport.calls), 0)
        last_att = self.store.get_delivery_attempts(fid, ctx=self.bctx_tg)[-1]
        self.assertEqual(last_att["status"], "failed")
        self.assertIsNone(self.store.get_followup(fid, ctx=self.bctx_tg)["lease_owner"])


if __name__ == "__main__":
    unittest.main()
