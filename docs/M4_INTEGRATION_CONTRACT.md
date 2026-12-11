# Astakos Follow-up Bridge — M4 Integration Contract

This document defines the M4 plugin and cron integration contract built on top of the verified M1–M3.1 foundation (`BridgeStore` schema v5, `Reconciler`, `SendGate`, `NotificationRenderer.render_bounded()`, `PreSendVerifier`, `owner_delivery_reservations`, and `DeliveryRunner`).

**Status**: Design & interface contract ONLY. Do **not** register plugin hooks or install live cron jobs until M4 is approved.

---

## 1. Cron Monitor Entry Points (`bridge-wake.py` & `bridge-digest.py`)

### `bridge-wake.py` (Deterministic, Zero-LLM, Runs Every Few Minutes)
Hermes cron monitors stdout byte-equality (`SHA-256` hash of emitted bytes) and wakes the agent **only** when the output string changes. Therefore `bridge-wake.py` MUST emit canonical, stable, sorted, timestamp-free status lines:

| Condition | Exact Emitted Line | Wakes Agent? |
|---|---|---|
| Nothing eligible, nothing held, retry bucket empty | `quiet` | No |
| One or more follow-ups eligible & pre-send verified | `review ids <comma-separated sorted followup_ids>` | Only when sorted ID set changes |
| Follow-ups due, none eligible, held by gate | `held <reason>` (`night` \| `cooling` \| `muted` \| `dependency` \| `recheck` \| `restore_divergence` \| `uncertain`) | Only when hold reason changes |
| Retry bucket non-empty due to previous agent/execution failure | `retry ids <comma-separated sorted followup_ids>` | Only when sorted retry IDs change |
| Reconcile scan found unreviewed splits (`needs_rebind_review`) or restore holds | `needs-review <count>` | Only when count changes |
| Missing owner config (`owner-links.json` / `owner_id`) | `{"mode": "setup-needed"}` | Once until configured |

Requirements:
- `bridge-wake.py` MUST run `Reconciler.reconcile()` first (read-only against Astakos `?mode=ro`, CAS writes to Bridge SQLite) or inspect persisted state before evaluating `SendGate` + `PreSendVerifier(..., require_lease=False)`.
- `bridge-wake.py` MUST NEVER call LLMs, NEVER perform external sends, and MUST NEVER include volatile wall-clock timestamps in stdout so the cron monitor hash remains stable across idle ticks.

### `bridge-digest.py` (Agent Wake Context Payload)
Invoked only when `bridge-wake.py` wakes the Hermes agent. Outputs structured JSON for the model containing:
- `evaluated_at_utc`
- `language` (`"el"` default, configurable)
- `authorized_followups`: authorized due/held items with sanitized metadata (`id`, `title`, `trigger_kind`, `bound_fact_id`, `bound_revision`, `bound_slot_key`, `status`, `sends_count`, `max_sends`, `gate_decision`, `pre_send_status`, `retry_count`, `topic_overlap_hints`).
- `rendered_preview`: deterministic M3 `NotificationRenderer` output (`<= 6` lines, `<= 1200` chars) ready as safe baseline wording.
- `rebind_reviews` and `restore_divergences`: items requiring explicit user resolution (`resolve_rebind_review` / `resolve_restore_divergence`).
- `autonomous_snapshot`: read-only status (`ok` | `absent` | `read_error`), `last_send_ts`, `active_subjects` (so the M4 review turn avoids duplicate prompts).
- **Zero raw secrets** and zero unauthorized facts (`session`, foreign owner, mismatched channel).

---

## 2. Retry Bucket, Agent Execution Failure & Durable Recovery

- If the M4 Hermes agent wake fails (LLM provider timeout, crash, malformed JSON response, tool failure before delivery), M4 MUST NOT drop due follow-ups or lose wake state.
- M4 persists failed-review wake metadata durably in `cursor_meta` / `kv` (e.g., `wake_retry_bucket:<profile>:<owner>` JSON recording `{followup_ids, retry_count, next_retry_utc, last_error_code}`) with exponential backoff (`5m`, `15m`, `60m`, capped) while respecting `SendGate` quiet hours and cooldown.
- On Bridge restart:
  1. `BridgeStore.reclaim_expired_leases()` quarantines any expired `'claimed'` delivery attempts into `'uncertain'` / `'uncertain_sent'` (`lease_generation + 1`) AND quarantines expired `'dispatched'` `owner_delivery_reservations` (activating shared cooldown) while safely releasing expired `'reserved'` pre-dispatch locks — preventing duplicate resends after mid-send crashes.
  2. `has_pending_restore_divergence()` preserves `ASTAKOS_RESTORE_DETECTED` holds durably from `followup_events`.
  3. Any interrupted agent review turn remains in the durable retry bucket until handled cleanly or closed.

---

## 3. Review, Delivery Decision & Future Hermes Model Synthesis (M4)

- **LLM role in M4**:
  - The Hermes model may decide **whether** to send a follow-up (`send` vs `snooze` vs `skip` vs `mark_resolved` vs `suggest_close`), refine phrasing into natural conversational Greek while preserving entity names/IDs/factual uncertainty, and handle user replies.
  - Even when M4 LLM synthesis rewrites the message body, M3/M3.1's `DeliveryRunner` (including both pre-claim and post-claim `_verify_ready_for_dispatch()` barriers, `abort_pre_dispatch_attempt()`, `owner_delivery_reservations`, `PreSendVerifier`, `SendGate`, `RecipientAuthorizer`, secret scanner, line/char guard, and `hermes send --json` transport) remains the **mandatory execution barrier**: the LLM cannot bypass quiet hours, cooldown, muted categories, channel restrictions, `uncertain_sent`, or changed Astakos facts. Note that an unavoidable narrow race window still exists between the final post-claim SQLite read and the external transport RPC.

---

## 4. Coexistence Rollout Requirement with `hermes-autonomous v0.7.2`

Before enabling live Bridge delivery alongside active `hermes-autonomous` cron job (`1f112b00c858`):
1. M3's read-only `AutonomousCoexistenceReader` reduces cooldown collisions by reading `kv.last_send`, but **does not provide cross-DB mutual exclusion** if both Autonomous and Bridge decide to send in the exact same second.
2. **Mandatory M4 rollout sequence**:
   - **Stage A (Shadow / Observe)**: Bridge runs in mandatory `shadow_mode=True` (`run_shadow()`); Autonomous continues normal delivery (`last_send` respected by Bridge).
   - **Stage B (Cutover / Single Live Sender)**: Disable Autonomous live sending or protect both behind a shared OS/file/SQLite send mutex (`send.lock` / shared lockfile path configured in M4) BEFORE setting `live_delivery_enabled=True` on Bridge.
   - Until a shared external lock coordinates both senders, do not run both with simultaneous live Telegram delivery.
