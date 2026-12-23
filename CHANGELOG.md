# Changelog

All notable milestones for `astakos-followup-bridge` are documented here.

## [Unreleased]

- **Follow-up lifecycle reliability (`reconciler.py`, `companion.py`, `candidates.py`)** — Schema v6 unchanged, no new dependencies or LLM calls:
  - Persist `expired` (`EVENT_POLICY_EXPIRED`, `event_policy_boundary_passed`) in `Reconciler._reconcile_followup_once()` when `event_policy_expiry` passes — idempotently and even with zero new Memory mutations or exhausted send budgets (`sends_count == max_sends`, `deadline_utc = null`).
  - Add configurable `LifecycleCleanupPolicy` (`lifecycle_cleanup_enabled=True`, `temporary_inactivity_days=7`, `commitment_inactivity_days=30`, validated `0..365`, wired through `Companion.load`/`Companion.open`). Transitions stale unresolved `active`/`needs_recheck` items past `next_eval_at` to `expired` (`STALE_INACTIVITY_EXPIRED`) without inferring completion from elapsed time, while preserving `uncertain_sent`, `blocked`, `needs_rebind_review`, `proposed`, restore holds, active delivery leases, underlying Memory facts, and delivery receipts.
  - Allow verified explicit owner rechecks (`followup_v1.check_at`/`recheck_at`) after `expired` to create a fresh `max_sends=1` follow-up while preserving the expired predecessor, its events/receipts, exact-recipient receipt verification, and the lifetime send ceiling (`<= 10`). Owner-cancelled and completed items are never reopened.
  - Add an O(1) `terminal_drift` check in `CandidateProcessor.tick()` so Bridge-side expiry/cancel/completion transitions sweep into `candidate_cases` (`stale`/`suppressed`) even without new Memory mutations.
  - **Codex review hardening**:
    - Enforce the cumulative lifetime ceiling of `10` sends (`LIFETIME_MAX_SENDS`) atomically inside `BridgeStore.create_followup()` and `BridgeStore.rebind_followup()` across all generations matching `dedup_key` and `predecessor_followup_id` chains, including active rearming and successor creation.
    - Revalidate bound fact status, revision, and content/structured hashes inside `BridgeStore.transition_status()` (`verify_bound_fact_unchanged=True`) for all automatic expiry transitions, retrying reconciliation cleanly on concurrent Memory reschedules; allow verified post-expiry future schedule reschedules (with reciprocal lineage and exact recipient verification) to create a bounded `max_sends=1` successor.
    - Never apply inactivity cleanup before a valid future `deadline_utc`, `next_eval_at_utc`, or `event_policy_expiry` boundary (preserving legitimate long-term commitments).
    - Include `completed` follow-ups in `terminal_drift` sweeping without requiring Memory mutations.
  - **Rescheduling reliability & lifetime send-ceiling enforcement**:
    - Detect authorized event-date reschedules (`start_at`/`event.start_at`/`due_at`/`deadline`) independently of carried-forward unchanged stale `check_at`/`recheck_at` values (`_resolve_carried_forward_decision`, `confirmed_reschedule_anchor`, `is_owner_followup_reschedule`).
    - Defer active M5-managed follow-ups in `Reconciler._evaluate_and_rebind()` on confirmed reschedules, recover race-induced `REBOUND_UPDATE`/`REBOUND_MERGE` `needs_recheck` holds in `CandidateProcessor` (while strictly preserving manual/restore/uncertain/ambiguous holds), and sweep expired superseded single-parent lineages so both orderings around `verify_bound_fact_unchanged=True` converge cleanly.
    - Enforce `LIFETIME_MAX_SENDS = 10` (counting committed `sends_count` plus `'claimed'`/`'uncertain'` `delivery_attempts` across `dedup_key` and `predecessor_followup_id` parent/child chains) at `SendGate.evaluate_followup()`, `BridgeStore.claim_due_followup()`, `BridgeStore.claim_next_due()`, `BridgeStore.claim_delivery_attempt()`, and `BridgeStore.rebind_followup()`, covering legacy rows with excessive `max_sends` and concurrent claims without resending on upgrade.
  - **Root-cause lifecycle accounting & reschedule convergence**:
    - Introduce `LifetimeDeliveryAccount` and `BridgeStore._lifetime_delivery_account_tx()` as the single accounting contract across admission, lease acquisition, attempt claiming, post-claim verification (`authorized_attempt` exempting at most one exact verified `'claimed'` reservation), `create_followup()`, and `rebind_followup()`. Traverse all legacy `dedup_key` history on ancestors/descendants and fail closed (`lineage_complete=False`, `exhausted=True`) on missing predecessors, corrupt `condition_json`, or BFS cap truncation (64 nodes / 256 steps).
    - Make `resolve_uncertain_delivery()` idempotent (`already_resolved` on matching replay, `receipt_conflict` on mismatch) and atomically settle the corresponding `'uncertain'` `delivery_attempts` row to `'sent'` inside the same transaction that increments `sends_count`.
    - Resolve carried-forward `check_at`/`recheck_at` reschedules against verified pre-rebind schedule history (`_verified_prior_schedule_fact`) across `followup_fact_links`, and defer/hold stale-check anchor changes in `Reconciler._evaluate_and_rebind()` so both grant-aware and standalone orderings converge cleanly.
  - **Legacy `origin/main` receipt compatibility**: Add `_verified_legacy_settled_uncertain_attempts_tx()` to recognize legacy `'uncertain'` `delivery_attempts` rows already committed to `followups.sends_count` by `origin/main`'s `UNCERTAIN_RESOLVED_SENT` (strictly requiring matching `last_sent_msg_id`, `old_status='uncertain_sent'`, `new_status='completed'`, no prior `settled_attempt_id`, no existing `'sent'` attempt carrying that `message_id`, and exact `delivery_receipt_evidence` binding — or a unique matching `(bound_fact_id, bound_revision, target_channel)` attempt with `ts_utc >= created_at_utc` for legacy direct-`message_id` resolutions). Exclude verified legacy-settled rows in `_lifetime_delivery_account_tx()`, settle them idempotently on startup in `_init_schema()` (only when candidate rows exist), and settle them without incrementing `sends_count` during `resolve_uncertain_delivery()` `already_resolved` replay. Genuinely unresolved and ambiguous multi-`'uncertain'` rows remain reserved and fail closed.


## [0.1.0-rc.1] - 2026-12-18

- First release candidate, paired with Astakos Memory v0.2.0-rc.1.
- Pin cross-repository CI to the immutable merged Memory release commit.
- Retain the existing schema v6, manual installation layout, owner grants, delivery fences and recovery semantics.
- Independently audited together with Memory; production observation remains required before a stable release.
- No new dependencies, routine model calls, migrations or automatic live activation.

## [0.1.0.dev13] - 2026-12-16

- Confirmed owner appointments without preparation, including nested event starts and Greek/Greeklish statuses.
- Preserve preparation labels for supported legacy appointments and refresh generated labels on revision changes.
- Reconcile existing tracked shared/channel-scoped lineage, including held and future-valid cases, without duplicate enrollment or resetting delivery history.
- Document shared-owner configuration pairing and preserve existing grants and send budgets.
- No schema migration, additional routine inference, or automatic live activation.

## [0.1.0.dev12] - 2026-12-16

- Optional conversational questions and owner/agent/unknown responsibility boundary.
- Immutable ordered batch receipt evidence, paired Memory confirmation fences and verified explicit owner rechecks after successful delivery.
- Profile-configurable quiet hours and owner cooldown, including a zero interval without weakening delivery fencing.
- Verify same-turn explicit Memory scheduling through the bounded bridge_confirm_schedule enrollment check. Require remaining send allowance and no restore-divergence hold before reporting enrolled, distinguish exhausted send budgets (`max_sends_reached`), restore holds (`restore_divergence_hold`), and disabled unscoped tracking (`unscoped_facts_not_enabled`), and preserve Reconciler-before-CandidateProcessor rearming without changing grants or increasing send budgets outside verified rearming.
- Align paired agent-write authorization across verified linked Telegram and WhatsApp DMs (keeping live delivery, M5 enrollment, and `bridge_confirm_schedule` Telegram-only), and document upgrading Astakos Memory before Bridge.
- Rearm a verified new schedule once when a successful in-flight delivery finalizes after the reschedule; preserve the lifetime send ceiling and uncertain-delivery quarantine. Match native WhatsApp canonical DM routing and reject expired appointment enrollment at the delivery boundary.
- No schema migration or automatic live activation. Actual grouped approval and clean-host distribution remain verification gates.

## [0.1.0.dev11] - Verified notification details (2026-12-13)

- With explicit opt-in and renewed live consent, render bounded subjects and typed event times from authorized current owner-confirmed follow-up facts. Old or invalid titles retain the generic fallback.
- More natural Greek templates; preserve delivery membership, message budgets, revision fencing, grants, cooldowns and quiet hours.
- Keep enriched display details out of the existing review-provider payload. Require the generic preview to fit before selecting a batch, account for the prefix, and fall back safely when optional details cannot fit. Reuse M5 category normalization. No new inference call or backfill.
- Astakos Memory beta.9 adds contextual single-reminder replies; see [notification rendering](docs/NOTIFICATION-RENDERING.md). Manual installation remains required.

## [0.1.0.dev10] - Standing live delivery opt-in (2026-12-12)

- Preserve the one-DM pilot and shadow defaults. Add a separate disabled-by-default continuous_delivery_enabled ceiling and explicit /bridge live continuous consent from the verified linked Telegram DM. Ordinary /bridge live on remains a pilot unless already continuously authorized.
- Bind standing consent to the configured owner, recipient and policy. Rotate its dispatch nonce atomically against the reviewed generation at the final pre-RPC barrier rather than exhausting the standing authorization. Preserve the current grant and epoch checks, one-send automatic item limit, quiet hours, 90-minute Bridge cooldown, owner reservation, CAS, receipt and uncertain-delivery quarantine.
- /bridge live off revokes either mode. Operator ceilings block sends while disabled; explicitly revoke before re-enabling if consent should not resume.
- Add isolated multi-tick/restart, opt-in and foreign-owner, stale-checkpoint, kill-switch and uncertain-delivery tests. No schema migration, historical backfill, provider change or automatic production activation.

## [0.1.0.dev9] - Terminal lifecycle continuity (2026-12-12)

- Follow a bounded, reciprocal single-parent revision chain when multiple confirmed updates occur between candidate ticks. Episode-key aliases alone cannot authorize closure; ambiguous lineage still requires review.
- Atomically bind the latest confirmed terminal fact and close the existing managed follow-up without requiring an obsolete scheduling field. Preserve owner scope, policy epoch, restore holds, CAS, lease fences and uncertain-delivery quarantine.
- On upgrade, resume a bounded sweep of already tracked cases to recover a managed needs_recheck binding whose current terminal evidence has verified lineage. No historical discovery, policy changes, schema migration or live delivery activation.
- Add isolated multi-revision completion, cancellation, recovery, duplicate-alias and restore-hold regressions.

## [0.1.0.dev8] - Manual and automatic routing contract (2026-12-12)

- Reject manual creation by default while a valid automatic creation/enrollment grant and cron are active. A deliberately requested manual_override preserves the existing manually managed, unenrolled route; the flag does not change owner grants.
- Reject evaluation at or after a hard deadline on creation, owner schedule edits, and enrollment, preserving the existing explicit deadline-no-reply exception and terminal/unenroll paths.
- Clarify that expected arrival/reply is ETA, not a hard deadline. Manual create reports scheduled_review=false. Add isolated regression tests replaying the three time anchors, the auto grant, and the manual fallback.
- No schema migration, historical backfill, provider change, or live delivery activation. Matching Memory beta.8 guidance still needs a fresh live conversation test.

## [0.1.0.dev7] - Mixed follow-up anchors (2026-12-12)

- Accept precise recheck/ETA anchors alongside a date-only event without inventing an event time. Prefer an explicit recheck to ETA; ambiguous or out-of-window schedules remain proposals.
- Keep the policy-only event boundary, source validity, and pre-send gates intact. Reclassify tracked candidates under deterministic_v3 without historical backfill.
- Allow the isolated test suite to select a Memory checkout through ASTAKOS_MEMORY_REPO; verify compatibility with beta.7. No database migration or live delivery activation.

## [0.1.0.dev6] — M6 live delivery pilot (2026-12-12)

- Route fresh review SEND decisions through M3 reservations, final source and authorization checks, receipts, and uncertain-delivery quarantine.
- Default to shadow. The profile ceiling and linked Telegram owner's explicit activation permit one outbound DM attempt, consumed atomically before transport.
- Apply an independent Bridge cooldown and retain Autonomous overlap diagnostics. Prefix Bridge notifications with `Astakos ·`.

## [0.1.0.dev5] — Event-aware recheck hardening (2026-12-11)

- Reconcile managed M5 follow-up schedules, `needs_recheck` holds, and `expired` transitions atomically inside candidate transactions when source dates or validity change (preserving CAS, lease, and restore guards).
- Enforce a deterministic policy-only `event_policy_expiry` boundary in `SendGate` and `PreSendVerifier` for date-only `start_at` events without asserting a user deadline.
- Bound pre-cutoff quiet-hour searches by `automatic_event_recheck_cutoff` while preserving safe post-cutoff pre-event windows, safely resolve skipped local midnights, align classification with active `SendGatePolicy` quiet hours (revoking grants if quiet hours/timezone change), and upgrade tracked `deterministic_v1` proposals boundedly under `deterministic_v2`.

## [0.1.0.dev4] — Date-aware rechecks (2026-12-11)

- Cap automatic rechecks for date-only `followup_v1.start_at` at a configurable prior-day cutoff. Respect the event zone, validity, and quiet hours. Keep a proposal when there is no eligible pre-event window.
- Keep existing grants compatible with the default `20:00` policy and retain schema v6. The Astakos Memory beta.5 and beta.6 envelopes use the same contract.

## [0.1.0.dev3] — Milestone M5: Automatic Follow-up Intelligence (2026-12-11)

- **Version & Packaging (`0.1.0.dev3`)**: Bumped Python package (`pyproject.toml`, `astakos_followup_bridge/__init__.py`) and Hermes self-contained plugin manifest (`plugin.yaml`) to `0.1.0.dev3`, with `tzdata>=2024.1; sys_platform == 'win32'` declared for Windows timezones and fenced profile-local package loading (`M4.1`).
- **Schema v6 & Durable Processing (`bridge_store.py`, `candidates.py`)**: Atomic `v5 -> v6` migration adding `candidate_cases` and `candidate_fact_links`, explicit owner opt-in epoch & consent tracking, incremental `curator_log` cursor/anchor/mutation-sequence checkpoints, lineage-aware deduplication, cancellation/dismissal tombstones, and `FORGET`/purge/restore handling.
- **Zero-LLM Classification & Explicit Opt-In (`candidate_rules.py`, `hermes_plugin.py`, `hermes_cron.py`)**: Deterministic Greek/Greeklish/English candidate recognition inside `bridge-tick.py` (0 additional LLM classification calls), one-time owner activation via `/bridge auto enable detect|create|enroll` in the linked Telegram DM, `/bridge auto proposals|dismiss|off`, shadow review integration (`shadow_mode: true`, `live_delivery_enabled: false`), and Autonomous parallel coexistence diagnostics (`AutonomousCoexistenceReader` + overlap/counterfactual metrics; temporary inter-system duplicates accepted during comparative evaluation while Bridge internal delivery safety guarantees remain mandatory).
- **Astakos Memory `v0.2.0-beta.5` Compatibility & Benchmark Caveat (`docs/M5_BENCHMARK.md`, `tests/test_m5_benchmark.py`)**: Verified against Astakos Memory `v0.2.0-beta.5` (`followup_v1` support inside the existing curator invocation). On the 51-case synthetic corpus (`29` pending), baseline curator fixtures yield `23/29` recognized (`19` enrolled, `4` proposed, `6` missed `b16`–`b21`, `0` false positives), while mocked `beta.5` `followup_v1` replay covers `29/29` (`0` false positives) — measuring deterministic schema/adapter compatibility on synthetic fixtures, not live LLM recall.

## Milestone M4 — Hermes companion preview

- Added owner-bound plugin tools and `/bridge` commands, including explicit scheduled enrollment and manual rebind, restore and uncertain close.
- Added a paused Hermes script-only job definition, deterministic wake signal, local digest and host-model shadow review with fenced generations and capped backoff.
- Added profile-specific configuration and storage without a schema migration. Actual sends remain disabled by the M4 companion.
- Added isolated Hermes compatibility tests and shadow installation and rollback instructions.
- PR #1 P1: reload owner-link authorization before inference accounting and immediately before model handoff, retaining post-inference validation. Revocation fails closed; the external inference boundary is not atomic with the local policy file.

## Milestone M3 & M3.1 — Send Gate, Delivery Hardening & Post-Claim Dispatch Barrier
- **Schema v5 (`bridge_store.py`)**:
  - Added `owner_delivery_reservations` (`acquire_owner_delivery_reservation()`, `mark_owner_reservation_dispatched()`, `finish_owner_delivery_reservation()`) providing atomic per-profile/owner mutex, shared cross-channel cooldown enforcement inside `BEGIN IMMEDIATE`, crash-recovery quarantine on expired `'dispatched'` reservations, and fencing against stale workers.
  - Added `delivery_attempts.target_recipient` binding and strict late-evidence validation (`attempt_recipient_mismatch`, `conflicting_late_receipt`, strict `message_id` format validation).
  - Added `get_claimed_delivery_attempts()` and `abort_pre_dispatch_attempt()` (`SEND_ABORTED_PRE_DISPATCH`) so proven pre-transport dispatch aborts close claimed attempts as `'failed'` and release leases without incrementing `sends_count`, setting false cooldowns, or weakening `uncertain_sent` quarantine.
  - Updated `reclaim_expired_leases()` to reclaim/quarantine expired `owner_delivery_reservations`.
- **Schema v4 (`bridge_store.py`)**: added immutable append-only `delivery_receipt_evidence` table with `BEFORE UPDATE` / `BEFORE DELETE` triggers, `record_late_delivery_evidence()`, `resolve_uncertain_delivery()`, `has_uncertain_delivery_attempt()`, durable Bridge cooldown (`kv.last_send:*`) and category mute helpers (`kv.muted_categories:*`), and atomic `v3 -> v4 -> v5` migrations.
- **Deterministic Send Gate (`gate.py`)**:
  - `SendGatePolicy` & `SendGate`: `Europe/Athens` DST-aware quiet hours (`23:00–08:00`, stdlib EU fallback when Windows lacks `tzdata`), `90m` cooldown, category muting, dependency/restore/uncertain holds, `max_sends`, and isolated `max_batch_size=3` grouping.
  - `AutonomousCoexistenceReader`: strictly read-only (`?mode=ro`) inspector for `hermes-autonomous` `kv.last_send` and active subjects with `degrade_local` / `fail_closed` failure policies.
- **Bounded Notification Renderer (`renderer.py`)**: removed silent `lines[:eff_max_lines]` truncation, added `render_bounded()` matching exact included `followup_ids` without leaving orphaned attempts, default natural toned Greek (`el`) / configurable English (`en`), secret screening, and non-assertive wording.
- **Strict Transport & Final Pre-Send Barrier (`delivery.py`, `secrets.py`, `__init__.py`)**:
  - Added `validate_transport_message_id()` rejecting booleans, dicts, lists, zero/negative ints, whitespace, sentinels, and malformed IDs; hardened `parse_hermes_send_result()` so contradictory/landed/partial or ambiguous exit codes (`124`, `126`, `127`, `retryable` without `delivery='none'`) resolve to `uncertain`.
  - Added evolving `clock` support, pre-claim verification, and post-claim final dispatch verification (`_verify_ready_for_dispatch()` in both `deliver_followup()` and `deliver_batch()`) re-checking live Astakos state, authorization, revision, fingerprints, dependencies, recipient, leases, own claimed attempts, `owner_delivery_reservations`, and payload integrity immediately prior to `transport.send()`. Documented the unavoidable narrow race window between the last live DB read and the external RPC.
  - Hardened `_finalize_or_record_late()` to return explicit `late_evidence_failed` when `record_late_delivery_evidence()` fails or is rejected, never faking `late_evidence_recorded` or retrying sends.
  - Added Telegram bot token detection/redaction in `secrets.py` and scrubbed transport errors/details before persistence.
- **M4 Preparation**: added `docs/M4_INTEGRATION_CONTRACT.md`.

## `c144948` — Milestone M2 & M2.1 (Reconciler & Reconciliation Hardening)

### M2.1 Hardening
- **Schema v3 (`bridge_store.py`)**: added `bound_valid_from_utc`, `bound_structured_sha256`, `bound_entity`, `bound_attribute`, and CAS `state_version` with atomic `v2 -> v3` migration.
- **Structured bindings & deterministic rescheduling (`structured_rules.py`, `reconciler.py`)**:
  - Typed dotted-path extraction (`datetime`, `date`, `number`, `status`) with strict validation and zero free-text parsing.
  - Atomic rescheduling (`next_eval_at_utc`, `deadline_utc`), numeric threshold matching, and structured status completion/cancellation (`pending -> delivered`).
  - Manual rebind (`resolve_rebind_review()`) now re-runs the original structured binding rule, recomputes `next_eval_at_utc`/`deadline_utc` atomically on the same follow-up ID, and falls back to `needs_recheck` if the bound structured field is missing/malformed.
- **Lifecycle activation guard (`reconciler.py`)**:
  - Automatic structured reconciliation never activates `proposed`, `needs_recheck`, `needs_rebind_review`, or `blocked` follow-ups to `active` (`proposed` updates its binding/schedule while staying `proposed`). Terminal states and `uncertain_sent` remain strictly protected.
- **Persistent backup restore protection & CAS (`bridge_store.py`, `reconciler.py`)**:
  - Added durable `has_pending_restore_divergence()` tracking via `ASTAKOS_RESTORE_DETECTED` events so restore divergence survives multiple reconcile cycles and Bridge restarts without false `FACT_MISSING_OR_REVOKED` cancellation, revision downgrade, or auto-send.
  - Enforced unconditional revision-regression guard (`snap.revision < bound_revision`), distinction from transient `AstakosReadOnlyError` and genuine explicit `FORGET`, CAS-protected `checkpoint_reconcile_cursors(expected_cursor=..., expected_seq=...)`, and explicit `resolve_restore_divergence()`.
- **Structured drift & semantic continuity (`authz_bridge.py`, `reconciler.py`)**:
  - `AstakosReadOnlyClient` computes canonical `structured_sha256` without storing full Astakos memory content in `bridge.db`.
  - Semantic continuity guard routes `entity`/`attribute`/`slot_key` drift, `MERGE` missing bound fields, and ambiguous `SPLIT_UPDATE` survivors to `needs_rebind_review`.
  - Intermediate lineage facts are re-verified inside `rebind_followup()`, and `resolve_rebind_review()` enforces live descendant membership.
- **CAS concurrency, pagination & temporal/dependency checks (`bridge_store.py`, `reconciler.py`)**:
  - Added `state_version` CAS checks, target revision/hash checks, active-lease / claimed-attempt deferral, and keyset pagination (`list_open_followups_page`) removing the 500-followup ceiling.
  - Independent `valid_from` (future-valid -> `blocked` -> `active`), `valid_until`, and `deadline_utc` evaluation, dependency cycle detection, and explicit `condition.dependency` structured evaluation.

### M2 Initial Reconciler
- Added deterministic `Reconciler`, `ReconcileAction`, `ReconcileReport`, and `BridgeStore.rebind_followup()`.
- Channel-scoped `curator_log` cursors, transitive `UPDATE`, `MERGE`, `SPLIT_UPDATE`, `FORGET`, `ARCHIVE`, purge, `blocked` unblocking, and `uncertain_sent` / terminal protections.

## `5c07612` — Milestone M1.1 (Security, Fencing & Crash Recovery Hardening)
- Verified channel binding & fail-closed `OwnerLinkPolicy`.
- Schema v2: `lease_generation` fencing token & mandatory `delivery_attempts.worker_id` ownership.
- Crash-recovery quarantine of expired-lease orphaned `'claimed'` attempts to `uncertain_sent`.
- Astakos DB enforced as single source of truth on `create_followup()`.
- Thread-safe `AstakosReadOnlyClient` locking.

## `d249159` — Milestone M1 (Foundation)
- SQLite WAL `BridgeStore`, atomic migrations, Windows-safe leases, deduplication, immutable `followup_events`, secret screening, and read-only Astakos contract.
