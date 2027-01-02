# Changelog

All notable milestones for `astakos-followup-bridge` are documented here.

## [Unreleased]

## [0.1.0-rc.13] - 2027-01-02

- Publish the machine-readable, versioned capability contract `astakos_capabilities.json` (`contract_version: 1`, `schema: {bridge_db: 6, memory_db: 3}`, `verified_dedup_safety: v1`, `authoritative_policy_status: v1`) alongside `plugin.yaml` and `__init__.py` in both repo root and `integration/hermes/astakos-followup-bridge/`, plus validation helpers in `astakos_followup_bridge/capabilities.py` ([PR #47](https://github.com/alexneverland/astakos-followup-bridge/pull/47)).
- Enforce 3-file parity (`plugin.yaml`, `__init__.py`, `astakos_capabilities.json`) in CI so future compatible Bridge releases work with existing Memory and Explorer installs without release-version allowlist edits.
- Add `MANIFEST.in` so the official source distribution (`astakos_followup_bridge-0.1.0rc13.tar.gz`) includes `plugin.yaml`, `__init__.py`, `astakos_capabilities.json`, `integration/hermes/astakos-followup-bridge/{plugin.yaml,__init__.py,astakos_capabilities.json}`, `integration/hermes/scripts/bridge-*.py`, `integration/hermes/config.example.yaml`, and `astakos_followup_bridge/capabilities.py` (note: the Python wheel alone contains `capabilities.py` but not `plugin.yaml` or `astakos_capabilities.json`).
- Pair with Astakos Memory `v0.2.0-rc.25` (CI pinned to immutable release commit `c9502657f1ca367c8bbf398279baf997a8e54363`; `v0.2.0-rc.18` compatibility retained in CI) and Astakos Memory Explorer `v1.0.0-rc.7` (Schema v6, 6 tools, zero extra LLM calls).

## [0.1.0-rc.12] - 2027-01-01

- Add bounded, deterministic consent-renewal grant reconciliation in `candidates.py` and `bridge_store.py` so eligible active M5 follow-ups are no longer silently orphaned after legitimate owner policy-epoch renewals ([PR #45](https://github.com/alexneverland/astakos-followup-bridge/pull/45)), preserving follow-up identity, schedule, deadlines, lifetime send budgets, suppression, authorization boundaries, and `uncertain_sent` quarantine without requiring a new Memory revision or an LLM call.
- Pair with Astakos Memory `v0.2.0-rc.24` (`v0.2.0-rc.18` compatibility retained in CI) and Astakos Memory Explorer `v1.0.0-rc.6` (Schema v6, 6 tools, zero extra LLM calls).
- Document the safe deployment sequence for already-confirmed commitments whose grant binding is reconciled (pause Bridge cron, upgrade, resolve confirmed facts via separate owner-approved Memory update, then resume Bridge cron so the first tick closes as `confirmed_completion` with zero overdue notification).
- Future improvement documented (not implemented yet): explicit capability-based compatibility negotiation between Memory, Bridge, and Explorer so compatible Bridge releases do not repeatedly require hardcoded version allowlist updates.

## [0.1.0-rc.11] - 2026-12-31

- Add opt-in deterministic adaptive scheduling for `outcome_checkin` follow-ups using validated `followup_v1.checkin_delay_hours` (`1..48` hours) after event end or observation, with automatic fallback to configured `automatic_recheck_hours.outcome_checkin`.
- Gate adaptive delays behind `automatic_adaptive_outcome_checkin: false` by default on `Companion` (leaving `AutomaticPolicy` repr and existing `m5_policy`/`m6_live` consent fingerprints byte-identical when disabled; enabling appends `"adaptive-outcome-checkin-v1"` and requires fresh explicit owner consent).
- Preserve quiet hours, DST handling, cooldown, validity expiry, suppression, non-revival of closed/suppressed items, lifetime send budgets, Schema v6, 6 tools, dependencies, and zero extra LLM calls.
- Pair with Astakos Memory `v0.2.0-rc.22` (`a04cc0d2f8c339bdea7d5180c540c75091d1f396`; `v0.2.0-rc.18` compatibility retained in CI) and remain compatible with Explorer `v1.0.0-rc.4`.
- Bridge PR #43 passed GitHub CI (10/10) and Codex code review (0 findings). Paired Hermes runtime verification passed 332 tests (and 41/41 Explorer compatibility tests).

## [0.1.0-rc.10] - 2026-12-31

- Enforce explicit Memory source suppression when creating follow-ups and before delivery, including existing manual bindings.
- Preserve the Bridge schema, consent fingerprint, delivery history, counts and uncertain-delivery quarantine.
- Pair with Memory v0.2.0-rc.21 and Explorer v1.0.0-rc.4. Keep a suppression-capable Bridge when the [rollback gate](docs/INSTALLATION.md#lifecycle-suppression-and-legacy-rollback) blocks a downgrade.
- [Bridge PR #41](https://github.com/alexneverland/astakos-followup-bridge/pull/41) passed GitHub CI and Codex review. The paired Hermes run passed 327 tests.

## [0.1.0-rc.9] - 2026-12-30

Follow-up Lifecycle Management compatibility, stale proposal expiry, opt-in post-event check-ins, and duplicate-lineage delivery safety (PR #38, merged at `b05dde8`), paired with Astakos Memory `v0.2.0-rc.19` (`46ca50ab5bc2b754c7a8ac47f079fb3c9a24a195`; `v0.2.0-rc.18` compatibility verified in CI) and Astakos Memory Explorer `v1.0.0-rc.3`. Schema v6, 6 tools, dependencies, and LLM invocation budget unchanged.

- **Stale proposed expiry & clock-driven reclassification (`candidate_rules.py`, `candidates.py`)**:
  - Date-only anchors whose calendar day has already passed now classify as `stale/time_passed` instead of staying stuck in `proposed/clarify_time`.
  - Adds bounded hourly `_sweep_proposed_staleness()` inside `CandidateProcessor.tick()` independent of Memory `mutation_seq` (0 LLM calls).
  - Adds `allow_clock_reclassify=True` on `_consider()` so current-classifier `proposed` proposals at the same revision reclassify to `outcome_checkin` when `automatic_post_event_outcome_checkin` is enabled, while preserving policy-epoch and suppression fences.
- **Opt-in post-event `outcome_checkin` (`companion.py`, `candidate_rules.py`)**:
  - Adds `automatic_post_event_outcome_checkin: bool = False` on `Companion` (NOT `AutomaticPolicy`), keeping `repr(self.automatic)` and existing `m5_policy`/`m6_live` consent fingerprints byte-identical when `False`. Enabling appends `"post-event-outcome-checkin-v1"` and requires fresh explicit owner consent.
- **Duplicate-lineage suppression, uncertain-delivery quarantine & shared send budget (`candidate_rules.py`, `candidates.py`)**:
  - Adds `ARCHIVE_UNCONFIRMED` and `DEDUP_SUPERSEDE` to `CHANGE_ACTIONS`; preserves `notification_suppressed` and `dedup_lineage_episode_keys` in `project_structure()` (returning `resolved/owner_suppressed` when suppressed).
  - Checks `owner_cancelled`/`owner_dismissed`/`owner_suppressed`, `uncertain_sent`, and `delivery_attempts.status IN ('claimed','uncertain')` plus shared `sends_count` across `dedup_lineage_episode_keys` (including cross-category pairs), explicitly skipping self so a winner never self-suppresses.
  - Enforces lineage fences uniformly across closed/recreate, open (expiring managed non-`uncertain_sent`/`needs_rebind_review` follow-ups with `respect_active_lease=True` and returning early on rejection to retry next tick), and unbound branches.
- **CI & Verification (Hermes Python `3.14.9`)**:
  - Pinned `paired-memory-tests` to immutable Astakos Memory `v0.2.0-rc.19` commit `46ca50ab5bc2b754c7a8ac47f079fb3c9a24a195` with `ASTAKOS_REQUIRE_LIFECYCLE_TESTS=1` so all 5 lifecycle integration tests execute without skips.
  - Retained `paired-memory-rc18-compat` matrix job pinned to immutable `v0.2.0-rc.18` (`2826b8704f78a6b928587e15ddffa770785c443d`).
  - Full paired Bridge suite (`ASTAKOS_REQUIRE_LIFECYCLE_TESTS=1`): `326/326` passed (`0` skipped).
  - Entrypoint parity (`plugin.yaml` & `__init__.py`) OK; `tools.plugin_guard.scan_plugin`: `verdict=safe` (`1` pre-existing baseline finding in package source, `0` new).
  - GitHub CI `10/10` green on PR #38 (`1c9ff85`); all 3 Codex review threads resolved.

## [0.1.0-rc.8] - 2026-12-29

Phase 3 real-world follow-up reliability hardening (PR #36), paired with Astakos Memory `v0.2.0-rc.15` (`796d2fa007555f287bd2ac8db07d68848441669f`) and Astakos Memory Explorer `v1.0.0-rc.3`. Schema v6, 6 tools, dependencies, and LLM invocation budget unchanged.

- **Standalone zero-LLM `outcome_checkin` delivery path (`review.py`, `docs/M5_ARCHITECTURE.md`, `docs/INSTALLATION.md`)**:
  - When no regular Bridge item is eligible, due `outcome_checkin` items proceed through a deterministic zero-LLM standalone path (`batch.deterministic = true`, rejecting any mixed/regular item fail-closed) instead of silently expiring.
  - Enforces the exact same `SendGate` (quiet hours, cooldown, `max_batch_size`, 48-hour `event_policy_expiry` window, `max_sends=1`, `LIFETIME_MAX_SENDS`), private recipient scope, M6 live-delivery consent/grant rotation, M3 reservations, 10-point `PreSendVerifier`, and `uncertain_sent` quarantine fences with zero extra LLM calls.
  - Required config: `automatic_detection: true`, `automatic_creation: true`, `automatic_enrollment: true`, active M5 `/bridge auto enable enroll` grant (plus `automatic_include_unscoped: true` when Memory enables `shared_owner_channels: true`), `automatic_recheck_hours.outcome_checkin` (`1..720`), `show_notification_details: true`, `show_notification_questions: true`, and (for live delivery) `live_delivery_enabled: true` plus an explicit linked-Telegram M6 live consent grant.
- **Natural reply reconciliation & post-start phrasing (`candidate_rules.py`, `candidates.py`, `renderer.py`, `reconciler.py`)**:
  - Reconciles underway (`acknowledged=True`) replies without falsely closing ongoing commitments.
  - Restricts `appointment_upcoming` phrasing to pre-start checks so explicit post-start commitment checks use check-in phrasing.
- **Cross-epoch stale episode re-evaluation & safety guards (`candidates.py`, `reconciler.py`)**:
  - Re-evaluates stale expired episodes on materially new owner evidence across policy epochs while preserving lifetime send ceilings and avoiding duplicate enrollment.
  - Clears `bridge_m4_review` on cross-epoch migration when grant level downgrades (`enroll -> create`).
  - Propagates `fu_ctx.candidate_grant` across orphan-attempt quarantine call sites so cross-epoch expired `claimed` attempts quarantine cleanly without stalling the candidate cursor.
  - Added regression coverage in `tests/test_phase3_followup_reliability.py`.
- **Verification (Hermes Python `3.14.9`)**:
  - Full paired Bridge suite (`BRIDGE_TEST_HERMES=1`, `ASTAKOS_REQUIRE_PAIRED_MEMORY=1`): `311/311` passed (`0` skips).
  - `tools.plugin_guard.scan_plugin`: `verdict=safe` (`1` pre-existing baseline finding, `0` new).
  - GitHub CI: `8/8` green on PR #36 (`aa91853`); Codex review clean (`👍`).
  - Pinned `PAIRED_MEMORY_SHA` to immutable Astakos Memory `v0.2.0-rc.15` commit `796d2fa007555f287bd2ac8db07d68848441669f`.

## [0.1.0-rc.7] - 2026-12-27

Portable IANA timezone scheduling and locale-aware notifications, paired with Astakos Memory `v0.2.0-rc.11` and Explorer `v1.0.0-rc.2`. Schema v6, tool contracts, dependencies and LLM invocation budget unchanged.

- Use the configured Bridge IANA timezone for provisioning, offset-free manual scheduling, and quiet hours; require an explicit offset for skipped or repeated local DST times (PR #34).
- Accept locale tags with deterministic English template fallback, allow configurable unambiguous or local numeric notification date formats, and preserve owner-authored natural questions (PR #34).

## [0.1.0-rc.6] - 2026-12-27

Paired with Astakos Memory `v0.2.0-rc.10` and Explorer `v1.0.0-rc.2`. Schema v6, tool contracts, dependencies and LLM invocation budget unchanged.

- Natural outcome check-ins use confirmed private facts and existing owner grants, configured delay, quiet hours, bounded delivery and revision/closure checks (PR #32).
- Natural check-ins are independent of Hermes Autonomous, with no new config or scheduler inspection; separate proactive plugins may send on the same topic. Regular Bridge follow-up policy remains unchanged.
- Optional roadmap items deferred; no additional scheduler or delivery mechanism.

## [0.1.0-rc.5] - 2026-12-27

Paired with Astakos Memory `v0.2.0-rc.9` and Explorer `v1.0.0-rc.2`. Schema v6 and six tools unchanged, no new dependencies or LLM calls.

- Reconcile revoked facts, affected dependencies and rapid revoke/restore chronology without cancelling unrelated episode aliases or newer restored follow-ups.
- Recognize verified owner feedback for enrollment and outdated-item invalidation.
- Fence delayed outage-recovery replay against rearming reminders already sent after the original observation.
- Pin paired CI to the final Memory rc.9 release commit; upgrade Memory first.

## [0.1.0-rc.4] - 2026-12-24

Paired with Astakos Memory `v0.2.0-rc.6` (`4b3ac46414801c45bcae56c1b9687b8302044b4a`) and Astakos Memory Explorer `v1.0.0-rc.2`. Schema v6 unchanged, 6 tools unchanged, zero new dependencies or LLM calls.

- **Separate event delivery cutoff from lifecycle expiry (`deterministic_v4`)**: Across `candidate_rules.py`, `gate.py`, `delivery.py`, `candidates.py`, `review.py`, and `hermes_plugin.py`, split `event_delivery_expiry` (pre-event reminder delivery cutoff) from `event_policy_expiry` (end of event day / multi-day `end_at` lifecycle expiry) so delivered `1/1` date-only and ongoing timed multi-day items stay `active` awaiting outcome until the event ends instead of expiring at midnight on start day.
- **Multi-day `end_at` / `event.end_at`, DST, same-day rechecks, and upgrade safety**: Support multi-day event boundaries with Europe/Athens DST/skipped-midnight handling, allow explicit same-day owner rechecks on date-only tasks, preserve resolved boundaries on ongoing delivered `no_pre_event_window` revisions, include both `event_policy_recheck` and `explicit` schedules in `_reclassify_upgraded()`, and return `("proposed", "clarify_time")` on invalid or overflow calendar `end_at` dates without stalling the candidate cursor.
- **Verification**: 278/278 local Bridge tests (`BRIDGE_TEST_HERMES=1`, 0 skips), 401/401 paired Memory tests (0 skips), 8/8 GitHub CI matrix & Codex Review clean on PR #28 (`6404c6d`).

## [0.1.0-rc.3] - 2026-12-23

Paired with Astakos Memory `v0.2.0-rc.5` (`442dfa7bc992cef086706d892502f81dd53869af`) and Astakos Memory Explorer `v1.0.0-rc.2`. Schema v6 unchanged, 6 tools unchanged, zero new dependencies or LLM calls.

- Expose the six existing Bridge tools to a verified, explicitly linked Desktop/local owner in the same profile (including `"cli"` in `default_platforms` so Hermes `Platform.LOCAL` Desktop/Mobile surfaces enable them). Accept the host's attested non-internal `MessageEvent.message_id` when `HERMES_SESSION_MESSAGE_ID` is empty on local DM turns, paired with Astakos Memory `v0.2.0-rc.5`. Shared follow-ups may be viewed, created, updated, completed or cancelled under the paired Memory turn policy; the delivery recipient remains unchanged and channel-restricted facts remain protected.
- Keep `/bridge` admin slash commands, live consent and automatic-policy grants strictly restricted to the configured Telegram channel. Allow Desktop to check a shared explicit same-turn schedule receipt with the existing Telegram enrollment grant.
- **Verification**: 266/266 integrated Bridge tests (Hermes `2026.8478.2506.0` + paired Memory `v0.2.0-rc.5`, 0 skips), 396/396 Memory tests (0 skips), 35/35 Explorer tests (0 skips), and 8/8 GitHub CI checks + Codex Review clean on PR #26 (`ba185ef`).

## [0.1.0-rc.2] - 2026-12-23

Paired with Astakos Memory `v0.2.0-rc.4` (`9cdec5571318fb4c29b56128d414129d36699977`) and Astakos Memory Explorer `v1.0.0-rc.2`. Schema v6 unchanged, no new dependencies or LLM calls.

- **Follow-up lifecycle reliability (`reconciler.py`, `bridge_store.py`, `candidates.py`, `companion.py`)**:
  - Persist `expired` (`EVENT_POLICY_EXPIRED`, `STALE_INACTIVITY_EXPIRED`) idempotently without requiring Memory mutations, while preserving `uncertain_sent`, `blocked`, `needs_rebind_review`, `proposed`, restore holds, active leases, future hard deadlines, underlying Memory facts, and delivery receipts.
  - Enforce the cumulative lifetime ceiling of `10` sends (`LIFETIME_MAX_SENDS`) through a unified `LifetimeDeliveryAccount` contract across admission, lease acquisition, attempt claiming, post-claim verification, `create_followup()`, and `rebind_followup()`; fail closed on incomplete lineage.
  - Authorize `get_lifetime_delivery_account()` and `get_cumulative_lifetime_sends()` strictly against the persisted follow-up row via `can_access_followup()` (ignoring caller-supplied mapping fields).
  - Resolve already-existing same-ID drift before active `deadline`/`event_policy` expiry, verify expired `valid_until` transitions against the reconciliation snapshot (`expected_fact_snapshot`) to prevent livelocks while preserving concurrent-edit retries, and keep expired tracked unscoped lineages eligible for sweep (`stale`, not `revoked`).
  - Require a verified primary schedule change or new/changed future explicit `check_at`/`recheck_at` before auto-reactivating a race-induced `REBOUND_UPDATE` `needs_recheck` hold.
  - Reconcile verified legacy `origin/main` (`7874b5546acc9f2281f66cdd94f27c6ad4798eec`) settled uncertain attempts idempotently without double-counting, and make `resolve_uncertain_delivery()` idempotent (`already_resolved` / `receipt_conflict`).
  - Pin cross-repository CI to immutable Astakos Memory `v0.2.0-rc.4` and legacy Bridge fixture to immutable `7874b5546acc9f2281f66cdd94f27c6ad4798eec`.
- **Verification**: 262/262 local paired tests (Hermes host integration, 0 skips), 8/8 GitHub CI jobs green, and Codex Review clean on PR #24 (`bb0ad92`).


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
