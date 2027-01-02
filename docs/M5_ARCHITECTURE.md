# M5 automatic follow-ups in shadow

M5 runs from the existing `bridge-tick.py` job. Candidate discovery reads the committed Astakos curator change log before M2 reconciliation and M4 review. The job still uses Hermes's script-only scheduler and local success/failure routing. Detection and classification make zero model calls. The existing Hermes model reviews only a currently eligible, authorized batch.

## What qualifies

The deterministic adapters accept confirmed pending states in a bounded projection of Astakos Memory (`v0.2.0-beta.4+`, including `v0.2.0-beta.5`) structured JSON. The sources are a recognized top-level category and status, a recognized category object such as `delivery.status`, an event with explicit preparation, or an optional `followup_v1` object. As of **Astakos Memory `v0.2.0-beta.5`**, the write-side curator prompt supports emitting `followup_v1` inside the existing curator invocation (`0` extra LLM calls per turn) when a pending item is user-confirmed.

Supported categories are replies, job applications, confirmations, delivery, repairs, deadlines, appointment preparation, commitments, tasks, external dependencies, administrative processes and temporary conditions. The adapter recognizes selected English, Greek and Greeklish category/status terms. An offset-aware `check_at`, `recheck_at`, `due_at`, `deadline`, `eta`, or event/start time supplies an explicit evaluation anchor. An explicit deadline normally gives a check-in 30 minutes beforehand. An appointment qualifies with explicit requires_preparation: true, or a versioned followup_v1 with explicit owner responsibility, scheduled/committed status and a valid start_at. Attendance itself can be a pending obligation; legacy calendar events without preparation, vague or agent-owned events remain ineligible. Existing pre-event cutoff, quiet hours, expiry, consent and delivery gates still apply.

A clear pending case without an anchored time becomes a proposal. With the owner's approval of a category recheck interval, it can instead use that delay from the fact's observation time. That delay is a check-in policy. It supplies no asserted deadline. Confirmed closure is a structured transition. Ambiguous values, unrelated facts, unsupported status, hypothetical or quoted markers, and assistant-inferred statements are excluded from automatic enrollment. A local, bounded rejection check looks for obvious quoted or prompt-like prose. Only typed fields can establish eligibility or time. The prose itself is excluded from the projection.

With an approved category interval and only a strict `YYYY-MM-DD` in `followup_v1.start_at`, the policy chooses the earlier of the category recheck and `automatic_event_recheck_cutoff` on the preceding day. This setting uses `HH:MM` and defaults to `20:00` in the event timezone, or the configured gate timezone (`Europe/Athens` by default) when no timezone is supplied. Pre-cutoff quiet-hour searches stay bounded by the cutoff; past cutoffs use the next permitted opportunity before the event date and validity limit, while skipped local midnights resolve safely to the actual start of that calendar day. Active `SendGatePolicy` quiet hours govern both scheduling and delivery, a policy-only `event_policy_expiry` blocks late post-event delivery in `SendGate` and `PreSendVerifier` without asserting a deadline, source-fact updates atomically reconcile or hold managed follow-ups, and `deterministic_v3` boundedly re-evaluates tracked older-classifier proposals without historical backfill. Expired items are stale. Default settings (`20:00`, `Europe/Athens`, `23`–`8`) retain existing grants, while custom cutoffs or quiet-hour policies require renewed consent.

When a date-only event coexists with precise check/ETA anchors, an explicit check takes precedence over ETA. Ambiguous secondary anchors and checks outside the event/validity window remain proposals; the event date still supplies the policy-only delivery boundary.

The recommended optional check-in intervals are 48 hours for replies, confirmations and deliveries, 120 for job applications, 72 for repairs, administrative processes and dependencies, and 24 for commitments, tasks and temporary conditions. Keep deadlines and appointment preparation anchored to a real time. Config accepts whole hours from 1 to 720 per supported category. The shipped template leaves the map empty, so these intervals need explicit approval.

## Authorization and lifecycle

Configuration sets a ceiling on three actions. The configured owner in the linked Telegram DM enables a level once with `/bridge auto enable detect|create|enroll`. Detect records decisions and proposals. Create also materializes eligible follow-ups. Enroll includes automatic creation and enables their shadow review. Direct session verification uses the M4 profile, owner, session and recipient checks. `/bridge auto off` revokes the grant. Changing its policy or linked recipient invalidates the grant. A new successful enable uses a new epoch and begins at the current log head.

The candidate reader requires the scoped Telegram grant and the current event target or an existing tracked/lineage ID. Its SQL binds exact profile, exact owner, visibility and channel. Session-private, ownerless and other-owner facts are excluded. Reading owner-owned facts whose `applicable_channel` is absent requires explicit approval (`automatic_include_unscoped: true` in profile settings, plus a current `/bridge auto enable enroll` grant); when Astakos Memory enables `shared_owner_channels: true`, `automatic_include_unscoped: true` is required so newly captured personal follow-ups remain eligible, and `/bridge auto status` warns if they diverge. For an already-bound follow-up whose source fact transitions to `applicable_channel: null` along verified reciprocal single-parent lineage, the bounded sweep still reconciles and closes that follow-up while preserving its send history and send budget. Curator reasons, raw prose, unrecognized structured fields, and session IDs are excluded from the candidate payload, journal and diagnostics. Model payloads continue through the M4 gate.

Durable cursor, decisions, aliases and auto enrollment are written in one Bridge transaction. A 50-entry page includes skipped hints, so retries replay from the last committed checkpoint. A separate bounded sweep rechecks up to 25 tracked cases per tick when source mutations require it. The reader also hashes the last observed log anchor and checks for a regressed high-water mark or mutation sequence. Restore holds require the owner's explicit reactivation after checking the restored data. M4's existing restore hold on follow-ups remains separate.

Multiple confirmed UPDATEs between ticks may be followed through a bounded reciprocal single-parent revision chain. An episode-key duplicate link is not proof of ancestry. Confirmed terminal evidence closes and rebinds the managed follow-up atomically without a schedule field. On upgrade, a bounded sweep may recover already tracked needs_recheck bindings only under the current grant and epoch, with verified terminal lineage and no restore divergence. This does not discover historical facts or reactivate held items.

Existing exact episode IDs, source IDs and verified forward lineage establish identity. Ambiguous split/merge remains for manual review. Text similarity and entity names alone are insufficient to establish identity. Dismissal or cancellation suppresses the case across later revisions and aliases. Supersession updates a known case. `FORGET` and purge revoke the candidate when its tracked source becomes unavailable. Durable tombstones retain IDs and reason codes for deduplication. Revisions and policy grants are rechecked prior to the automatic review. Manual enrollment can take control of a previously automated item via `/bridge enroll ID`.

`/bridge auto proposals` shows up to 20 currently authorized proposal IDs, source IDs, category and reason. `/bridge auto dismiss ID` records a tombstone. Existing Bridge tools and review commands handle follow-up creation, cancellation, rebind and closure.

## Schema v5 → v6

The migration adds `candidate_cases` (scoped identity, revision, classifier, typed schedule, state/reason, epoch, CAS version, follow-up link and timestamps) and `candidate_fact_links` (unique scoped source/alias → case). Owner consent, cursor, source anchor, mutation sequence and cumulative processing failures use Bridge KV, with the discovery writes committed atomically. Existing tables and M4 review state are preserved. The migration runs inside the existing migration transaction and rolls back on failure. No Astakos or Autonomous schema migration is required.

A v5 runtime refuses v6. Take a consistent offline Bridge backup before the upgrade and keep the deployment artifacts for the old version. Use the old snapshot to roll back to dev2. Quiesce the Bridge plugin/job first and retain the v6 journal separately if the observation period has produced candidate state. Restoring v5 discards the new grants/candidates from the active copy. Rollback of automatic behavior alone can use `/bridge auto off` on v6.

## Isolated installation, then approved shadow rollout

1. Release version is **`0.1.0-rc.9`**, with Python package metadata (`pyproject.toml`, `astakos_followup_bridge/__init__.py`) and `plugin.yaml` updated together. Self-contained profile installation (`integration/hermes/` copied into `$ProfileHome`) remains the preferred Hermes deployment method.
2. Follow [the self-contained copy procedure](M4_ROLLOUT.md). Deploy the manifest, entrypoint, whole Bridge package, and all three launchers as one staged unit. The Windows manifest declares `tzdata>=2024.1`. Resolve the declared dependency in the selected Hermes dependency environment and check `ZoneInfo("Europe/Athens")`. Plugin discovery reports missing requirements. It does not install them by itself.
3. For an isolated smoke test use synthetic facts, an isolated Hermes home and a mock model. Confirm the v6 migration, discovery and manual shadow enrollment. M5 uses the same script-only job. Keep existing cron schedules and all delivery lanes as configured.
4. After authorization for production installation, take the Bridge snapshot and deploy with the automatic flags `false`. Verify manual M4 smoke checks and then enable the profile ceilings required for the chosen policy. Optionally select unscoped owner-authored records and the exact category delays. In the linked Telegram DM, run `/bridge auto enable enroll` once for that policy. Verify with `/bridge auto status`; use `/bridge auto off` to revoke.
5. For comparison use aggregate candidate counts, decisions by reason, current review outcomes, overlap counts and measured model usage. Diagnostics include current and cumulative Autonomous cooldown observations. The latter are item-tick samples, not unique tasks or deliveries. The diagnostic counterfactual checks the other M3 barriers with only the Autonomous cooldown omitted. It performs no send or inference and inspects up to 50 held items per sample. Keep separate human ground truth for misses and usefulness. In shadow there are no delivered notifications to label useful or unnecessary.

## Known limits and the next step

Benchmarks replay synthetic permitted outputs through the real Astakos Memory curator parser and store (`v0.2.0-beta.4` baseline and `v0.2.0-beta.5` `followup_v1`). Paired CI (`paired-memory-tests`) pins an immutable 40-character Memory commit SHA (`PAIRED_MEMORY_SHA`, never a mutable branch ref) and verifies checkout parity before running the cross-repository suite. They measure pipeline compatibility for this synthetic corpus, **not** the live curator's recall or generation rate on production turns. Unstructured follow-up prose without `followup_v1` remains a measured gap. The rejection check covers explicit cues and cannot establish the truth of incorrectly structured or unmarked quoted facts. Optional `followup_v1` support is now shipped in **Astakos Memory `v0.2.0-beta.5`** within the existing curator call (no extra LLM call per conversation). Live A/B inference evaluation against real model turns remains to be measured separately during Bridge shadow/pilot testing.

Live rollout starts with a separate approved single-batch Telegram DM pilot. After a successful pilot, standing delivery may be explicitly enabled by the owner using the separate continuous ceiling and consent described in [M6 live delivery](M6_LIVE_DELIVERY.md). Start with one authorized item per dispatch and a finite pilot send budget. Bind the fresh `send` decision to owner, recipient, fact revision, window, review generation and policy epoch. Consume it once with CAS. Use the existing M3 DeliveryRunner reservation, post-claim authorization and receipt verification. Ambiguous delivery remains quarantined for owner review. An explicit kill switch is checked before claim and again at the existing final pre-dispatch barrier. Rollback returns to shadow and preserves the delivery journal. **Hermes Autonomous (`v0.7.2`) continues running in parallel** on its own schedule; temporary cross-system duplicate notifications between Bridge and Autonomous are accepted during comparative evaluation while all internal Bridge delivery safety guarantees remain mandatory.


### Explicit recheck after a successful send

An exhausted managed automatic follow-up retains its lifetime send count and
delivery attempts. A newly confirmed owner-facing scheduled check, with an
explicit changed offset timestamp on the same reciprocal fact lineage (comparing
canonicalized categories across aliases), can add one send allowance (within the
existing ten-send ceiling). The previous successful receipt and exact recipient
must be verified both by CandidateProcessor (bound on `CandidateReadScope`) and
inside the Bridge store's `rebind_followup` transaction (requiring exact
non-empty recipient match with no prefix-only fallback). The exact successful
attempt's claim time and sent fact revision allow a request recorded while that
delivery was in flight to rearm after finalization. A claim alone cannot rearm.
The new check must have been in the future at the
durable creation time of the confirmed revision that introduced it (not
necessarily at the first processing tick). A bounded reciprocal lineage walk can
prove that timestamp even after a later text-only revision; every revision in
that evidence chain is subject to the same non-assertion veto as the
classifier, including quoted or hypothetical evidence. When `Reconciler` runs
ahead of `CandidateProcessor.tick()`, it preserves send-budget rearming and
defers active M5-managed `needs_recheck` downgrades on valid owner-scheduled
rechecks so execution order cannot lose a reschedule.
A late tick follows the existing eligibility, expiry, gate and delivery
rules. For a preparation-required appointment with a precise event start,
the event start (not an earlier check-in) is the expiry boundary, enforced
by schedule confirmation, the delivery gate and the final pre-send verifier. Existing deadline and
fact-validity limits still apply. The allowance is added atomically with the candidate rebind;
the existing CAS, lease, restore, owner grant, quiet-hour, cooldown and final
transport fences still apply. Text-only revisions, repeated ticks, policy/ETA
changes and grant rotation do not add an allowance. Terminal, uncertain or held
items are never automatically reopened.

### Natural outcome check-ins

An `outcome_checkin` uses a confirmed owner-private Memory fact and a stable episode key. It is proposed until the owner grants the existing automatic policy with an `automatic_recheck_hours.outcome_checkin` delay. The delay starts at the known event end or at observation for an undated plan. The policy expires 48 hours after the check-in becomes due, bounded by the fact's validity. Unclear event endings are held for clarification. An explicit reminder anchor is ineligible for this category.

Required configuration: `automatic_detection: true`, `automatic_creation: true`, `automatic_enrollment: true`, active M5 `/bridge auto enable enroll` grant (plus `automatic_include_unscoped: true` when Memory enables `shared_owner_channels: true`), `automatic_recheck_hours.outcome_checkin` (`1..720` whole hours), `show_notification_details: true`, and `show_notification_questions: true`. Live delivery additionally requires `live_delivery_enabled: true` (and `continuous_delivery_enabled: true` for standing mode) plus an explicit linked-Telegram M6 live consent grant.

With notification questions enabled, when regular Bridge items are eligible, one due check-in can join the regular review batch if the regular items still fit. When no regular item is eligible, due check-ins proceed through a deterministic zero-LLM standalone path in `ReviewQueue` (`batch.deterministic = true`) so important follow-ups do not silently expire solely because no unrelated task became due. The deterministic path strictly requires every item in the batch to be `outcome_checkin` (rejecting any mixed/regular item fail-closed), invokes zero review inference calls, and enforces the exact same `SendGate` (quiet hours, owner cooldown, `max_batch_size`, `event_policy_expiry`, `max_sends`, lifetime send cap), private recipient scope, M6 live-delivery consent/grant rotation, M3 delivery reservations, 10-point `PreSendVerifier`, and `uncertain_sent` quarantine fences. Memory resolution stops the check-in even when the owner responds through a different authorized channel. Check-ins use Bridge state to decide when to send. A separate proactive plugin can send about the same topic.

## Capability-based compatibility contract (`astakos_capabilities.json`)

Bridge publishes an independently versioned, machine-readable JSON contract at `$ProfileHome/plugins/astakos-followup-bridge/astakos_capabilities.json` (mirrored identically at the repository root and `integration/hermes/astakos-followup-bridge/astakos_capabilities.json`, deliberately separate from Hermes's reserved `capabilities` field in `plugin.yaml`).

- `contract_version`: `1`
- `plugin`: `"astakos-followup-bridge"`
- `schema`: `{"bridge_db": 6, "memory_db": 3}` (derived from `SCHEMA_VERSION` and `ASTAKOS_SUPPORTED_SCHEMA_VERSION`)
- `capabilities.verified_dedup_safety`: `{"version": 1, "suppression_enforcement": true, "final_send_fencing": true, "lineage_budget_preservation": true}`
- `capabilities.authoritative_policy_status`: `{"version": 1, "companion_entry": "astakos_followup_bridge.companion:Companion", "live_status_method": "live_status", "auto_signature_entry": "astakos_followup_bridge.candidates:_signature", "readonly_safe": true}`

Compatible Bridge releases that preserve these contracts keep the same capability versions, so Memory and Explorer continue negotiating compatibility without release-version allowlist updates. Only a genuinely breaking schema, safety, or read-only policy-interface change should increment the corresponding version — which legitimately requires upgrading consumers (Memory/Explorer) to support the new version. A capability declaration never bypasses Memory's or Explorer's runtime safety checks.
