# Astakos Follow-up Bridge (`v0.1.0-rc.13`)

**Remember what matters. Follow up when it matters.**

Independent companion plugin connecting [Astakos Memory](https://github.com/alexneverland/astakos-memory) with structured, owner-authorized follow-up workflows in **Hermes Agent**.

[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Status: pre-release](https://img.shields.io/badge/status-0.1.0--rc.13-orange.svg)](CHANGELOG.md)
[![Hermes community plugin](https://img.shields.io/badge/Hermes-community_plugin-6f42c1.svg)](docs/M4_ROLLOUT.md)

**What it does:** When you tell your agent you are waiting for a reply or delivery, the Bridge can turn an eligible curated fact into an open follow-up. If the date changes, the same follow-up can be reconciled. If you confirm completion, it can close. With explicit consent, eligible reviews can produce a private Telegram check-in.

> Example (fictional): “I'm waiting for a confirmation for the Atlas workshop. Check with me on Friday at 15:00.” Later: “It has moved to Monday.” Finally: “The confirmation arrived.” One tracked episode, not three unrelated reminders.

```mermaid
flowchart LR
    A["Natural conversation"] --> B["Astakos Memory: curated fact"]
    B --> C["Bridge: structured candidate"]
    C --> D["Scheduled review"]
    D --> E{"Owner consent and delivery gates"}
    E -->|Eligible SEND| F["Private Telegram check-in"]
    E -->|Hold or skip| G["Local review state"]
    B --> H["Updated or completed fact"]
    H --> C
```

Start here: [Installation and setup](docs/INSTALLATION.md) · [Consent and live delivery](docs/M6_LIVE_DELIVERY.md) · [Security](SECURITY.md) · [Latest pre-release](https://github.com/alexneverland/astakos-followup-bridge/releases/tag/v0.1.0-rc.13)

Independent community pre-release. Not an official Nous Research product or an approved Marketplace listing. Live pilot verified on the maintainer's Hermes installation; continuous-mode dispatch was tested with mock transports. Real-world multi-send reliability remains under observation.

Bridge rc.10 honors explicit Memory notification suppression at creation and at the final send check, including manual bindings. It preserves current consent, delivery history and quarantined attempts. Memory's verified automatic resolution mode requires this fence when Bridge is installed.

## Before you install

- Requires a compatible Hermes installation and the paired Astakos Memory `v0.2.0-rc.25` build (upgrade Memory before Bridge; paired with Explorer `v1.0.0-rc.7`; `v0.2.0-rc.18` compatibility is retained and verified in CI; cron/shadow/slash-command operation remains schema-v3 compatible with `v0.2.0-beta.5`–`beta.9`, while Bridge agent write tools fail closed unless paired Memory `batch_confirmation` is installed). Default operation is shadow-only; no automatic outgoing message is authorized by installation alone.
- Reads authorized structured facts and curator log entries from the Memory database; reads Autonomous state for overlap diagnostics if available. Writes its own local Bridge SQLite journal.
- Eligible due previews may be sent to the configured Hermes inference provider. A live, explicitly consented SEND uses the Hermes CLI to deliver a bounded message to the verified owner's Telegram DM. Network delivery is not exactly-once; ambiguous outcomes are held rather than automatically retried.
- The manual setup installs local script launchers and provisions a paused cron job; it does not install a daemon or start sending on its own. No external credential files are read directly by Bridge code; the current cron adapter delegates profile environment loading to Hermes. Current pre-releases use some internal Hermes APIs and are not yet catalog-ready.


## Current status

The self-contained Hermes companion defaults to shadow mode (`live_delivery_enabled: false`). The [M6 pilot](docs/M6_LIVE_DELIVERY.md) allows one outbound DM attempt per explicit owner activation. With the additional disabled-by-default continuous_delivery_enabled ceiling and explicit /bridge live continuous consent, future eligible batches may dispatch without rearming. Each automatic item starts with one send allowance; a verified explicit owner recheck can add one allowance within the lifetime ceiling; quiet hours, Bridge cooldown and all delivery fences remain in effect. Owner-authorized follow-ups use `/bridge` tools or committed Astakos `curator_log` changes with explicit consent (`/bridge auto enable detect|create|enroll`). Bridge and **Hermes Autonomous (`v0.7.2`)** run in parallel.

See the [integration contract](docs/M4_INTEGRATION_CONTRACT.md), [configuration example](integration/hermes/config.example.yaml), [installation and rollback guide](docs/M4_ROLLOUT.md), [M5 architecture](docs/M5_ARCHITECTURE.md), and [M5 benchmark](docs/M5_BENCHMARK.md).

Optional [notification details](docs/NOTIFICATION-RENDERING.md) and conversational questions are disabled by default; enabling them can reveal sensitive subjects/times in the linked Telegram DM and requires fresh live consent. Dev12 adds explicit scheduling receipt verification via `bridge_confirm_schedule` (verifying remaining send budget and reporting `max_sends_reached`, `restore_divergence_hold`, or `unscoped_facts_not_enabled` cleanly), WhatsApp DM interactive tool parity via the paired Memory turn policy (keeping live delivery, M5 enrollment, and `bridge_confirm_schedule` Telegram-only), configurable quiet hours/cooldown and receipt-bound grouped replies with the paired Memory provider. Enrollment is not delivery; actual dispatch depends on the scheduler and gates. Grouped confirmation trusts native Hermes-authorized session responders; actual interactive approval remains a live verification gate.

### M5 automatic follow-up intelligence (`schema v6`, `0.1.0-rc.9`)

- **Standalone zero-LLM `outcome_checkin` delivery path (`review.py`, `v0.1.0-rc.8`)**: When no regular Bridge item is eligible, due `outcome_checkin` items run through a deterministic zero-LLM standalone path (`batch.deterministic = true`, rejecting any mixed/regular item fail-closed) instead of silently expiring. Required config: `automatic_detection: true`, `automatic_creation: true`, `automatic_enrollment: true`, active M5 `/bridge auto enable enroll` grant (plus `automatic_include_unscoped: true` when Memory enables `shared_owner_channels: true`), `automatic_recheck_hours.outcome_checkin` (`1..720` whole hours), `show_notification_details: true`, `show_notification_questions: true`, and (for live delivery) `live_delivery_enabled: true` plus an explicit linked-Telegram M6 live consent grant. Enforces the exact same `SendGate` (quiet hours, cooldown, `max_batch_size`, `event_policy_expiry` 48h window, `max_sends=1`, `LIFETIME_MAX_SENDS`), M6 grant rotation, M3 reservations, 10-point `PreSendVerifier`, and `uncertain_sent` quarantine fences with zero extra LLM calls.
- **Lifecycle Management & Stale Proposal Fixes (`v0.1.0-rc.9`)**: Date-only anchors whose calendar day has already passed now resolve to `stale/time_passed` rather than remaining stuck in `proposed/clarify_time`; `CandidateProcessor.tick()` runs a bounded hourly staleness sweep (`_sweep_proposed_staleness()`, zero LLM calls) independent of Memory `mutation_seq`, including same-revision clock-driven reclassification to `outcome_checkin` when opted in (preserving policy-epoch and suppression fences). `CHANGE_ACTIONS` recognizes `ARCHIVE_UNCONFIRMED` and `DEDUP_SUPERSEDE`, preserving `notification_suppressed`, uncertain-delivery quarantine (`uncertain_sent` / `claimed` / `uncertain` attempts), and shared lifetime send budgets across `dedup_lineage_episode_keys` (including cross-category pairs and already-enrolled winners, while excluding self). Optional `automatic_post_event_outcome_checkin` defaults to `false` (keeping existing `m5_policy`/`m6_live` consent fingerprints byte-identical); enabling it appends `"post-event-outcome-checkin-v1"` and requires fresh explicit owner consent.
- **Natural reply & cross-epoch episode reliability (`v0.1.0-rc.8`)**: Reconciles underway (`acknowledged=True`) replies without falsely closing ongoing commitments, preserves check-in phrasing for explicit checks scheduled after commitment start, re-evaluates stale expired episodes on materially new owner evidence across policy epochs (preserving lifetime send ceilings, grant-downgrade safety on `enroll → create`, and stored-grant propagation during orphan quarantine).

- **Zero-LLM deterministic candidate detection (`candidate_rules.py`, `candidates.py`)**: Incrementally processes committed Astakos `curator_log` entries, supporting explicit category objects, `event.requires_preparation`, and `Astakos Memory v0.2.0-beta.5` through `v0.2.0-beta.9` optional `structured_value.followup_v1` envelopes across Greek, Greeklish, and English without extra LLM calls.
- **Explicit opt-in & fail-closed authorization**: Detection, creation, and enrollment ceilings default to `false` and require a one-time grant from the linked Telegram DM (`/bridge auto enable detect|create|enroll`) bound to policy epoch and owner links; `/bridge auto off` or policy changes (including quiet hours / timezone) revoke immediately.
- **Date-aware rechecks & event-boundary hardening**: For a pending envelope with a date-only `followup_v1.start_at`, `automatic_event_recheck_cutoff` defaults to `20:00` on the preceding day in the event timezone (handling skipped local midnights safely). Scheduling respects the active `SendGatePolicy` quiet hours and bounds pre-cutoff search by the cutoff while preserving post-cutoff pre-event windows. Updates atomically reconcile or hold managed follow-ups, store a policy-only `event_policy_expiry` checked by `SendGate` and `PreSendVerifier`, and re-evaluate tracked older-classifier proposals via `deterministic_v3` without backfill.
- **Lineage, dedup & restore safety**: Atomic v5→v6 SQLite migration (`candidate_cases`, `candidate_fact_links`), durable cursor & mutation-sequence checks, lineage-aware updates, cancellation/dismissal tombstones, `FORGET`/purge handling, and restore divergence holds.
- **Autonomous parallel coexistence & diagnostics**: Bridge and Hermes Autonomous continue running independently in parallel (`?mode=ro` cooldown inspection + overlap metrics; temporary cross-system duplicates are acceptable during comparative evaluation while Bridge's internal delivery safety guarantees remain mandatory).
- **Compatibility benchmark caveat**: On the 51-case synthetic `m5_curator_benchmark.json` corpus (`29` pending), the frozen baseline recognized `23/29` (`19` enrolled, `4` proposed, `6` missed `b16`–`b21`, `0` false positives); replaying mocked `Astakos Memory v0.2.0-beta.5` `followup_v1` outputs matches `29/29` (`21` enrolled, `8` proposed, `0` false positives). Both metrics validate deterministic schema/adapter compatibility on synthetic fixtures — **not** live LLM recall on real turns.
- **Mixed temporal anchors**: Precise explicit rechecks or ETA can coexist with a date-only event. An explicit recheck takes precedence over ETA, while ambiguous anchors remain proposals and the event boundary still gates delivery.

### M1–M3.1 foundation

Implemented through M3.1:
- `astakos_followup_bridge/bridge_store.py`: SQLite WAL durable store (**schema v6**), atomic v1→v2→v3→v4→v5→v6 migrations & rollback, Windows-safe monotonic `lease_generation` fencing, crash-recovery quarantine to `uncertain_sent`, atomic owner-level delivery reservations (`owner_delivery_reservations`) enforcing shared cross-channel cooldown and concurrency protection, CAS `state_version` + active-lease guards, `delivery_attempts.target_recipient` binding, safe pre-dispatch claim abort (`abort_pre_dispatch_attempt()` / `get_claimed_delivery_attempts()`), append-only immutable `delivery_receipt_evidence` (`record_late_delivery_evidence()`), explicit `resolve_uncertain_delivery()`, durable restore-divergence tracking, Bridge cooldown/mute persistence, keyset pagination, candidate case/lineage storage (`candidate_cases`, `candidate_fact_links`), and immutable event history.
- `astakos_followup_bridge/authz_bridge.py`: fail-closed owner/profile/channel authorization matching Astakos Memory boundaries, `owner-links.json` policy loader, and thread-safe strictly read-only `AstakosReadOnlyClient` (`schema_version == 3`) returning structured JSON fingerprints.
- `astakos_followup_bridge/structured_rules.py`: deterministic, zero-LLM structured binding & dependency rule validator/evaluator (`datetime`, `date`, `number`, `status`).
- `astakos_followup_bridge/reconciler.py`: deterministic `Reconciler` syncing Bridge follow-ups with Astakos `curator_log`, structured drift, semantic lineage continuity (`UPDATE`, transitive chains, `MERGE`, `SPLIT_UPDATE`), temporal validity, persisted `event_policy_expiry` expiration (`EVENT_POLICY_EXPIRED`), configurable inactivity cleanup (`LifecycleCleanupPolicy`: `lifecycle_cleanup_enabled`, `temporary_inactivity_days=7`, `commitment_inactivity_days=30` → `STALE_INACTIVITY_EXPIRED`, never inferring completion or expiring protected states), persistent backup restore protection, structured rescheduling inside `resolve_rebind_review()`, and lifecycle activation guards.
- `astakos_followup_bridge/gate.py`: deterministic `SendGate`, `SendGatePolicy` (`Europe/Athens` DST-aware; named zones require `tzdata` on Windows when system IANA data is unavailable, `23:00–08:00` quiet hours, `90m` cooldown, batch cap `3`, category muting), and strictly read-only `AutonomousCoexistenceReader` (`kv.last_send` + active subjects).
- `astakos_followup_bridge/renderer.py`: deterministic `NotificationRenderer` defaulting to natural toned Greek (`el`) with configurable English (`en`), zero silent truncation (`render()` rejects overflows; `render_bounded()` fits largest prefix matching exact `followup_ids`), secret screening, and non-assertive check-in phrasing.
- `astakos_followup_bridge/delivery.py`: multi-stage `PreSendVerifier` (pre-render, pre-claim, and post-claim final dispatch verification immediately before `transport.send()` with `expected_attempt_id` ownership verification), `RecipientAuthorizer` (DM-only, owner-link cross-check), `resolve_hermes_executable()`, strict `validate_transport_message_id()` + `parse_hermes_send_result()`, `HermesCliTransport` (disabled by default), `DeliveryRunner` (with `owner_delivery_reservations`, `abort_pre_dispatch_attempt()` pre-RPC cleanup, and explicit `late_evidence_failed`), and mandatory `run_shadow()` mode aligned with `render_bounded()`.
- `astakos_followup_bridge/secrets.py`: defense-in-depth secret detection & `redact_secrets()` (including Telegram bot token redaction on transport errors).
- `docs/M4_INTEGRATION_CONTRACT.md`: documented integration contract for `bridge-wake.py`, `bridge-digest.py`, retry bucket, durable recovery, and Autonomous rollout synchronization.

## Deterministic Reconciliation Example (Before / After)

Before M2.1 (M2 base):
- An `UPDATE` in Astakos (`10:00` → `11:30`, slot `meeting.client_review`) moved `bound_fact_id` to `f2` and set `status = needs_recheck`, keeping the stale `next_eval_at_utc = 09:30`.

After M2.1 (Structured Binding + Rescheduling):
- Follow-up bound with `condition.binding`:
  - `field_path = "event.start_at"`, `value_type = "datetime"`, `rule = "reschedule_event"`, `reminder_offset_minutes = -30`.
- `AstakosStore.update_fact()` publishes `f2` (`event.start_at = 11:30`).
- `Reconciler.reconcile()` verifies entity/attribute/slot continuity, applies `-30m` deterministically in the rule timezone, and atomically updates `bound_fact_id = f2`, `bound_revision = 2`, `next_eval_at_utc = 11:00`, `status = active`, and `REBOUND_RESCHEDULED` event — without any LLM call or DM delivery.

## Real Architectural Boundaries & Limitations

- **No cross-DB distributed two-phase commit (2PC)**: `astakos_memory.db` and `bridge.db` are separate SQLite WAL files. Bridge reconciliation is designed around idempotent replay, CAS (`state_version`), target revision/hash verification, and fail-closed `needs_recheck` fallback rather than distributed locks across SQLite files.
- **Persistent backup restore divergence requires explicit resolution**: once `ASTAKOS_RESTORE_DETECTED` marks a missing or revision-regressed bound fact (`needs_recheck` or `uncertain_sent` hold), subsequent reconciliation cycles and restarts preserve the hold (never cancelling as `FACT_MISSING_OR_REVOKED`, never downgrading revisions, and never sending) until an explicit `resolve_restore_divergence()` (`reverify`, `rebind`, or `cancel`) or genuine Astakos `FORGET` occurs.
- **No free-text date/time extraction in the deterministic layer**: if a configured `structured_value` field is missing or malformed during either automatic reconciliation or manual `resolve_rebind_review()`, the follow-up stays `needs_recheck` instead of guessing from prose or blindly returning to `active`.
- **Named IANA timezones on Windows require `tzdata`**: if a Python runtime lacks `tzdata` (e.g. bare system Python on Windows), explicit offsets or `UTC` work natively while named zones like `Europe/Athens` require installing `tzdata`.
- **No external exactly-once delivery guarantee & residual pre-RPC race window**: `hermes send --json` invokes external messaging APIs (`telegram`, etc.). Even though `DeliveryRunner` re-runs the full post-claim dispatch barrier (`_verify_ready_for_dispatch()`) after `claim_delivery_attempt()` and `mark_owner_reservation_dispatched()` immediately before invoking transport—aborting proven pre-dispatch mutations safely via `abort_pre_dispatch_attempt()`—SQLite WAL reads across separate DBs and external network RPCs cannot form an atomic distributed transaction, leaving a narrow unavoidable race window between the last live read and the external RPC. Network resets/timeouts after transmission may also deliver a message without a synchronous receipt; the Bridge marks such attempts `uncertain_sent`, refuses automatic resend, and preserves late-arriving receipts in immutable `delivery_receipt_evidence`.
- **Independent delivery**. The Bridge applies its own cooldown. It reads Autonomous state for overlap diagnostics. Similar notifications can arrive from both systems.
- **M4 shadow rollout**. Historical dispatched reservations halt review pending authorized recovery. Live delivery requires separate approved pilot or standing-mode consent.

## Development and documentation

See [AGENTS.md](AGENTS.md) for invariants and test commands, [Contributing](.github/CONTRIBUTING.md) for contributions, [Security](SECURITY.md) for private vulnerability reporting, and [CHANGELOG.md](CHANGELOG.md) for release history. The tests use fictional data and mock transports; no real messages are sent. Licensed under [MIT](LICENSE).
