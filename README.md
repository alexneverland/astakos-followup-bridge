# Astakos Follow-up Bridge

Independent companion plugin connecting **Astakos Memory (`v0.2.0-beta.4`)** with structured, fail-closed follow-up workflows in **Hermes Agent**.

## Current Status: Milestone M2.1 (Reconciliation Hardening)

Implemented through M2.1:
- `astakos_followup_bridge/bridge_store.py`: SQLite WAL durable store (schema v3), atomic v1→v2→v3 migrations & rollback, Windows-safe monotonic `lease_generation` fencing, crash-recovery quarantine to `uncertain_sent`, CAS `state_version` + active-lease guards on `transition_status()` / `rebind_followup()`, durable restore-divergence state lookup (`has_pending_restore_divergence()`), keyset pagination (`list_open_followups_page()`), CAS-protected cursor checkpointing (`checkpoint_reconcile_cursors()`), delivery attempt ownership & idempotency, and immutable event history.
- `astakos_followup_bridge/authz_bridge.py`: fail-closed owner/profile/channel authorization matching Astakos Memory boundaries, `owner-links.json` policy loader, and thread-safe strictly read-only `AstakosReadOnlyClient` (`schema_version == 3`) returning structured JSON fingerprints and raising `AstakosReadOnlyError` on transient read failures.
- `astakos_followup_bridge/structured_rules.py`: deterministic, zero-LLM structured binding & dependency rule validator/evaluator supporting nested dotted JSON paths (`datetime`, `date`, `number`, `status`) without free-text parsing.
- `astakos_followup_bridge/reconciler.py`: deterministic `Reconciler` syncing Bridge follow-ups with Astakos `curator_log`, structured drift, semantic lineage continuity (`UPDATE`, transitive chains, `MERGE`, `SPLIT_UPDATE`), temporal validity (`valid_from`, `valid_until`, `deadline_utc`), persistent backup restore protection (`ASTAKOS_RESTORE_DETECTED` hold across cycles/restarts, unconditional revision-regression guard, explicit `resolve_restore_divergence()`), structured rescheduling inside `resolve_rebind_review()`, lifecycle activation guard (`proposed` / `needs_recheck` / `needs_rebind_review` / `blocked` never auto-activated), dependency cycles, and structured dependency conditions.
- `astakos_followup_bridge/secrets.py`: defense-in-depth secret detection and redaction before persistence.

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
- **Delivery remains unimplemented until M3**: M2.1 never sends external messages or invokes LLMs.

Not yet implemented (planned for M3–M5):
- M3: Send gate, pre-send re-verification barrier, and delivery runner.
- M4: Hermes `register(ctx)` plugin tools, `/bridge` slash command, and cron scripts.
- M5: Opt-in auto-candidate detector.
