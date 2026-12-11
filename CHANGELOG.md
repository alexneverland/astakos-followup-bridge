# Changelog

All notable milestones for `astakos-followup-bridge` are documented here.

## Milestone M2 & M2.1 (Reconciler & Reconciliation Hardening)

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
