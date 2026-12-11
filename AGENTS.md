# Repository Guidelines (`astakos-followup-bridge`)

## Architecture & Invariants
1. **Strict Separation from Core Systems**:
   - Never modify `astakos-memory` (`v0.2.0-beta.4`), `hermes-autonomous`, or active Hermes profiles/databases when developing this repository.
   - `AstakosReadOnlyClient` opens Astakos SQLite strictly with `?mode=ro` and `PRAGMA query_only=ON`. Do not write to `astakos_memory.db`.
2. **Zero-LLM Deterministic Reconciler**:
   - All M2/M2.1 logic in `reconciler.py` and `structured_rules.py` MUST remain purely deterministic and offline. Never extract dates/times from free-text `content`.
3. **Fail-Closed Authorization & Secret Hygiene**:
   - Every read, write, link, cursor scan, and reconciliation pass requires valid `profile_id`, `owner_user_id`, and `verified_channel`.
   - Never store raw fact `content`, secrets, or raw `curator_log.reason` in `bridge.db` or `followup_events.detail_json`.
4. **Concurrency, Leasing & Replay Safety**:
   - Mutations on `followups` must increment `state_version` (and `lease_generation` on lease/rebind/terminal transitions).
   - Background reconciliation must pass CAS (`expected_*`) and `respect_active_lease=True`, deferring active leases/in-flight attempts and quarantining expired `'claimed'` attempts to `uncertain_sent` (never auto-resend).
   - Advance `curator_log` cursors only via CAS-protected monotonic atomic checkpointing (`checkpoint_reconcile_cursors`) after an error-free pass (with `expected_cursor`/`expected_seq` CAS on restore reset).
   - Never auto-activate `proposed`, `needs_recheck`, `needs_rebind_review`, or `blocked` follow-ups from structured drift alone, and preserve `ASTAKOS_RESTORE_DETECTED` holds across cycles/restarts until `resolve_restore_divergence()` or genuine Astakos `FORGET`.

## Verification Requirements
Before considering any change ready, run on both Python installations:
```powershell
C:\Users\PC\AppData\Local\hermes\installs\d910ee0855e6a79c\environments\273f3583b5994832a900835ce06a5a4d\venv\Scripts\python.exe -u -m unittest discover -s tests -p "test_*.py" -v
C:\Python314\python.exe -u -m unittest discover -s tests -p "test_*.py" -v
git diff --check
```
Keep changes local until explicit user approval for commits, pushes, releases, or Hermes installation.
