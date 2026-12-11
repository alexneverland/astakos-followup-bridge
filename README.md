# Astakos Follow-up Bridge

Independent companion plugin connecting **Astakos Memory** (`v0.2.0-beta.4`) with structured follow-up workflows in **Hermes Agent**.

## Current Status: Milestone M1 (Isolated Foundation)

Implemented in M1:
- `astakos_followup_bridge/bridge_store.py`: SQLite WAL durable store, schema migrations & atomic rollback, Windows-safe atomic leases, deduplication, delivery attempt idempotency, and immutable event history.
- `astakos_followup_bridge/authz_bridge.py`: fail-closed owner/profile/channel authorization matching Astakos Memory boundaries, `owner-links.json` policy loader, and the strictly read-only `AstakosReadOnlyClient` contract (`schema_version == 3`).
- `astakos_followup_bridge/secrets.py`: defense-in-depth secret detection and redaction before persistence.

Not yet implemented (planned for M2–M5):
- M2: Astakos `curator_log` & lineage Reconciler.
- M3: Send gate, pre-send re-verification barrier, and delivery runner.
- M4: Hermes `register(ctx)` plugin tools, `/bridge` slash command, and cron scripts.
- M5: Opt-in auto-candidate detector.
