# M4 Hermes integration contract

M4 extends the verified M1–M3.1 core on SQLite schema v5. It registers a companion plugin and provides a paused job definition for a later approved rollout. The existing Astakos Memory provider and Hermes Autonomous job continue independently.

## Hermes runtime boundary

- Hermes discovers the profile-owned manifest and calls `register(ctx)`. The plugin registers `bridge_create`, `bridge_view`, `bridge_update`, `bridge_resolve`, `bridge_cancel`, and `/bridge`. `ctx.on_unload` invalidates the handlers. Per-operation context managers close all connections.
- Tool identity comes from bound Hermes turn variables. Slash commands receive the trusted gateway source and session key. Both surfaces require an exact profile, direct chat, actor and owner-link match. Only a direct slash command can enroll a binding. Running assignments, group chats, missing links, disabled cron and profile mismatches fail closed.
- The installed catalog blueprint API cannot express `script`, `no_agent`, or `paused`. The Bridge supplies a paused job factory using the actual `cron.jobs.create_job` API. It runs one script-only job under Hermes, with both delivery lanes set to `local`.
- On the verified Hermes runtime, the ordinary cron monitor persists its SHA-256 hash before building the agent, and the normal cron agent starts with memory enabled. The script-only mode is incompatible with `monitor_script`. The Bridge uses the same scheduler and owns its review signal and acknowledgement state, so no change in a Hermes monitor hash can drop an outstanding review.
- `bridge-tick.py` calls the wake and digest functions in one process. It invokes Hermes's `PluginLlm.complete` facade only after claiming and validating a due batch. Hermes supplies normal model routing and authentication. The subprocess sends one scoped prompt with no tool definitions, no history and no provider overrides. It returns `wakeAgent: false`; failure output is local.

## Deterministic monitor signal and durable retry

`bridge-wake.py` runs the deterministic reconciler for enrolled bindings, then uses `DeliveryRunner.run_shadow()`, which applies the M3 Send Gate, recipient checks, pre-send verification, and bounded rendering. Its canonical single-line signal has these forms.

| Signal | Condition |
|---|---|
| `quiet` | No due review or actionable hold |
| `held night`, `held cooling`, `held muted`, `held dependency`, `held recheck`, `held uncertain` | Gate, setup-independent storage/reconcile, retry, or historical dispatch hold |
| `needs-review <count>` | Scoped rebind, restore, or uncertain items require owner action |
| `review ids <sorted comma-separated IDs> generation <n>` | Durable pending review generation |
| `retry ids <sorted comma-separated IDs> generation <n>` | New generation when a failed item's retry matures |
| `{"mode":"setup-needed"}` | Profile missing a valid owner, recipient, enablement, or route |

Generation advances only when work is durably materialized. Each selected item is bound to the review's lifecycle version and a semantic fingerprint. SQLite compare-and-set fences competing claims and checks candidate lifecycle versions at publication, model handoff and acknowledgement. Before and after inference the runner rechecks the authorized binding and M3 gates. Acknowledged items leave the candidate batch until their binding or evaluation window changes, or a requested snooze elapses.

A review has a 120-second claim lease. Failed calls and abandoned claims remain retryable after 5, 15, and then 60 minutes from the failed attempt's start, capped at 60 minutes while the item remains eligible. Retry checks also honor quiet hours, cooldown and privacy. A malformed response, tool exception, or incomplete process yields a fixed reason code. Temporary DB/reconciliation failure holds work for a later tick.

`bridge-digest.py` exposes a bounded local preview, authorized item metadata, gate holds, manual decisions, Autonomous cooldown status, overlap IDs, and counts. Only the positively verified preview and minimal selected item descriptors reach Hermes inference. The Bridge never supplies raw fact content, Autonomous subjects, owner/recipient identifiers or provider credentials to the model. The provider can return only validated per-item decisions. A model-proposed send or close is recorded as a shadow outcome, and model-generated prose is excluded in M4.

## Shadow safety

- M4 refuses configuration that disables shadow or enables live delivery. `DeliveryRunner.run_shadow()` performs verification and rendering. The M3 persistent send pipeline stays available for separately approved future integration.
- M4 produces no transport call, receipt, send count, or delivery cooldown. Expired item leases are reclaimed with M3 fencing and claimed attempts become uncertain. Historical dispatched owner reservations are preserved and hold the shadow scheduler. Manual shadow closure of an uncertain item records an owner event without recording a receipt.
- Owner-linked review and its bounded digest stay within the profile, enrolled bindings, and their explicit dependencies. Astakos Memory and Autonomous are read-only to the Bridge. Session-private binding, cross-channel disclosure and arbitrary cron fetches are excluded.
- Autonomous's separate `last_send` read is an advisory cooldown observation. Future live rollout requires a separately approved single live sender or shared atomic coordination.

See [installation and rollback](M4_ROLLOUT.md) for staging procedures and the [configuration example](../integration/hermes/config.example.yaml).
