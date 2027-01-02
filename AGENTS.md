# Repository Guidelines (`astakos-followup-bridge`)

## Architecture & Invariants
1. **Strict Separation from Core Systems**:
   - Never modify `astakos-memory`, `hermes-autonomous`, or active Hermes profiles/databases when developing this repository.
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

5. **M3/M3.1 Send Gate, Pre-Send Barrier & Delivery Safety**:
   - Real delivery (`live_delivery_enabled`) MUST stay `False` by default.
   - Use `NotificationRenderer.render_bounded()` for batches so `rendered.followup_ids` always matches rendered items cleanly with zero silent truncation and zero orphaned attempts for deferred items.
   - Acquire an atomic `owner_delivery_reservations` lock, run the 10-point `PreSendVerifier` barrier with an evolving current clock (`_now()`), and run post-claim dispatch verification (`_verify_ready_for_dispatch()`) immediately before `transport.send()`, closing proven pre-RPC aborts cleanly via `abort_pre_dispatch_attempt()`. Never send stale digests when Astakos facts, revisions, hashes, dependencies, leases, attempts, or recipients changed (noting only the unavoidable narrow race between final live DB read and external RPC).
   - Validate all `message_id` values via `validate_transport_message_id()`; treat contradictory/ambiguous transport outputs (`rc != 0` without `delivery='none'`, `retryable` without `delivery='none'`, timeouts, malformed JSON, missing/invalid `message_id`, partial/landed contradictions) as `uncertain_sent`; NEVER auto-resend.
   - Record delayed/fenced receipts exclusively in append-only `delivery_receipt_evidence` (`record_late_delivery_evidence()`) enforcing worker, generation, and recipient integrity without bypassing fencing; return explicit `late_evidence_failed` if persistence fails and redact secrets (`redact_secrets()`) before any DB write.
   - Keep `HermesCliTransport` strictly `shell=False` using `resolve_hermes_executable()` (`PATH` or trusted venv `Scripts/`). Keep `run_shadow()` zero-side-effect.

## M4 Hermes integration

- The historical M4 milestone is shadow-only. Current releases keep both cron delivery lanes local, provision paused, and use the Hermes scheduler and host inference facade; only explicit M6 authorization may enable separate transport.
- Scheduled reviews require a verified owner link and explicit direct-command enrollment. Give the model the verified preview and minimal descriptors for the claimed generation. Shadow review outcomes never call a transport; live review must pass M6 authorization and M3 delivery fences.
- Preserve the Bridge journal when a worker crashes. Fence model completion with a generation and lifecycle versions. Keep retry times internal and monitor stdout canonical.
- Defer legacy owner dispatch recovery that would set a real cooldown. Preserve existing Astakos Memory and Hermes Autonomous data and settings during development and testing.

## M5 automatic detection

- Keep opt-in ceilings off by default. A verified owner grant, source/channel scope and policy epoch must authorize auto creation and enrollment.
- Restrict candidate discovery to committed hints and bounded, structured projections. Keep raw fact prose and Curator log reasons out of candidate state and diagnostics.
- Persist candidate changes, automatic enrollment and cursor advancement atomically in Bridge SQLite. Use synthetic beta.5 and beta.6 envelope replay and exercise the real Hermes integration with mocked inference.
- For a strict date-only `followup_v1.start_at`, store a permitted policy recheck or a precise explicit recheck/ETA before the event date alongside a policy-only `event_policy_expiry` boundary enforced in `SendGate` and `PreSendVerifier`. Bound pre-cutoff quiet-hour searches by the cutoff using active `SendGatePolicy` quiet hours, handle skipped local midnights safely, atomically reconcile/hold managed follow-ups on source changes, and reclassify only tracked cases under `deterministic_v5` without backfill. Prefer an explicit recheck to ETA; ambiguous secondary anchors must remain proposals.
- Natural `outcome_checkin` items require owner responsibility, `user_private` visibility, a stable `episode_key`, and `show_notification_questions: true`. When regular items are eligible, one due check-in may piggyback into the regular review batch; when no regular item is eligible, due check-ins run through the deterministic zero-LLM standalone `ReviewQueue` path (`batch.deterministic=True`, strictly `outcome_checkin`-only) under the exact same M3/M6 consent, grant rotation, reservation, `SendGate`, `PreSendVerifier`, quiet-hour, cooldown, and `uncertain_sent` fences.
- Manual bridge_create must not compete with an active owner automatic creation/enrollment grant by default. Preserve explicitly requested manual_override as unenrolled, reject impossible hard-deadline/recheck combinations on create, owner edits and enrollment, and do not infer deadlines from ETA or prose.
- Follow multi-revision updates only along bounded reciprocal single-parent lineage; episode aliases are not lineage. For a confirmed terminal candidate, rebind and close atomically with CAS and lease fencing, without requiring the obsolete scheduling field. Upgrade recovery is restricted to already tracked managed needs_recheck cases under the current grant/epoch; preserve restore and ambiguous-lineage holds.
- Preserve the Windows bootstrap workaround and delivery barriers.
- bridge_confirm_schedule verifies only the exact current-turn explicit Memory scheduling receipt (ID and revision), and may perform one bounded ordinary candidate reconciliation pass under existing grants. It requires available remaining send capacity (`sends_count < max_sends`) and no pending restore-divergence hold before returning `enrolled`, never increases send budgets outside the verified rearming path, and reports `unscoped_facts_not_enabled`, `max_sends_reached`, or `restore_divergence_hold` cleanly. Never use it to create authorization or send a notification. Support native deferred tool discovery without modifying Hermes core.
- For interactive Bridge tools (`bridge_create`, `bridge_update`, `bridge_resolve`, `bridge_cancel`), verify the paired Memory turn verdict across verified linked Telegram, WhatsApp and Desktop/local DMs (missing paired `batch_confirmation` verdict fails closed, so upgrade Astakos Memory before Bridge); register tools with `default_platforms=(*CHANNELS, "cli", "local", "desktop")` so Hermes `Platform.LOCAL` surfaces (Desktop `gui`, Mobile `webui`, CLI/TUI) expose them; keep `/bridge` admin slash commands, live delivery consent and M5 grant management restricted to their existing Telegram path. Desktop may verify a same-turn shared Memory schedule receipt under the existing configured delivery grant without sending or changing grant policy. Keep host-approved atomic Memory changes separate from Bridge enrollment, and do not bypass the receipt fence. Preserve the authenticated standalone slash-command path.
- Verified explicit owner rechecks may add one allowance within the existing lifetime ceiling, with exact recipient/receipt/lineage evidence; keep cooldown, quiet hours, max sends and delivery fencing independent.

## M6 live delivery

- Require both the profile ceiling and explicit consent from the linked Telegram DM. Check the current consent and policy again immediately before transport.
- Consume the review generation once via CAS, then use M3 reservations, attempts, receipts and quarantine. Keep Autonomous cooldown diagnostic and cron output local. See [M6 live delivery](docs/M6_LIVE_DELIVERY.md).
- Standing delivery remains an explicit separate owner opt-in with a disabled-by-default continuous ceiling. Rotate its grant nonce at the final checkpoint CAS; never reuse an old review grant or loosen quiet hours, owner cooldown, per-item send limits, reservations or uncertain-delivery fencing.

## Verification

Set `ASTAKOS_MEMORY_REPO` to an isolated compatible Memory checkout or install that dependency in the test environment. Resolve the declared Windows tzdata dependency before testing. Run the full unittest suite on system Python 3.14.10 and on the Python 3.14.9 venv of the **running** Hermes gateway. Discover the venv from the gateway process. Run the actual Hermes API cases under the Hermes interpreter with `BRIDGE_TEST_HERMES=1` and `HERMES_HOME` set to a disposable home before importing Hermes.

```powershell
& $SystemPython -B -m unittest discover -s tests -p "test_*.py" -v
$env:BRIDGE_TEST_HERMES = "1"
$env:HERMES_HOME = $DisposableTestProfile
& $HermesPython -B -m unittest discover -s tests -p "test_*.py" -v
git diff --check
```

Use synthetic storage and mocked inference and transports. Keep work on its feature branch pending independent review. Installation requires separate approval.

## Distribution

The repository-root plugin.yaml, __init__.py, and astakos_capabilities.json mirror the existing manual integration entrypoint, manifest, and capability contract. Keep all three pairs identical and validate them in an isolated Hermes environment. `astakos_capabilities.json` (`contract_version: 1`) versions Bridge's DB schema and safety/read-only consumer contracts (`verified_dedup_safety`, `authoritative_policy_status`) independently of the Bridge package release version; do NOT place custom capability metadata under Hermes's reserved `capabilities` key in `plugin.yaml`. Bump a capability version only on a genuinely breaking contract change (which legitimately requires Memory/Explorer upgrades). The root candidate is not a one-click catalog release: launcher provisioning, public API migration and clean dependency validation remain separate gates. CI pins an immutable compatible Memory commit SHA (`PAIRED_MEMORY_SHA`) and runs both compatibility and paired suites on Linux and Windows; Hermes-only tests still require a separately prepared host.

The development integration has six Bridge tool schemas. Do not treat the older beta.9 release pin in offline CI as proof that current paired reminder changes were exercised; the paired matrix must also use an immutable compatible Memory SHA containing the intended integration. Check the actual pin before release.
