# Installation: v0.1.0-rc.13

This independent community pre-release requires a compatible Hermes runtime, Python 3.11–3.14, the paired Astakos Memory build (`v0.2.0-rc.25` recommended; `v0.2.0-rc.18` compatibility verified in CI; install and upgrade Memory first — agent write tools require the paired Memory `batch_confirmation` module and fail closed on older builds, while cron/shadow/slash commands remain compatible with `beta.5`–`beta.9`), and Astakos Memory Explorer `v1.0.0-rc.7`. Marketplace admission has not occurred; the release requires manual setup.

## 1. Prepare

Check out the exact v0.1.0-rc.13 release. Select the intended Hermes profile and discover its actual Python and CLI executables. Verify IANA timezone data (on Windows, the runtime needs `tzdata`). Back up the profile config and SQLite databases, and stop active workers before copying code. Use only a verified linked owner's personal Telegram DM.

```bash
git clone --branch v0.1.0-rc.13 https://github.com/alexneverland/astakos-followup-bridge.git
cd astakos-followup-bridge
```

## 2. Install and start safely

Follow steps 1–8 of the [manual installation guide](M4_ROLLOUT.md) for the self-contained package layout, local script launchers and paused cron provisioning. Merge the [configuration example](../integration/hermes/config.example.yaml) without replacing existing plugin entries. Keep automatic and live ceilings false initially. Verify `/bridge diagnostics` in the linked DM and the denied response from an unlinked route. After an isolated smoke test, set `cron_enabled: true` and resume only the recorded Bridge job. Cron output stays local.

## 3. Opt into automatic tracking

In the chosen profile settings explicitly enable the intended ceilings (detection, creation, enrollment; unscoped facts only if intended). See [M5 architecture](M5_ARCHITECTURE.md). Then in the verified linked DM opt into the desired level using `/bridge auto enable detect`, `/bridge auto enable create` or `/bridge auto enable enroll`. Check `/bridge auto status`. Test with a fictional pending item and inspect its state after a scheduled tick. Do not manually create a parallel memory or follow-up for normal conversational capture. Explicit owner-task reminders are channel-neutral and owner-private, so linked Desktop/Telegram memory stays shared. To enroll them automatically, opt into `automatic_include_unscoped: true` in the profile and obtain the corresponding owner grant. This covers eligible unscoped owner facts, not just explicit reminders; leave it false if that broader scope is not intended. With it disabled the reminder may be committed in Memory, but Bridge returns `not_enrolled / unscoped_facts_not_enabled`. No silent scope change or parallel timer is performed.

## 4. Optional live delivery

When shadow review is verified, follow [M6 live delivery](M6_LIVE_DELIVERY.md) for the one-attempt pilot. Continuous mode is a separate explicit opt-in after the pilot. Review and quiet-hour/cooldown gates still apply. The linked DM command `/bridge live status` reports the active mode. Turning off consent does not undo an in-flight send.

### Natural outcome check-ins (`outcome_checkin`) configuration

To enable natural post-event and ongoing-situation check-ins (including the standalone zero-LLM path when no regular Bridge item is eligible):

- Enable the automatic ceilings: `automatic_detection: true`, `automatic_creation: true`, `automatic_enrollment: true`, and grant `/bridge auto enable enroll` in the linked Telegram DM (also set `automatic_include_unscoped: true` when Astakos Memory uses `shared_owner_channels: true`).
- Set `automatic_recheck_hours.outcome_checkin` to whole hours `1..720` (for example `24`).
- Enable `show_notification_details: true` and `show_notification_questions: true` (required for `outcome_checkin` rendering and admission).
- For live sends (instead of shadow mode), also set `live_delivery_enabled: true` (and `continuous_delivery_enabled: true` for standing mode) and record an explicit linked-Telegram M6 live consent grant.
- Optional post-event check-ins for past-dated events (`automatic_post_event_outcome_checkin`) default to `false` (leaving existing `m5_policy`/`m6_live` consent fingerprints unchanged). Enabling it appends `"post-event-outcome-checkin-v1"` to the consent fingerprint and requires fresh explicit owner consent.
- Optional adaptive outcome check-in delays (`automatic_adaptive_outcome_checkin`) default to `false` (leaving existing `m5_policy`/`m6_live` consent fingerprints unchanged). Enabling it appends `"adaptive-outcome-checkin-v1"` to the consent fingerprint, requires fresh explicit owner consent, and lets Bridge honor validated Curator `followup_v1.checkin_delay_hours` (`1..48`) after the event end or observation with automatic fallback to `automatic_recheck_hours.outcome_checkin`.

When regular items are eligible, one due `outcome_checkin` can join the regular review batch. When no regular item is eligible, due `outcome_checkin` items run through the deterministic zero-LLM standalone path (`batch.deterministic = true`, rejecting mixed batches fail-closed) with zero extra LLM calls, while preserving `SendGate` (quiet hours, cooldown, `max_batch_size`, 48-hour `event_policy_expiry` window, `max_sends=1`, `LIFETIME_MAX_SENDS`), M6 grant rotation, M3 reservations, the 10-point `PreSendVerifier`, and `uncertain_sent` quarantine.

## 5. Stop or roll back

### Safe upgrade sequence for already-confirmed commitments after consent-epoch reconciliation

Bridge `v0.1.0-rc.12` reconciles eligible active M5 follow-ups whose stored `bridge_m5_grant` belongs to an older consent epoch. If an already-confirmed commitment is still `active`/`committed` in Memory with a past-due `next_eval_at_utc`, reconciling its grant on the first `rc.12` tick can cause `ReviewQueue.wake()` to surface it as an overdue review and queue a notification.

When upgrading with any such commitment (requires separate explicit owner approval before any production change):

1. Pause the Bridge cron job and create consistent backups of both SQLite databases.
2. Upgrade Astakos Memory (`v0.2.0-rc.24`), Follow-up Bridge (`v0.1.0-rc.12`), and Memory Explorer (`v1.0.0-rc.6`).
3. Before resuming Bridge cron, resolve the already-confirmed commitment via an authorized, owner-approved Memory update (`status=completed`, `verification_state=user_confirmed`) — never directly edit SQLite or fabricate receipts.
4. Resume the Bridge cron job so the first `rc.12` tick transitions the follow-up cleanly to `completed` / `confirmed_completion` with zero notification.

Use `/bridge live off` and `/bridge auto off` for the corresponding grants. Pause only the Bridge job and disable its config ceilings for maintenance. Preserve its journal. Follow [rollback instructions](M4_ROLLOUT.md), accounting for current schema v6. Never overwrite another profile's data or remove the Autonomous job. After enabling verified automatic resolution in Memory, run the Memory lifecycle rollback gate before returning to rc.9 or earlier. Those versions cannot enforce explicit suppression on existing manual bindings. Keep the compatible Bridge and preserve live databases if the gate blocks the downgrade.

## Development vs installation

The release's manual layout assembles the Python package beside the plugin entrypoint, manifest, and capability contract (`astakos_capabilities.json`). Installing only the integration subdirectory is insufficient, and the Python wheel alone does not contain `plugin.yaml` or `astakos_capabilities.json`. Starting with `v0.1.0-rc.13`, the source distribution (`astakos_followup_bridge-0.1.0rc13.tar.gz`) includes `MANIFEST.in` packaging for `plugin.yaml`, `__init__.py`, `astakos_capabilities.json`, `integration/hermes/astakos-followup-bridge/{plugin.yaml,__init__.py,astakos_capabilities.json}`, `integration/hermes/scripts/bridge-*.py`, and `astakos_followup_bridge/*.py` (including `capabilities.py`). Copy `plugin.yaml`, `__init__.py`, and `astakos_capabilities.json` together with `astakos_followup_bridge/*.py` into `$ProfileHome/plugins/astakos-followup-bridge/` so Memory and Explorer can negotiate compatibility without release-version allowlist updates. A breaking change to `contract_version`, schema versions, or a capability contract version requires upgrading the corresponding consumer plugins. A clean catalog-compatible distribution and documented public API migration remain future work.

The development branch also contains a repository-root manifest and entrypoint for distribution validation. They are kept in parity with the manual deployment files. The root is not yet a supported one-command installer: manual script provisioning and the consent steps above are still required.


## Lifecycle suppression and legacy rollback

Memory lifecycle deduplication can preserve suppression and lifetime episode
lineage without recording owner acknowledgment. Bridge v0.1.0-rc.9 can
recognize those fields and decline enrollment or rearming.

Before switching to Bridge v0.1.0-rc.8, stop every Gateway, Memory, Bridge and
Explorer writer. Follow the [Memory lifecycle downgrade
gate](https://github.com/alexneverland/astakos-memory/blob/main/docs/BACKUP-AND-ROLLBACK.md#legacy-lifecycle-downgrade-gate)
using the newer Memory installer and the current checkpointed database. Exit
code 2 blocks the downgrade. Keep the suppression-capable Bridge code when
blocked. Retain the current SQLite files, consent and lifetime send counters
during a compatible code-only rollback. Switching to an earlier database copy
would discard newer delivery history.
