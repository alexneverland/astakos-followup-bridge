# Installation: v0.1.0-rc.1

This independent community pre-release requires a compatible Hermes runtime, Python 3.11–3.14 and the paired Astakos Memory build (`v0.2.0-rc.1` or newer; install and upgrade Memory first — agent write tools require the paired Memory `batch_confirmation` module and fail closed on older builds, while cron/shadow/slash commands remain compatible with `beta.5`–`beta.9`). Marketplace admission has not occurred; the release requires manual setup.

## 1. Prepare

Check out the exact v0.1.0-rc.1 release. Select the intended Hermes profile and discover its actual Python and CLI executables. Verify IANA timezone data (on Windows, the runtime needs `tzdata`). Back up the profile config and SQLite databases, and stop active workers before copying code. Use only a verified linked owner's personal Telegram DM.

```bash
git clone --branch v0.1.0-rc.1 https://github.com/alexneverland/astakos-followup-bridge.git
cd astakos-followup-bridge
```

## 2. Install and start safely

Follow steps 1–8 of the [manual installation guide](M4_ROLLOUT.md) for the self-contained package layout, local script launchers and paused cron provisioning. Merge the [configuration example](../integration/hermes/config.example.yaml) without replacing existing plugin entries. Keep automatic and live ceilings false initially. Verify `/bridge diagnostics` in the linked DM and the denied response from an unlinked route. After an isolated smoke test, set `cron_enabled: true` and resume only the recorded Bridge job. Cron output stays local.

## 3. Opt into automatic tracking

In the chosen profile settings explicitly enable the intended ceilings (detection, creation, enrollment; unscoped facts only if intended). See [M5 architecture](M5_ARCHITECTURE.md). Then in the verified linked DM opt into the desired level using `/bridge auto enable detect`, `/bridge auto enable create` or `/bridge auto enable enroll`. Check `/bridge auto status`. Test with a fictional pending item and inspect its state after a scheduled tick. Do not manually create a parallel memory or follow-up for normal conversational capture. Explicit owner-task reminders are channel-neutral and owner-private, so linked Desktop/Telegram memory stays shared. To enroll them automatically, opt into `automatic_include_unscoped: true` in the profile and obtain the corresponding owner grant. This covers eligible unscoped owner facts, not just explicit reminders; leave it false if that broader scope is not intended. With it disabled the reminder may be committed in Memory, but Bridge returns `not_enrolled / unscoped_facts_not_enabled`. No silent scope change or parallel timer is performed.

## 4. Optional live delivery

When shadow review is verified, follow [M6 live delivery](M6_LIVE_DELIVERY.md) for the one-attempt pilot. Continuous mode is a separate explicit opt-in after the pilot. Review and quiet-hour/cooldown gates still apply. The linked DM command `/bridge live status` reports the active mode. Turning off consent does not undo an in-flight send.

## 5. Stop or roll back

Use `/bridge live off` and `/bridge auto off` for the corresponding grants. Pause only the Bridge job and disable its config ceilings for maintenance. Preserve its journal. Follow [rollback instructions](M4_ROLLOUT.md), accounting for current schema v6. Never overwrite another profile's data or remove the Autonomous job.

## Development vs installation

The release's manual layout assembles the Python package beside the plugin entrypoint. Installing only the integration subdirectory is insufficient. A clean catalog-compatible distribution and documented public API migration remain future work.

The development branch also contains a repository-root manifest and entrypoint for distribution validation. They are kept in parity with the manual deployment files. The root is not yet a supported one-command installer: manual script provisioning and the consent steps above are still required.
