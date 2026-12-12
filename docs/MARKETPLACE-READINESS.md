# Marketplace readiness

This is a work-in-progress engineering checklist, not a catalog submission.
The dev10 release remains a manually installed pre-release. The development
root now includes the same manifest and entrypoint as the manual integration,
with the Python package beside it. Root validation succeeds with the existing
dependencies. This alone does not provision script launchers or a cron job.

Remaining gates:

- Design supported, profile-scoped scheduler/launcher provisioning. The current
  cron adapter imports cron.jobs.create_job/list_jobs and delegates the firing
  profile environment bootstrap to hermes_cli.env_loader.load_hermes_dotenv.
  Prefer documented public APIs or operator CLI flows. Never load credentials
  independently, silently enable a job, or weaken profile identity checks.
- Replace or obtain a documented equivalent for
  gateway.session_context.bound_session_env; preserve attested DM actor/chat
  identity, owner links, cron exclusion and fail-closed behavior.
- Keep owner opt-in, quiet hours, cooldown, lease fencing and uncertain-delivery
  quarantine unchanged. Do not substitute unchecked model claims for identity.
- Test offline and on isolated Hermes hosts with synthetic fixtures. Validate
  the exact release tree with --install-deps in a clean environment; verify
  the real compatible Hermes version floor.
- Disclose read-only Memory/Autonomous access, local journal, provider review,
  explicit operator cron setup and authorized Telegram CLI delivery. No claim
  of independent certification or exactly-once network delivery.
- Only then submit a community entry with an exact commit SHA.

See the [upstream admission rules](https://github.com/NousResearch/hermes-agent/blob/main/plugin-catalog/README.md).
