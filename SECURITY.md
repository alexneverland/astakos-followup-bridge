# Security policy

Report suspected authorization bypasses, data leaks, replay or unintended deliveries privately to the maintainer via GitHub private vulnerability reporting if enabled, or private contact via GitHub. Do not publish real profiles, identifiers, credentials, database snapshots or exploit details. Provide synthetic reproductions and the exact plugin and Hermes versions.

## Security boundaries

- Shadow mode is the default. Automatic detection, creation, enrollment and live ceilings are disabled until configured; verified owner consent is separate.
- Bridge's registered agent mutation tools require an ordinary-turn verdict from the active paired Memory plugin. A grouped, unresolved or unavailable verdict denies the mutation. Authenticated owner slash commands are a separate operator path.
- Bridge reads Astakos and Autonomous through read-only database clients and writes its own scoped journal. It validates source revisions, current grants, recipient identity and lease/reservation state before a live dispatch.
- The configured inference provider may receive bounded authorized review previews. Telegram receives a notification only through an eligible authorized live transport. Review and provider routing depend on the host installation.
- Regex secret detection is defense-in-depth, not guaranteed redaction. The two databases and external RPC do not participate in one atomic transaction. An already authorized/in-flight send can complete after revocation. Ambiguous delivery is held, not automatically resent.
- Bridge and Autonomous run independently. Their cooldowns do not constitute a shared exactly-once guarantee.
- This is a community pre-release, without independent security certification. See [live controls](docs/M6_LIVE_DELIVERY.md), [rollout and rollback](docs/M4_ROLLOUT.md), and [repository invariants](AGENTS.md).

To stop future Bridge dispatches, use the linked owner DM command `/bridge live off` or disable the profile live ceiling. Pause the Bridge cron job if investigation is needed. Preserve the journal and backups.
