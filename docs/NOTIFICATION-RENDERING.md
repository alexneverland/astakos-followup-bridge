# Display-only notification details

After all existing pre-send authorization, revision, hash, temporal, dependency
and send-gate checks, managed M5 follow-ups may acquire a transient display-only
subject from the verified bound fact's optional `followup_v1.notification_title`.
Only an owner-matching, user-confirmed pending envelope of the same category
is eligible. No raw fact prose or episode key is used. The existing generic
label remains the fallback for old or invalid titles.

An explicit `start_at` (or `event.start_at`) is displayed using the configured
gate timezone for precise offset-aware times; date-only values remain dates.
Ambiguous conflicting anchors or naive timestamps do not produce a displayed
time. ETA and recheck time are not substituted for the event.

The local preview and delivered message use the same deterministic renderer. Both the generic review projection and enriched display projection must fit the same batch. If optional details exceed the budget, use the generic message; the prefix counts toward the limit. Category aliases are normalized by the existing M5 resolver.
The existing review provider continues receiving the generic persisted labels,
not the new display title or explicit event detail. No extra inference call,
schema migration, additional scheduling policy, or autonomous changes are
needed. The existing notification journal records the bounded sent summary.

The title validator restricts length, characters, common instruction cues,
opaque strings, domains and recognized secrets. It is not a comprehensive
privacy classifier. Keep the existing owner/channel scope and review barriers.
Do not backfill old records automatically. Tests use fictional facts, mocked
inference and transport; a real owner chat and Telegram delivery remain
deployment smoke tests.

Example: `Astakos · Μια υπενθύμιση για «Παραλαβή βιβλίων — 11/12/2026, 10:35». Ισχύει ακόμη ή το τακτοποίησες;`
