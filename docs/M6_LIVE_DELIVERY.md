# M6 pilot and standing live delivery

The configured Hermes profile keeps cron output local. An approved SEND from the existing review may call the M3 transport separately. Only the linked owner’s personal Telegram DM is eligible.

| Active Autonomous v0.7.2 | Bridge |
|---|---|
| Personal Telegram DM, groups off, Europe/Athens | Same configured DM, verified against Astakos owner links. Europe/Athens default. |
| Quiet 23:00–08:00, cooldown 90 minutes | Defaults are the same, but the Bridge can independently configure quiet hours and cooldown. A zero cooldown removes the owner-wide time interval, not delivery fencing. Autonomous overlap and counterfactual holds are diagnostic. |
| One DM, up to 3 topics and 6 nonblank lines. The review prompt asks for short owner-language messages. 1,200 characters is the stored-text cap. | Same topic and line limits, isolated by verified destination and fact scope. A deterministic Greek/English summary starts with `Astakos ·` and enforces a 1,200-character outbound cap. |
| Send schedules a revisit after 24 hours. Silent checks back off 1, 2, 4 and 7 days, or use a specified snooze. Repeated notifications need new information. | Live skips use 1, 2, 4 and 7 days. Review snooze remains 15 minutes to 24 hours. An automatic item starts with one send allowance. Verified explicit owner rechecks can add one allowance under the existing lifetime ceiling. Confirmed source closure is reconciled. |
| Feedback in a 30-day window mutes the motivation category after one annoyed or three ignored. Later conversation supplies accepted, useless and other feedback. | Owner commands mute/unmute Bridge categories and resolve/cancel items. Review has authorized fact evidence and a preview. Automatic conversation-feedback scoring and timed auto-mutes are outside this pipeline; explicit verified owner rechecks are supported. |

Review consumes SEND once with the existing generation and row-version CAS. The M3 runner only considers the approved IDs and rechecks the reviewed row on lease acquisition. Immediately before transport it revalidates the source revision, event-policy expiry, dependency, reservation, recipient, current owner link, live permission, and any M5 grant and enrollment. An uncertain RPC result is quarantined. Turning live off blocks subsequent dispatches. A Telegram RPC already in flight may still complete.

The pilot permits one outbound DM attempt per activation. The final dispatch CAS spends it against the current review generation. A failed or uncertain transport still spends the attempt. After exhaustion, `live on` alone leaves the pilot in shadow. Starting another pilot requires `live off` then `live on` from the linked DM.

## Standing live mode (dev10+)

The successful one-DM pilot can be followed by a separate standing authorization. The profile must explicitly set both `live_delivery_enabled: true` and `continuous_delivery_enabled: true`. From the linked owner DM, `/bridge live continuous` grants future eligible dispatches. A prior pilot grant does not silently become standing consent; setting the new ceiling changes the policy fingerprint. `/bridge live on` still starts a one-attempt pilot when no current standing grant exists. Repeating the standing command is idempotent.

Every final transport attempt still requires a fresh review generation, current row versions, valid owner and source scope, owner reservation, quiet hours and Bridge cooldown. The final CAS rotates the standing token rather than exhausting it, fencing replay of the captured grant. Automatic items begin with `max_sends=1`; only a verified new owner-requested explicit recheck may add one allowance under the M5 lifecycle rules. Failed or uncertain delivery retains the existing M3 handling; an ambiguous attempt is quarantined and is not automatically resent. Independent later eligible items may be reviewed without a new grant. No additional recipients, channels or new model calls are introduced solely by the standing authorization. Autonomous remains independent.

`/bridge live status` reports `continuous: true`, `mode: live`, and `pilot_remaining_dms: null` for standing mode. `/bridge live off` revokes consent. Turning either operator ceiling off blocks dispatch while disabled; to permanently revoke before later re-enabling settings, also use `/bridge live off`. The final pre-RPC race is unchanged: an already authorized/in-flight RPC may still complete. Old releases do not recognize a standing token.

## Enable or stop after approved installation

1. In the linked Telegram DM, cancel any identified active test item with `/bridge cancel ID`. Its history stays available.
2. In the intended Hermes profile run `hermes config set plugins.entries.astakos-followup-bridge.settings.live_delivery_enabled true`. Leave `shadow_mode: true` to retain local cron output.
3. From the linked DM run `/bridge live on`, then `/bridge live status`, for a one-DM pilot. After a successful pilot and separate approval, run `hermes config set plugins.entries.astakos-followup-bridge.settings.continuous_delivery_enabled true` and `/bridge live continuous`, then verify `/bridge live status`.
4. To stop dispatch, run `/bridge live off`. For an operator-level stop, run `hermes config set plugins.entries.astakos-followup-bridge.settings.live_delivery_enabled false`. Use `/bridge mute CATEGORY` and `/bridge unmute CATEGORY` for narrower controls. Use `/bridge resolve ID` to close an item after an owner-confirmed outcome.

## Optional delivery timing

The defaults remain 23:00-08:00 and 90 minutes for existing profiles. To opt in to
midnight-08:00 and no owner-wide cooldown, set the following integer values in
the Bridge plugin settings:

- quiet_start_hour: 0
- quiet_end_hour: 8
- cooldown_minutes: 0

Zero disables only the time-based owner cooldown. Due times, category mutes,
quiet hours, max sends, owner reservation mutex, receipt and uncertain-delivery
fences, and bounded batching remain enforced. Both the SendGate and the atomic
owner reservation use the same configured interval. Changing the gate policy
invalidates the prior live consent fingerprint; changing quiet hours also
invalidates the automatic policy grant. Reauthorize through the linked owner DM,
and review existing managed follow-ups under the new grant rather than assuming
automatic backfill. The scheduler still determines actual delivery latency.

## Optional conversational notifications

`show_notification_questions: true` requires `show_notification_details: true` and a fresh linked-owner live grant. The default is off. When permitted, Bridge uses the validated `notification_question` from the currently verified bound fact; older title-only facts use a short conversational check-in. Generic rendering remains the bounded fallback. The `Astakos ·` prefix remains for receipt-based contextual reply correlation. Explicit event times still come only from verified structured anchors.

The question is display-only: it does not change lifecycle, eligibility, scheduling, recipient, review-provider payload, or send limits. It adds no model call. Invalid or missing questions fall back safely. Rich details may reveal private information on a device; enable only with informed consent. After enabling, use `/bridge live continuous` (or the approved pilot command) from the linked Telegram DM, then verify `/bridge live status`.


## Responsibility boundary

For versioned follow-up envelopes, explicit `responsibility: owner` permits normal owner-facing classification, subject to all existing checks. Explicit `agent`, `unknown` or malformed values do not qualify; the pre-send verifier also denies delivery for a currently bound non-owner source. A tracked item reassigned to the agent is held by the existing revision-safe reconciliation path, not marked completed without evidence. Legacy envelopes lacking the field remain compatible; old records are not automatically relabelled. Independent owner-facing tasks and external replies still use Bridge. The host scheduler owns execution and reporting for agent jobs; Bridge does not infer a job outcome from its success flag.


### Contextual batch replies

For multiple items, the rendered notification includes numbered markers
(#1, #2, ...). Each successful receipt records its exact rendered position,
batch size, and normalized full-message SHA-256 digest (`message_sha256`) in
the existing immutable SENT event. No schema migration or additional private
prose is needed, and messages up to `max_message_chars` remain verifiable even
when `last_sent_summary` is truncated to 240 characters. A partial, truncated
or legacy unordered batch cannot establish contextual write authority in
Memory. Memory's optional numeric selection syntax remains available; newer Memory builds use the primary model's natural-language interpretation, structural evidence validation and one host-authorized confirmation of the exact ordered receipt. No independent auxiliary semantic vote or new Bridge AI call is required. The old unordered/partial receipt fail-closed boundary still applies.
Single-item notifications are unchanged (and also record `message_sha256` on
`SENT` events).

Grouped replies are confirmed and committed atomically by the paired Memory
provider. The Bridge agent tools read that provider's trusted turn verdict
before any mutation. The linked owner can independently use authenticated
Bridge slash commands for manual control, including `/bridge resolve ID`,
`/bridge cancel ID`, and `/bridge update ID ISO_TIME`. These commands are
independent operator actions. A confirmed Memory change does not enroll or send
a delivery. Bridge still runs its reconciliation, owner-grant and final
transport checks.

## Explicit schedule receipt verification (development)

The optional `bridge_confirm_schedule` tool can verify enrollment for the exact ID and revision returned by `astakos_schedule_reminder` in the same authorized Telegram turn or an explicitly linked Desktop/local owner turn for a shared fact (subject to the same receipt and owner checks). It can run at most one ordinary bounded candidate pass, never dispatches, never changes grants, and never increases send allowances outside the verified rearming path (`max_sends` exhausted returns `not_enrolled` with `max_sends_reached`; a restore hold returns `restore_divergence_hold`; an unscoped fact when `automatic_include_unscoped` is false returns `unscoped_facts_not_enabled`). Explicit reminders remain channel-neutral for the linked owner; enabling their automatic enrollment requires the existing unscoped-tracking opt-in, not a hidden channel restriction. Use the existing host tool registry if deferred. A result of `enrolled` confirms an active current follow-up with remaining send budget (`sends_count < max_sends`), not that any message has been delivered. The polling interval, quiet hours, current owner grant and delivery barriers still apply.
