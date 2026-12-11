# M5 compatibility benchmark

The corpus in `tests/fixtures/m5_curator_benchmark.json` contains 51 synthetic cases. The benchmark replays mock responses through the **real Astakos Memory v0.2.0-beta.4 curator parser, operation validation, SQLite commit and Bridge detection**, with a synthetic embedder and socket connects blocked. Each case has an isolated profile. Its UPDATE fixtures replay an original ADD before the scored update. This tests the output contract and downstream recognition for this corpus. It provides no live-curator recall estimate.

| Metric | Result |
|---|---:|
| Synthetic cases | 51 |
| Greek / Greeklish / English | 18 / 14 / 19 |
| Scored curator writes accepted | 51 |
| Pending ground truth | 29 |
| Recognized pending | 23 |
| Automatically enrolled with approved policy and sample delays | 19 |
| Proposed or needs clarification | 4 |
| False positives | 0 |
| False negatives from inadequate structured representation | 6 |

The structural misses are b16–b21. They contain a text-only job reply, a reply boolean without a typed pending state/schedule, an unsupported shipment status shape, a visit with only a weekday, a text-only applications-opening statement, and a bare date-level deadline. A confirmed upcoming delivery reschedule and a confirmed delivery completion were evaluated through real UPDATE handling. The active delivery was still the same case after rescheduling. The confirmed completion did not create a new open follow-up.

The benchmark includes quote, conditional and prompt-injection cases, including injection-like prose that carries a plausible pending object. The local negative check excluded those examples. This does not establish that every wrongly structured assertion from a curator can be identified. Useful or unnecessary real notifications and live-provider usage cannot be estimated from the synthetic shadow replay.

Reproduce with `python -B -m tests.test_m5_benchmark`. The command prints case IDs, languages, operation statuses, decision codes and aggregate metrics. Candidate classification makes zero provider calls. If the measured representation gap matters in a wider sample, the smallest next experiment is adding an optional `followup_v1` convention to the current curator invocation, with explicit approval and without a second inference call.
