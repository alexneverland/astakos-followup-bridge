# M5 compatibility benchmark

The corpus in `tests/fixtures/m5_curator_benchmark.json` contains 51 synthetic cases. The benchmark replays mock responses through the **real Astakos Memory (`v0.2.0-beta.5` / `v0.2.0-beta.4`) curator parser, operation validation, SQLite commit and Bridge detection**, with a synthetic embedder and socket connects blocked. Each case has an isolated profile. Its UPDATE fixtures replay an original ADD before the scored update. This tests the output contract and downstream recognition for this corpus. It provides **no** live-curator LLM recall estimate.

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

Reproduce with `python -B -m tests.test_m5_benchmark`. The command prints case IDs, languages, operation statuses, decision codes and aggregate metrics. Candidate classification makes zero provider calls.

### Astakos Memory `v0.2.0-beta.5` `followup_v1` compatibility note

Astakos Memory `v0.2.0-beta.5` adds optional `structured_value.followup_v1` emission to the existing curator call (`0` extra LLM calls). In the companion mocked `followup_v1` contract replay (`astakos-memory` `tests/test_curator_followup_v1.py`, `BridgeM5CompatibilityBenchmarkTests`), mocked `followup_v1` outputs cover `29/29` pending cases (`21` enrolled, `8` proposed, `0` missed, `0` false positives) over this frozen 51-case corpus. That replay verifies end-to-end schema and Bridge adapter compatibility rather than live LLM recall on unmocked user turns.
