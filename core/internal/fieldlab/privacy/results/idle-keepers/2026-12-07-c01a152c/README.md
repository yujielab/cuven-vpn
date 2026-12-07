# Idle-keeper byte gate at agile c01a152c (n=3 per condition, interleaved)

Solomon HTTPS/3, 平衡, IP mode, privacy.Measure. The idle window is 600 s from 60 s after connect. The runs alternate OFF, ON, OFF, ON, OFF, ON.

Each run's stamp.json gives:
- the build revision (c01a152c);
- the SHA-256 of experiment.patch: the test-only init that calls wg.EnableIdleKeepers(true) when FIELDLAB_IDLE_KEEPERS=1, plus its env passthrough;
- the SHA-256 of the test binary and of the capture.

Keepers and cover are both encrypted, so they can't be told apart on the wire. The figures are all idle bytes and exchanges. Radio-on = Σ(exchange duration + 5 s).

| median (range) | OFF | ON |
|---|---|---|
| exchanges/h | 534 (510–564) | 180 (174–192) |
| idle KB/min, both ways | 2.36 (2.34–2.47) | 1.27 (1.24–1.31) |
| packets up / down | 125 / 120 | 63 / 56 |
| biggest burst, packets | 8 (7–9) | 8 (8–9) |
| radio-on, s per 600 s | 447 (428–474) | 151 (146–161) |

**Gate (medians): passes.** ON sends fewer idle bytes than OFF, and wakes drop. No run differs from the others in its condition by 2× or more. No rekey cover burst above 9 packets appeared in any run.
