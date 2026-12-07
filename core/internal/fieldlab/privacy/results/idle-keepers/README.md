# Idle keepers: exploratory, n=1, agile 7e5c4c58 + harness a431cd9 (+dirty), not for the README

These files come from the idle-keeper experiment agile requested. They are not table rows, and no README claim rests on them.

**Build:** claude/r16-agile at 7e5c4c58, with tlab's fieldlab harness from a431cd9 copied into that worktree. The run is recorded as +dirty because of that harness plus one test-only init:
- FIELDLAB_IDLE_KEEPERS=1 calls wg.EnableIdleKeepers(true) in the app engine's role.
- Nothing was committed to agile's branch.

**Row:** Solomon HTTPS/3, IP mode, app at 流量混淆 平衡, relay cuven-wg-relay -https3 at installer defaults (sha256 087a454ebc1e93366d7fbab801138fbd04a65c4ea4816ff460597a89018c896b, the same build in both runs). It uses privacy.Measure, exactly as in the privacy table.

**Windows:**
- connect episode: from the second session's start to +60 s
- idle: from start + 60 s, for 600 s, with no requests

An exchange is a run of packets less than 500 ms apart, in both directions. The JSON keeps every exchange (startMs, packets and payload bytes per direction).

| | keepers OFF | keepers ON |
|---|---|---|
| file | 2026-12-07-keepers-off.json | 2026-12-07-keepers-on.json |
| idle exchanges | 94 (564/h) | 49 (294/h) |
| median gap between exchanges | 6.0 s | 11.3 s |
| gap p10 / p25 / p75 / p90 / max | 1.6 / 3.2 / 9.2 / 11.3 / 14.0 s | 2.4 / 5.9 / 18.3 / 20.8 / 25.4 s |
| packets up / down | 137 / 132 | 261 / 261 |
| payload bytes up / down | 18.6 / 8.3 KB | 92.5 / 133.5 KB |
| largest idle burst | 9 packets | 133 packets (20.5 / 51.5 KB) |
| connect episode | 296 packets, 11 exchanges | 219 packets, 9 exchanges |

**Captures:** the pcaps stay out of git. Their SHA-256:
- OFF: d10e12eb91b28b1bb788935b941af21b904a59ef693bb0a3fa4a4c2c86ede712
- ON: cd346a180ab80d4c3e3957de69572dafa2b9c6f5d99760fbe17b59329d95a772

**Next:** a rerun at agile's fixed commit: n=3 per condition, OFF and ON interleaved, with a radio-on estimate (the sum of exchange durations plus a 5 s tail per exchange) next to wakes per hour.
