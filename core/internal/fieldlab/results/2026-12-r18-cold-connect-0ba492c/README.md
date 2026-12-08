# r18 cold connect: the speculative first flight (lab, 2026-12-08)

Commit 0ba492c (code as f748861; the later commit changes tests only). One 4-CPU session container, nothing else
running. Solomon rows:

- `标准`: `obf:1,transport:0,cc:0,ref:1`
- `标准-spec`: the same plus `env:CUVEN_SPECULATIVE=1,env:CUVEN_SPECULATIVE_GRANTED=1,relay:-tcp-termination-speculative`
- `标准-spec-旧中继`: the client switches on, the relay flag off (the app's bit is stale, or the relay is older)

| Directory | Command |
|---|---|
| `connect-n10` | `cuven-matrix -n 10 -paths clean,rtt150,loss3 -measures connect -rivals tuic-v5,wireguard,hysteria2-bbr` |
| `loss3-n30` | `cuven-matrix -n 30 -paths loss3 -measures connect -rivals tuic-v5` (the n=10 loss cell does not decide) |
| `cost-page-n3` | `cuven-matrix -n 3 -paths clean -measures down,cost,page` (a regression check, not a result) |

No run was void and no bridge-lag override was needed. `first-flight-shape.txt` is
`CUVEN_SPEC_SHAPE=1 go test ./wg -run TestSpeculativeFirstFlightShape -v`: the UDP payload sizes an on-path observer
sees in a cold connect's first 350 ms, switch off and on (in-process relay, 100 ms round trip, 20 openings per arm,
obfuscation off; not the lab bridge).
