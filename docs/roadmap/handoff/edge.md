# Handoff from the edge track (anti-DPI relay and TCP carrier)

## X8 / D14-P7 — ACK thinning (精简确认包)

**State:** built, wired into the engine's slot, **off by default** (实验性). Its W2 gate (upstream packets −30 % in bulk
download, goodput ≥ −1 %) was not met everywhere in the container's labs (figures below), and the iOS-side batch size,
which decides the gain, can only be measured on a device.

**Go API (for `core/mobile/experimental.go`, WP-APP, same package `mobile`):**

```go
ackThinning.Store(on) // takes effect from the next connection (session); WireGuard carriers only, never HY2
```

No exported function is added by the edge track; the app track owns the exported switch it puts on the page.

**UI (实验性功能 page, one row):**

- Title: 「精简确认包（实验性）」
- Footnote: 「下载时把同一批里被后一个确认包覆盖的纯 TCP 确认包去掉，减少上行包数。不延迟、不改变顺序、不影响加密。只在
  实验室用 Linux 和 gVisor 测过：上行包数减少 0–34%，下载速度不变；对真实网络和识别系统的效果未经验证。下次连接时生效。」
- Default: off. Not offered for HY2 profiles (no effect there).
- Low Data Mode: no change (it only removes packets).

**Measured (container, not a device):**

| Lab | Cells | Goodput | Upstream packets per MB |
|---|---|---|---|
| Linux kernel sender and receiver, CUBIC and BBR (`internal/ackthin/lab_linux_test.go`, tag `ackthinlab`), median of 3 pairs, 8 s | 20 ms/100 Mbit, 60 ms/50 Mbit, 60 ms 5↑/50↓, each also with 200 µs per-batch service time | unchanged (−0.3 % … +0.0 %) | −4 % … −34 % (mean batch 1.3–2.3 packets) |
| gVisor client in the BENCH7 harness (`wg/ackthin_perf_test.go`) | HTTPS/3 clean, 60 ms/50 Mbit, asymmetric, 1 % loss | unchanged within noise | ≈ 0 %: gVisor already sends few ACKs and the batches are single packets |

**Device gate (not run):** on the oldest supported iPhone, a 30 s download with the row on and off: 「本次连接」 upstream
packets and download speed; also the batch size the extension receives from `readPackets` during a download.
