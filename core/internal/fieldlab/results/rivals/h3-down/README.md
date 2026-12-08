# In-tunnel HTTP/3 download: rival rows after the proxy-bypass fix (DIAGNOSTIC, n=10)

Status: diagnostic. It shows the bypass is fixed and gives first numbers. The full run the lead specified (every loss
path, two burst-loss paths, n=20 with fresh seeds, a shipped-configuration row, workload arms, in-run proxy proof)
was started and stopped for the weekly pause before any pass finished; see docs/research/HANDOFF-efficiency.md.
The rows' mode labels in this file's JSON predate the label fix in 814fc5f (they describe the TCP cells).

These rows replace every earlier "inner QUIC (HTTP/3) download" number for a proxy row. Before commit 538edd6 the
harness's QUIC client wrote straight to the origin and never crossed the proxy (speed/udp.go; regression test
`TestH3DownloadCrossesProxy`), so Hysteria 2 read the bare line: 19.20 Mbit/s clean, about 0.6 at 10 % loss.

## Run

- Cell: `speed.H3DownCell` through `TestUDPCells` (core/internal/fieldlab/configs/speedrows).
- Checkout: the test binary was built at 9d8be33 (dev 314acd61 plus the harness fix 538edd6 and its tests); the
  scorecard's commit field reads a3256a1 because the prototype commit landed while it ran. Neither touches the cell.
- When: 2026-12-08 04:17–04:45 UTC. Host: one 4-CPU x86 session container (Intel Xeon 2.30 GHz), nothing else running.
- Paths: 20 Mbit/s, 80 ms RTT, 0 % loss; and the same with 10 % random loss both ways.
- n = 10 kept runs per row, rows interleaved by run index and seed, 20 s window after the warm-up, sender set cubic.
- Rows: Solomon HTTPS/3 (dev defaults, the reference); hysteria2-bbr and hysteria2-brutal, hysteria app/v2.14.0
  built from source at commit c2b181e0 (the versions.txt pin; this build's binary SHA-256 4d0e564af39298ff092868127ccadc1ac21ba4e86dcf98d3b61162d13d282766).
- Pinning: bridge on CPUs 0,1; all rows on CPUs 2,3.

```
CUVEN_FIELDLAB=1 FIELDLAB_BIN=<dir with hysteria> CUVEN_FIELDLAB_UDP_CLEANPATHS=1 \
  CUVEN_FIELDLAB_PATHS="0 % loss, 80ms" CUVEN_FIELDLAB_CELLS=h3 CUVEN_FIELDLAB_RUNS=10 \
  CUVEN_FIELDLAB_SECONDS=20 CUVEN_FIELDLAB_SENDERS=cubic \
  go test -tags "fieldlab advlab" ./internal/fieldlab/configs/speedrows -run '^TestUDPCells$' -count=1 -v
```

## Result (Mbit/s, mean and 95 % interval; per-run values in the JSON)

| Path | Solomon HTTPS/3 | hysteria2-bbr | hysteria2-brutal |
|---|---|---|---|
| clean 20 Mbit/s 80 ms | 14.45 (13.76–15.13) | 16.90 (16.68–17.13) | 17.59 (17.55–17.63) |
| 10 % loss 20 Mbit/s 80 ms | 10.36 (7.81–12.91), median 11.28 | 0.36 (0.34–0.39) | 0.36 (0.34–0.38) |

Per-run values:

- clean, Solomon: 13.07 15.40 15.03 15.32 14.83 12.83 14.93 14.84 15.40 14.36 12.91 (11 runs; three sit near 13)
- clean, hysteria2-bbr: 16.88 16.99 17.05 16.98 17.13 17.03 16.97 16.99 16.97 16.03
- clean, hysteria2-brutal: 17.61 17.61 17.43 17.61 (one failed run) 17.61 17.61 17.61 17.61 17.60 17.61
- 10 %, Solomon: 11.69 0.34 11.17 11.27 11.90 12.33 12.14 11.29 10.57 10.88 (one run at 0.34)
- 10 %, hysteria2-bbr: 0.32 0.31 0.41 0.37 0.40 0.35 0.36 0.40 0.37 0.33
- 10 %, hysteria2-brutal: 0.36 0.32 0.36 0.41 0.37 0.35 0.36 0.38 0.34 0.35

CPU while downloading on the clean path (per-process /proc samples, share of one core): hysteria client about 23 %,
server about 22 % at 17 Mbit/s; Solomon client about 24 %, relay about 22 % at 15 Mbit/s. With the bypass the
hysteria processes read 0.01 %.

TUIC is not a row of TestUDPCells, so there is no TUIC number here.
