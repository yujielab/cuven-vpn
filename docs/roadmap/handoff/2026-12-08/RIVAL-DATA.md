# Rival data inventory (owner, SGT 12/8: 「保留对手数据避免重复测量」)

Rule: reuse before you measure. Measure a rival only when one of these holds:
(a) no matching cell exists;
(b) the existing data is listed below as invalid;
(c) the metric is host-sensitive (CPU, memory), so it must be paired in the same run on the same host. Then measure only the best rival.
Store every new rival row for reuse (see the end of this file).

Version pins for every rival row: core/internal/fieldlab/versions.txt. Build them with scripts/lab/build-rivals.sh; the build is not a measurement.
- hysteria v2.14.0 (BBR and Brutal)
- sing-box v1.14.7 (TUIC v5)
- wireguard-go b3bc704ef0ee
- xray v1.260327.0 (VLESS-Reality-Vision)

## Canonical (matrix harness, n=10, paired; 20 Mbit/s 80 ms unless noted)
1. Host A rivals on claude/r17-matrix, core/internal/fieldlab/results/matrix-final/a/.
   - Files: MATRIX.md, matrix-{clean,loss1,loss10}.json, settings.json.
   - Rows: hysteria2-brutal, hysteria2-bbr, tuic-v5, wireguard, vless-reality-vision.
   - Metrics: bulk up/down; connect cold, on-wire, launch-to-ready and warm; reconnect after a 10 s outage; page load p50/p95 (50 hosts); client and server CPU/GB; peak memory.
2. Host B rivals on claude/r16-dns, core/internal/fieldlab/results/matrix-final/b/rivals/<rival>/.
   - Paths: rtt300, loss3, udpblock. udpblock gives "no runs" for UDP rivals.
   - Done: hysteria2-bbr, hysteria2-brutal. Still running: tuic-v5, wireguard, vless.
3. Host C rivals on claude/r17-matrix, core/internal/fieldlab/results/matrix-final/c-rivals/.
   - Paths: rtt150 (partial), policed and bloated. Policed and bloated run after host A's Solomon re-run.
4. Solomon final-build rows (c4a50ce1, product code identical to 314acd61):
   - claude/r17-matrix, matrix-final/a-solomon/ (clean partial);
   - claude/r16-dns, matrix-final/b-solomon/ (loss3 partial).

## Other rival measurements (labelled)
5. Real-time UDP app loss, shield lab: HY2 18.6–18.8 % at 10 %/80 ms, n=3. claude/r16-shield-udp, docs/roadmap/handoff/shield-lossy1.md. Valid: it uses the WriteTo path.
6. In-tunnel HTTP/3 download (speed.H3DownCell), HY2 rows: INVALID before fix 538edd6 (SOCKS bypass bug). CANONICAL corrected rows n=10: claude/r18-fable-efficiency@5f0dd9f core/internal/fieldlab/results/rivals/h3-down/ (clean HY2-bbr 16.90, brutal 17.59; 10 % loss 0.36/0.36). Lead verification pending.
7. Client CPU/GB, no-offload WireGuard and HY2 v2.14.0 / 2.7.0, n=6: claude/r18-fable-efficiency, docs/research/R18-efficiency.md §1. These are host-specific.
8. Blocking cells: claude/r18-fable-stealth, core/internal/fieldlab/probe/results/2026-12-08-r18-transport-diversity.md.
   - Rows: HY2 with obfs OFF, VLESS-Reality and plain H3, under the QUIC-Initial block and a TCP block.
   - Known unfair: Salamander off, an all-SNI block, no residual cell. Replace these with r18 robustness's fair cells.
9. Classifier separability: claude/r16-tlab, docs/research/2026-12-07-classcell-solomon-vs-h3.md. HY2+Salamander vs plain H3, AUC 1.000. Raw traces (HY2+Salamander, plain H3, n=100): claude/r16-tlab core/internal/fieldlab/results/rivals/classcell-traces/ (2d3de6ad), canonical.
10. Outage stall cell: 5 s outage, time to first new byte. HY2-bbr 3179 ms, HY2-brutal 1099, TUIC 3857, WG 1018. n=3, r18 throughput, not pushed yet.
11. Rome reconnect and T1 bulk: claude/r16-tlab, core/internal/fieldlab/configs/speedrows/results/2026-12-07-rome-*.

## Storing new rival rows
Commit the raw JSON or MD to your own branch under core/internal/fieldlab/results/rivals/<cell>/. Include:
- settings;
- the version pins;
- the commit;
- the host (CPU model and count, kernel);
- n and per-run raw values.
Then send the lead the path. The lead adds it here and tells the other tracks.
