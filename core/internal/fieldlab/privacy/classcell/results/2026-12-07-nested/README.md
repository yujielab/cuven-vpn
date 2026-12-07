# classcell + nested inner-TLS cell (dev 08b4fe91, n=100 per arm)

Solomon 标准 (shape, fullpad, ack-shape, trm default) vs plain HTTP/3 browsing (h3-browse-v1).
Same CUMUL features and classifier as 43037c44; 5-fold, 500 bootstraps. Binary built with tags
fieldlab advlab tcpterm. Rivals vs their own cover traffic: not run.

- classcell.md: v3 0.998 / 1.000, trm 1.000 / 1.000 (logistic / stumps) vs plain-h3. Ceiling.
- nested.md: Xue et al. (USENIX Security 2024) burst-start windows (first 12 records after a ≥150 ms gap).
  Nested arms ≈1.0 per window and per trace; the non-nested controls are already 0.92–0.94 per window
  (logistic) and ≈1.0 per trace, so the nested cell adds little beyond the existing ceiling.

Top remaining Solomon tells (per-trace medians, same workload):
1. Volume: trm sends 27.3 MB down / 527 kB up vs plain-h3 8.9 MB / 114 kB (fullpad + shape cover, ~3x down, ~4.6x up).
2. Upstream non-ACK sizes: plain-h3 upstream is 28–35 B ACKs (≥93 %); trm adds 128 / 79 / 135 B (8.5 / 3.9 / 3.0 %),
   v3 adds 169 / 317 / 561 B (17 / 15 / 4 %).
3. Downstream size ladder: Solomon full datagrams are 1436 B (81 %) with 1326 / 1389 / 1420 B;
   plain-h3 uses 1441 B (61 %) with 1280 / 1430 / 1366 / 1409 B.
