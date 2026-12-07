Reconnect cell (clean 20 Mbit/s 80 ms, 2026-12-07, commit c2951390bc851774b2309f58628e830dd37ccf05+dirty): a 20 s download, the trigger at 8 s. Medians (range) over n=10.

| row | trigger | goodput Mbit/s | longest stall ms | FlowsResumed | FlowsLost | failed |
|---|---|---|---|---|---|---|
| romecore | pathchange | 18.82 (18.75–18.84) | 160 (158–242) | 1 (1–1) | 0 (0–0) | 0 |
| romecore-t | pathchange | 18.57 (18.53–18.91) | 167 (166–244) | 1 (1–1) | 0 (0–0) | 0 |
| romecore | blackout | 15.36 (15.26–15.56) | 3422 (3238–3458) | 1 (1–1) | 0 (0–0) | 0 |
| romecore-t | blackout | 14.21 (14.14–14.30) | 4512 (4418–4587) | 1 (1–1) | 0 (0–0) | 0 |
