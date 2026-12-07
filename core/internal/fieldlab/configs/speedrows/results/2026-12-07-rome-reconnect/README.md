# Rome T1 reconnect cell: product client (romeclient via mobile.StartRome), n=10. Pre-merge, not for the README

Tree (scratch, not pushed; merge log and patch in worktree.txt):
- edge 55320668: the Rome server (E0 f98768dd, the UDP fix a452695f, E1)
- hs claude/r16-hs-rome b18239d0: romeclient identical to 4d5ed58b, with the carrier-T fix 539c116a, plus H1
- shape 0514fcd6: the romecore role
- tlab's romelab additions: the product rows (romecore = carrier Q first, romecore-t = carrier T first) and reconnect_test.go (copied here as .txt, because romelab is not on dev)

Cell:
- a 20 s download on dns's bridge, clean 20 Mbit/s 80 ms path, sender cubic
- at 8 s, either "pathchange" (Engine.NetworkChanged) or "blackout" (the bridge drops everything both ways for 3 s)
- the stall is the longest gap in inner TCP data to the client, captured on the client's TUN (full frames)
- FlowsResumed and FlowsLost are the engine's RomeFlowsResumed and RomeFlowsLost after the run
Reconnect cell (clean 20 Mbit/s 80 ms, 2026-12-07, commit c2951390bc851774b2309f58628e830dd37ccf05+dirty): a 20 s download, the trigger at 8 s. Medians (range) over n=10.

| row | trigger | goodput Mbit/s | longest stall ms | FlowsResumed | FlowsLost | failed |
|---|---|---|---|---|---|---|
| romecore | pathchange | 18.82 (18.75–18.84) | 160 (158–242) | 1 (1–1) | 0 (0–0) | 0 |
| romecore-t | pathchange | 18.57 (18.53–18.91) | 167 (166–244) | 1 (1–1) | 0 (0–0) | 0 |
| romecore | blackout | 15.36 (15.26–15.56) | 3422 (3238–3458) | 1 (1–1) | 0 (0–0) | 0 |
| romecore-t | blackout | 14.21 (14.14–14.30) | 4512 (4418–4587) | 1 (1–1) | 0 (0–0) | 0 |
