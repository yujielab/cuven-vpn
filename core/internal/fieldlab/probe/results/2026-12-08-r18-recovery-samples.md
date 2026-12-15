# R18 recovery — raw per-run samples and the 5 s-tail trace (lab)

Baseline `314acd61`, branch `claude/r18-fable-stealth`. `TestGFWQUICCells`, `go test -count=80` in one
process, back-to-back (tags `fieldlab advlab`), loopback. Times are ms to first inner KiB. These are
**cold dial-race** numbers, not live mid-session failover.

## Summary (bootstrap 95% CI of the median, 2000 resamples)

| cell | carrier | n | median | 95% CI | min | max | runs ≥4 s |
|---|---|---|---|---|---|---|---|
| connect | QUIC | 80 | 15 ms | [15,16] | 14 | 21 | 0 (0%) |
| reconnect (unblocked) | QUIC | 80 | 254 ms | [254,255] | 254 | 5295 | 7 (9%) |
| residual (180 s block) | TCP | 80 | 365 ms | [348,387] | 292 | 5308 | 6 (8%) |

## The 5 s tail (trace)

The ~5 s tail appears in the **unblocked** reconnect cell (which completes over QUIC, UDP carried, censor events 0) at ~the same rate as in the residual cell. A delay before a *successful QUIC* connect cannot be the QUIC-block reconnect storm-backoff, so my earlier storm-backoff attribution is **withdrawn**. The better-supported cause is a wireguard-go handshake retry at `REKEY_TIMEOUT` (~5 s): the reconnect opens a second client to the same relay, whose first WireGuard handshake initiation can be lost/rejected against the first client's peer state and is retried ~5 s later. I did not instrument wireguard-go to confirm the exact timer. Frequency is setup-dependent: ~8–9 % here (one process, back-to-back) vs 0.3 % in the lead's n=346 re-check (better-isolated runs); treat the lead's n=346 as the authoritative distribution.

## Raw samples (ms, one line per cell)

- **connect** (n=80): 17 15 16 19 20 19 15 17 15 15 18 15 21 15 17 15 15 17 16 16 15 17 15 18 16 19 15 18 15 17 15 17 15 17 15 16 15 15 15 16 15 15 14 15 18 15 14 15 15 15 15 15 16 15 15 15 15 18 15 15 16 15 15 17 15 15 19 15 15 20 16 15 16 15 15 15 15 15 16 15

- **reconnect-unblocked** (n=80): 255 255 256 256 254 255 5235 255 255 254 254 5235 255 254 254 255 255 255 255 254 254 255 254 255 254 254 254 254 255 254 254 254 254 254 254 255 254 254 5044 254 255 255 254 254 255 254 256 254 254 254 255 5115 255 254 255 254 5065 254 254 254 254 254 254 254 254 5295 254 254 255 254 5095 254 254 254 254 255 254 254 254 255

- **residual** (n=80): 398 349 358 344 292 350 5308 418 329 384 332 5190 439 317 338 352 303 347 428 397 436 383 348 409 339 339 421 378 299 389 380 422 329 416 374 292 394 340 5257 432 411 338 316 345 317 324 424 343 401 322 387 5171 334 408 377 356 5156 366 393 328 340 327 387 396 347 435 432 328 297 376 5222 315 317 404 423 352 408 364 329 350

