# REALITY active-probe across reference stacks (n=10 per stack)

Baseline 314acd61. xray v1.260327.0, caddy v2.11.9, OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024). ReferenceProber, advlab TLS/TCP/HTTP suite.
Per-probe divergence count = runs (of 10) in which the REALITY relay differed from the reference of the same stack.

## go-site

| probe | REALITY-vs-ref diverged | control (ref-vs-ref) |
|---|---|---|
| tcp.garbage.4096 | 10/10 | 0/10 |

## caddy

| probe | REALITY-vs-ref diverged | control (ref-vs-ref) |
|---|---|---|
| tcp.garbage.4096 | 10/10 | 0/10 |

## openssl-s_server(non-Go)

| probe | REALITY-vs-ref diverged | control (ref-vs-ref) |
|---|---|---|
| tcp.garbage.50 | 1/10 | 1/10 |
| tcp.garbage.517 | 1/10 | 1/10 |
| tcp.garbage.7 | 1/10 | 1/10 |


## Reading — the divergence is reference-stack-dependent; NOT a reliable tell

- Against **Go** references (my minimal lab site AND caddy v2.11.9), the REALITY relay diverges on `tcp.garbage.4096`
  10/10 runs (control 0/10): the Go TLS server sends a RST on 4096 bytes of garbage, while the REALITY relay ends
  with eof.
- Against the **non-Go** reference (openssl s_server 3.0.13), `tcp.garbage.4096` does **NOT** diverge (0/10). The
  only differences are `tcp.garbage.{7,50,517}` at 1/10 — and the ref-vs-ref **control also shows 1/10** on those,
  i.e. run-to-run noise, not a REALITY tell.

So the eof/reset divergence is an artifact of the **reference** being a Go TLS stack that resets on garbage, not a
universal REALITY behaviour. A real censor's reference is the actual borrowed site, whose stack (nginx, Cloudflare,
openssl-based, …) may not reset either — against the non-Go reference here, REALITY matched it. Per the lead's
criterion (the divergence must hold across non-Go references to count), **it does not**, so this is **not** a
qualified active-probe lead.

What survives is weaker and argued, not a measured probe-divergence:
- the **structural** asymmetry (REALITY impersonates an SNI it does not own, so a reference exists at all;
  Solomon-on-a-domain is authoritative for its own SNI), and
- the **SNI→IP correlation** structural leg (2026-12-08-sni-correlation.md), with REALITY's same-CDN-dest mitigation.

Net: active probing is a tie under the standard prober and has no reliable measured lead; the SNI-authority /
SNI→IP points are structural arguments, not a demonstrated probe-divergence.
