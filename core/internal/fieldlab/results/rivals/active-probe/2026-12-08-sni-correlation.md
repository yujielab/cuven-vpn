# R18 stealth — SNI→IP correlation (structural leg)

Baseline `314acd61`, branch `claude/r18-fable-stealth`. `TestSNICorrelationStructural`
(`core/internal/fieldlab/probe`, tags `fieldlab advlab`). This is **structural** (deployment-model logic over the
lab's `AllowList`+`SNIResolve` censor, `censor.go:359`; the domain-fronting / whitelist-mode model,
rules.go `BasisAllowList`), **not** a packet measurement: it shows how each deployment fares given its SNI and
where that SNI resolves in the real world.

A censor that checks SNI→IP consistency (flags a flow whose TLS SNI does not resolve, in the censor's table, to the
address the flow connects to):

| deployment | SNI | resolves to | verdict |
|---|---|---|---|
| VLESS-REALITY | a borrowed popular site it does not own | the real site's IPs (≠ relay) | **FLAGGED** |
| Solomon on its own domain | the operator's domain | the relay | **PASS** |
| Solomon bare-IP / no-SNI | (none) | — | **FLAGGED** (no SNI to match; the separate no-SNI tell) |

Reading: REALITY's borrowing trick is exactly what an SNI→IP-consistency censor catches — the borrowed SNI points,
by public DNS, somewhere other than the relay. Solomon on an owned domain is consistent (its DNS points at the
relay). Solomon in bare-IP/no-SNI mode does **not** get this benefit. Caveats: REALITY mitigates by choosing a dest
in the relay's own IP range / CDN (so SNI→IP matches at ASN granularity); exact per-SNI→IP correlation is costly
for a censor (CDN collateral), so this bites a whitelist/consistency censor, not every censor. Scope: Solomon-on-a-
domain only.
