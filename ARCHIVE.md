# Archived branches (2026-12-08)

On 2026-12-08 main was fast-forwarded to 744d50d6 (dev branch + relay v0.2.2 commit), and every other branch was
closed. These 28 branches had commits that are not in main. Each of their heads is a parent of this branch's
commit, so every commit stays reachable.

To restore one: `git fetch origin archive && git branch <name> <sha>` (or `git push origin <sha>:refs/heads/<name>`).
Track branches named in docs/roadmap/handoff/2026-12-08/ are here under the same names.

| Branch | Head | Last commit | Subject |
|---|---|---|---|
| claude/r16-agile | e357ef8c2d | 2026-12-07 | mobile tests follow the DefaultOn rows (Solomon push) |
| claude/r16-agile-rome | 4c52e3d0e2 | 2026-12-07 | Rome A1: race report for the lab (LastRace, QUICBlockedOn) |
| claude/r16-dns | 532df4897e | 2026-12-08 | fieldlab: host B handoff: loss3 status at pause |
| claude/r16-dns-rome | 7b49682e54 | 2026-12-07 | Merge branch 'claude/r16-hs-rome' of https://github.com/yujielab/cuven-vpn into claude/r16 |
| claude/r16-hs | 165653017e | 2026-12-07 | quic-go patch 33: the ClientHello tap chooses the connection's initial packet size (finger |
| claude/r16-hs-rome | 19d5e4f4c1 | 2026-12-07 | romeclient: an early Q's server silent past T's head start: the ticket goes back, the Q cl |
| claude/r16-shape | 68a1fe5f93 | 2026-12-07 | fieldlab results: matrix-final host C (Solomon-only) check-in 18:50Z (90739180) |
| claude/r16-shield-fecflake | f0b8dfbada | 2026-12-07 | fec: TestHostileBudget asserts logical work, not wall-clock (flaked 86 of 300 runs on 4 bu |
| claude/r16-shield-fq | 33cd5b16a8 | 2026-12-07 | Hook (internal/fieldlab/speed: roles.go, cells.go, tunnels.go, speed_test.go): uplink NewR |
| claude/r16-shield-rome | eceebed461 | 2026-12-07 | romeclient S1: R3's minors (refusal without the grace wait; full window without RESUME_BUF |
| claude/r16-shield-udp | 00bf9e1538 | 2026-12-07 | shield-lossy1 handoff: follow-up, fec repairs inner congestion loss on clean paths |
| claude/r16-tlab | fe3e2b23f4 | 2026-12-08 | tlab pause: stealth A/B partial results (plain-h3 n=32), trace sets (shaped/unshaped n=99, |
| claude/r17-matrix | 80b7b41596 | 2026-12-08 | fieldlab results HANDOFF: exact stop point |
| claude/r18-fable-efficiency | faf0ecbf24 | 2026-12-08 | HANDOFF-efficiency.md: within 60 lines |
| claude/r18-fable-latency | 65aeeec9c9 | 2026-12-08 | r18 latency: handoff takes the cold sub-track's final numbers |
| claude/r18-fable-latency-cold | 7c8b467dc5 | 2026-12-08 | r18 cold connect: lab results (connect n=10 on clean, rtt150, loss3; loss3 n=30; cost and  |
| claude/r18-fable-latency-lab-a | 9b24c48c43 | 2026-12-08 | r18 latency lab A: results |
| claude/r18-fable-latency-lab-b | 8f194d3138 | 2026-12-08 | r18 latency lab B: results |
| claude/r18-fable-robustness | 1f0f76480b | 2026-12-08 | R18 ipblock: PARTIAL at the pause: random-phase port cell, Hysteria 2 n=3 rows, write-up w |
| claude/r18-fable-rome | 6fbedd7d88 | 2026-12-08 | HANDOFF-rome: 60 lines |
| claude/r18-fable-stealth | 6555775702 | 2026-12-08 | R18(stealth): handoff doc for the weekly quota pause |
| claude/r18-fable-throughput | 3b7385d04f | 2026-12-08 | R18 throughput handoff: the resume commands as a script, the handoff within 60 lines |
| codex/cuven-ip-27.2-20261127-175013 | 78a8cf7477 | 2026-11-28 | Link verified private browser IPA and both iOS 27.2 test results |
| codex/ipa-27.2-20261127-171352 | e0fb68e26a | 2026-11-27 | Resolve shared Keychain group after IPA signing |
| codex/ipa-2879ea4 | a8e4753ee0 | 2026-11-27 | Package Cuven 2879ea4 device build as an unsigned IPA |
| cursor/hysteria2-salamander-insecure-fe09 | 0a3ecf8a97 | 2026-11-27 | Support Hysteria 2 Salamander, insecure TLS, and peer |
| cursor/unsigned-ipa-artifact-4a30 | a87bf9c6f9 | 2026-11-27 | Upload an unsigned iOS IPA from CI |
| downloads/cuven-vps | 23133c1e00 | 2026-11-27 | Publish recoverable gateway binary upgrades |
