# Cuven: one protocol per branch

This repository holds both protocols (Solomon and Rome), the relay that serves them, and the iOS app. Protocol
work happens on two long-lived branches. A session reads only its own protocol's scope:

- On `rome`, or a branch that merges into it: read `docs/branches/ROME.md` first.
- On `solomon`, or a branch that merges into it: read `docs/branches/SOLOMON.md` first.
- On `app`, or a branch that merges into it: read `docs/branches/APP.md` first. It is the iOS app's redesign, not a protocol.

## Rules

- **Shared code serves both protocols.** This covers:
  - core/cuventransport, except its rome_*.go files, which are Rome's server;
  - core/mobile, core/tunnel, core/chrometls;
  - core/internal/cc, core/internal/fec, core/internal/sendq;
  - core/third_party (the quic-go fork) and core/cmd/cuven-wg-relay;
  - ios/ and .github/.

  Change shared code on a protocol branch only when that protocol needs the change. Keep it small, and say so in the
  commit message. The other branch gets it when main is merged into it.
- **CI.** Pushes to main, rome, solomon and app run CI (.github/workflows/ci.yml). The hour-long jobs run only on main and on
  version tags.
- **Merging.** Merge a protocol branch into main when its CI is green, then merge main back into both protocol branches.
- **Releases.** Only the owner pushes `v*` tags; release.yml publishes the release from them.
- **Old branches.** They were closed on 2026-12-08. Their unmerged commits are kept on the `archive` branch, and
  ARCHIVE.md there lists each branch and its head.
- **Usage when resuming work.** Follow docs/roadmap/handoff/2026-12-08/RESUME-PLAN.md: sessions in waves, fresh
  sessions over resumed ones, no multi-agent workflows by default.
- **Times.** Give them in SGT (UTC+8).
