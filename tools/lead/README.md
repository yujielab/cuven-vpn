# Lead tooling

The lead session's workflow scripts. They are kept here so that they survive a replaced container. They are tools,
not product code, and nothing builds or ships them.

- `wf-queue.js`: reviews a queue of track milestones. Each milestone gets one adversarial reviewer, which runs only
  the touched packages to keep CPU use light. The args are `{items: [{track, branch, sha, ready, focus, light?}]}`.
- `wf-ready.js`: a two-lens review of a single milestone (safety; scope, tests and integration).
- `wf-wave.js`: one ROADMAP16 wave: lanes in worktrees, then integration, a three-lens review and a fix pass.
- `wf-bg.js`: background lanes in new directories behind build tags.
- `wf-proton-accelerator.js`: the research workflow behind DESIGN17 (Proton VPN Accelerator).

`SP` in each script is the lead session's scratchpad. Change it if the session's scratchpad path is different.
