export const meta = {
  name: 'roadmap-wave',
  description: 'Run one ROADMAP16 wave: an optional sequential first lane, parallel lanes in worktrees, integration, a three-lens adversarial review, and a fix pass',
  phases: [{ title: 'First' }, { title: 'Lanes' }, { title: 'Integrate' }, { title: 'Review' }, { title: 'Fix' }],
}

// args: { wave: "w1", base: "<sha>", first?: {key, task, own}, lanes: [{key, task, own}], integrate: "<extra integration task>", lenses: [{key, p}] }
const SP = '/tmp/claude-0/-home-user-cuven-vpn/9367f33a-7f1c-5c9f-9fe9-5a83dcb271e7/scratchpad'
const A = args
const W = A.wave
const RULES = `Read first: ${SP}/BRIEF8.md (git trailers, Go/Swift tooling, product rules, report format), ${SP}/PRINCIPLES.md, ${SP}/DECISIONS.md (the owner's binding answers: all recommendations of ROADMAP16 §3 accepted; only VPS network changes and Cloudflare R2 are provided, no lab devices or second relay; module source stays GitHub), and ${SP}/ROADMAP16.md (§0 how work moves, §1 binding decisions incl. the steward table and registries, and the section of wave ${W.toUpperCase()}). Then the design sections your task names: ${SP}/DESIGN12-neural.md, DESIGN13-privacy.md, DESIGN14-antidpi.md, DESIGN15-protocols.md, SPEC11-app.md, VISUAL11.md (UI work follows VISUAL11 and the quality bar in SPEC11).
Repository: /home/user/cuven-vpn. Never touch its checked-out branch or main worktree; never push; never create tags, releases or PRs. Device-only gates cannot be run here: implement the code and its offline tests, and list the device gate as not run.
Swift tooling: copy the newest harness (${SP}/h-${W}-base and ${SP}/x-${W}-base if they exist, otherwise ${SP}/h11-app and ${SP}/x11-app) to your own copies before adding stubs.`

const REPORT = {
  type: 'object',
  properties: {
    branch: { type: 'string' }, commits: { type: 'array', items: { type: 'string' } },
    changes: { type: 'string' }, verification: { type: 'string' }, unverified: { type: 'string' }, decisions: { type: 'string' },
    harness: { type: 'string' }, handoff: { type: 'string', description: 'hooks for stewards, README/privacy text for the docs steward, follow-ups' },
  },
  required: ['branch', 'commits', 'changes', 'verification', 'unverified', 'decisions', 'harness', 'handoff'],
}
const REVIEW = {
  type: 'object',
  properties: {
    findings: { type: 'array', items: { type: 'object', properties: {
      severity: { type: 'string', enum: ['blocker', 'important', 'minor'] }, file: { type: 'string' }, line: { type: 'integer' },
      summary: { type: 'string' }, evidence: { type: 'string' }, fix: { type: 'string' } }, required: ['severity', 'file', 'summary', 'evidence', 'fix'] } },
    checked: { type: 'string' },
  },
  required: ['findings', 'checked'],
}
const FIX = {
  type: 'object',
  properties: { commits: { type: 'array', items: { type: 'string' } }, fixed: { type: 'string' }, rejected: { type: 'string' }, verification: { type: 'string' } },
  required: ['commits', 'fixed', 'rejected', 'verification'],
}

const laneAgent = (l, base, phase) => agent(`${RULES}
Wave ${W.toUpperCase()}, lane ${l.key}. Your task: ${l.task}
You own: ${l.own}. For any other file you need, follow ROADMAP16 §1.2 (hooks as separate commits, described in handoff).
Set up: git -C /home/user/cuven-vpn worktree add -b wf16/${W}-${l.key} ${SP}/wt16-${W}-${l.key} ${base}
Work only there. Verify per ROADMAP16 §0 (gofmt, vet, go test -race on touched packages, fuzz new parsers 60 s, the Swift harness and Linux XCTests when Swift changed, the lane's oracle). Commit with the trailers from BRIEF8. Return the report.`, { label: `${W}:${l.key}`, phase, schema: REPORT }).then(r => r && ({ key: l.key, ...r }))

let base = A.base
let first = null
if (A.first) {
  phase('First')
  first = await laneAgent(A.first, base, 'First')
  if (!first) throw new Error('first lane failed')
  base = `wf16/${W}-${A.first.key}`
  log(`${W}: first lane ${A.first.key} done; lanes branch from ${base}`)
}

phase('Lanes')
const lanes = (await parallel(A.lanes.map(l => () => laneAgent(l, base, 'Lanes')))).filter(Boolean)
log(`${W}: ${lanes.length}/${A.lanes.length} lanes done`)

phase('Integrate')
const integ = await agent(`${RULES}
You are the lead integrating wave ${W.toUpperCase()} (the docs steward, the UI steward UIS and every interim steward of ROADMAP16 §1.2).
Set up: git -C /home/user/cuven-vpn worktree add -b wf16/${W} ${SP}/wt16-${W} ${base}; then merge every lane branch (${lanes.map(l => 'wf16/' + W + '-' + l.key).join(', ')}) in steward-then-hooks order, resolving conflicts by both sides' intent. Regenerate core/vendor if go.mod changed (never hand-edit). Merge every lane's Swift harness stub additions and test-list additions into ${SP}/h-${W} and ${SP}/x-${W} (start from the base copies named in the rules).
Then: apply every lane's handoff (hooks, README and 隐私说明 text as docs steward, ci.yml steps, build-core.sh), and ${A.integrate || 'nothing else'}.
Verify the wave's standard gate as far as it can run here: gofmt/vet; go test -race on touched packages, then once ./...; the installer tests (scripts/vps/test/run.sh with a CI-style relay build) if scripts/vps or the relay changed; the Swift harness ends clean; all Linux XCTests pass; the lanes' oracles. List the device and field gates as not run. Commit on wf16/${W} with the trailers. Return the report.
${first ? 'First lane report: ' + JSON.stringify(first) + '\n' : ''}Lane reports: ${JSON.stringify(lanes)}`, { label: `${W}:integrate`, phase: 'Integrate', schema: REPORT })

phase('Review')
const reviews = (await parallel(A.lenses.map(l => () => agent(`${RULES}
You are an independent, skeptical reviewer of branch wf16/${W} (worktree ${SP}/wt16-${W}, base ${A.base}). Do NOT edit it; for probes use a throwaway detached worktree (git -C /home/user/cuven-vpn worktree add --detach ${SP}/rv16-${W}-${l.key} wf16/${W}) and remove it afterwards. Harness copies: ${SP}/h-${W}, ${SP}/x-${W} (copy before changing stubs).
${l.p}
Always also check: the non-negotiables (fail closed, 高安全模式 never weaker, compatibility with old relays/clients/QR codes, privacy: nothing new persisted or logged, honest claims), that the wave's gate in ROADMAP16 is really met by tests that would fail without the change, and that nothing only the Linux stubs accept would break the macOS CI build.
Integrator report: ${JSON.stringify(integ)}
Report only real defects with evidence and a concrete fix.`, { label: `${W}:review:${l.key}`, phase: 'Review', schema: REVIEW }).then(r => r && ({ lens: l.key, ...r }))))).filter(Boolean)
const all = reviews.flatMap(r => r.findings.map(f => ({ lens: r.lens, ...f })))
log(`${W}: review ${all.filter(f => f.severity !== 'minor').length} blocker/important, ${all.filter(f => f.severity === 'minor').length} minor`)

phase('Fix')
let fix = null
if (all.length) {
  fix = await agent(`${RULES}
Fix the review findings on branch wf16/${W} in worktree ${SP}/wt16-${W}. Check each against the code first and reject (with reasons) any that are wrong. Fix every confirmed blocker and important one, and minor ones where cheap and safe; add tests that fail without each fix. Re-run go test -race on touched packages and once ./..., the Swift harness (${SP}/h-${W}) and the Linux XCTests (${SP}/x-${W}). Commit with the trailers.
Findings: ${JSON.stringify(all)}`, { label: `${W}:fix`, phase: 'Fix', schema: FIX })
}
return { wave: W, first: first && { key: first.key, commits: first.commits, unverified: first.unverified, handoff: first.handoff }, lanes: lanes.map(l => ({ key: l.key, commits: l.commits, unverified: l.unverified })), integ, reviews: reviews.map(r => ({ lens: r.lens, findings: r.findings.map(f => `${f.severity} ${f.file}:${f.line || ''} ${f.summary}`) })), fix }
