export const meta = {
  name: 'ready-queue',
  description: 'Review a queue of track milestones, one combined adversarial reviewer per milestone, CPU-light (touched packages only)',
  phases: [{ title: 'Review' }],
}

// args: { items: [{track, branch, sha, ready, focus}] }
const SP = '/tmp/claude-0/-home-user-cuven-vpn/9367f33a-7f1c-5c9f-9fe9-5a83dcb271e7/scratchpad'
const REVIEW = {
  type: 'object',
  properties: {
    findings: { type: 'array', items: { type: 'object', properties: {
      severity: { type: 'string', enum: ['blocker', 'important', 'minor'] }, file: { type: 'string' }, line: { type: 'integer' },
      summary: { type: 'string' }, evidence: { type: 'string' }, fix: { type: 'string' } }, required: ['severity', 'file', 'summary', 'evidence', 'fix'] } },
    mergeNotes: { type: 'string', description: 'conflicts or semantic clashes with the development branch or with other listed milestones' },
    checked: { type: 'string' },
  },
  required: ['findings', 'mergeNotes', 'checked'],
}

const results = await pipeline(args.items, it => agent(`Repository /home/user/cuven-vpn (never modify its checked-out branch or main worktree; never push). Track **${it.track}** reported a milestone on ${it.branch} at ${it.sha}:
${it.ready}
Rules: docs/roadmap/SESSIONS.md (owned files, hook rule, content rules), PRINCIPLES.md, DECISIONS.md, ROADMAP16.md §1 and the gate of the package, the package's design document, core/REGISTRY.md.
Set up: cd /home/user/cuven-vpn && git fetch -q origin ${it.branch} && git worktree add --detach ${SP}/rq-${it.track}-${it.sha.slice(0, 7)} ${it.sha}; diff against git merge-base with origin/claude/gifted-franklin-llf8cc. Remove the worktree when done.
The machine is shared (4 cores, several reviewers at once) and CPU-bound: the track already ran the full race suite on its own machine. Do NOT run ./... ; run only \`go vet\` and \`go test -race -count=1\` on the packages this milestone touches (and the Swift checks via tools/swiftcheck only if ios/ changed, with CUVEN_SWIFT_CACHE=${SP}/swifttc and CUVEN_SWIFT_TC=${SP}/swifttc/swift-6.2.3-RELEASE-ubuntu24.04/usr/bin), plus one targeted probe test of your own for the riskiest claim. Use GOFLAGS=-p=2 and prefer \`-run\` filters on big packages (wg, mobile, cuventransport): the whole package only when the change touches its shared paths.${it.light ? `
LIGHT REVIEW (a fix delta on a milestone that was already reviewed in full): verify only that each listed finding is fixed — mutate the fix, run just the named test(s) with -run, confirm they fail without it and pass with it — and look for regressions in the changed lines only. Do not re-review unchanged code. Aim to finish within 15 minutes.` : ''} Check that it merges into origin/claude/gifted-franklin-llf8cc (git merge --no-commit in the worktree) and that the merged touched packages build.
Review adversarially as one reviewer covering: correctness and safety (logic, races, leaks, untrusted-input bounds, crypto, fail-closed, 高安全模式 never weaker, old relays/clients/QR codes unaffected without negotiation, nothing new persisted or logged, honest claims), scope (every changed file owned by the track or a separate "Hook (...)" commit; registry rows flipped), and test quality (tests that would fail without the change).
${it.focus || ''}
Report only real defects with evidence and a concrete fix (blocker, important, minor), and merge notes.`, { label: `rq:${it.track}:${it.sha.slice(0, 7)}`, phase: 'Review', schema: REVIEW }).then(r => r && ({ track: it.track, sha: it.sha, ...r })))
return results.filter(Boolean).map(r => ({ track: r.track, sha: r.sha, blocking: r.findings.filter(f => f.severity !== 'minor'), minor: r.findings.filter(f => f.severity === 'minor'), mergeNotes: r.mergeNotes }))
