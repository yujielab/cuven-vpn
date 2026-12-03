export const meta = {
  name: 'ready-review',
  description: 'Adversarially review a track milestone (READY) before the lead merges it: correctness and safety, and scope, tests and integration',
  phases: [{ title: 'Review' }],
}

// args: { track, branch, sha, ready: "<the READY message>" }
const SP = '/tmp/claude-0/-home-user-cuven-vpn/9367f33a-7f1c-5c9f-9fe9-5a83dcb271e7/scratchpad'
const A = args
const CTX = `Repository /home/user/cuven-vpn (do NOT modify its checked-out branch or main worktree; never push). Track **${A.track}** reported a milestone on branch ${A.branch} at ${A.sha}:
${A.ready}
Rules and context: docs/roadmap/SESSIONS.md (the track's packages and OWNED FILES, the hook rule), docs/roadmap/PRINCIPLES.md, DECISIONS.md, ROADMAP16.md (§1 binding decisions and the wave gates), the design document of the package, core/REGISTRY.md.
Set up: cd /home/user/cuven-vpn && git fetch origin ${A.branch} && git worktree add --detach ${SP}/rr-${A.track}-${A.sha.slice(0, 7)}-LENS FETCH_HEAD (replace LENS with your lens name); review the diff against the merge base with origin/claude/gifted-franklin-llf8cc (git merge-base). Remove the worktree when done.
Report only real defects with evidence and a concrete fix. Severity: blocker (breaks connectivity, security, privacy, fail-closed, 高安全模式, compatibility, or the build), important (wrong behaviour, a gate claimed but not met, a test that would pass without the change), minor.`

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

const LENSES = [
  { key: 'safety', p: 'Lens: correctness and safety. Read the code closely: logic errors, concurrency and races, resource leaks, parsing of untrusted input (bounds, allocation limits), crypto misuse, fail-closed paths, anything that weakens 高安全模式 or changes behaviour for old relays/clients/QR codes without negotiation, anything persisted or logged that the privacy rules forbid, honest claims in comments and docs. Run the touched packages\' tests with -race yourself, and probe the riskiest claim with a test of your own in the throwaway worktree.' },
  { key: 'scope', p: 'Lens: scope, tests and integration. Check that every changed file is owned by this track per SESSIONS.md (or is a separate "Hook (...)" commit, or a new file in the track\'s own new directories); that registry rows were flipped with the constants (go test ./internal/registry ./... passes); that the tests would fail without the change (mutate a line and check); that the package meets the gate ROADMAP16 names for it as far as it can run here; that `cd core && go vet ./... && go test -race -count=1 ./...` passes on the branch; that it merges cleanly into origin/claude/gifted-franklin-llf8cc (try it in the throwaway worktree: git merge --no-commit origin/claude/gifted-franklin-llf8cc) and the merged tree still builds and passes the touched packages\' tests; vendor consistency after go mod vendor.' },
]
phase('Review')
const USE = A.light ? [{ key: 'combined', p: LENSES[0].p + '\nAlso: ' + LENSES[1].p + '\nThis is a low-risk milestone (off by default or tooling only): be efficient; run only the touched packages\' tests plus the merge check, not the whole suite.' }] : LENSES
const reviews = (await parallel(USE.map(l => () => agent(`${CTX}\n${l.p}`, { label: `${A.track}:${l.key}`, phase: 'Review', schema: REVIEW }).then(r => r && ({ lens: l.key, ...r }))))).filter(Boolean)
const findings = reviews.flatMap(r => r.findings.map(f => ({ lens: r.lens, ...f })))
return { track: A.track, sha: A.sha, blocking: findings.filter(f => f.severity !== 'minor'), minor: findings.filter(f => f.severity === 'minor'), checked: reviews.map(r => r.lens + ': ' + r.checked) }
