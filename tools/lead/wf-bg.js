export const meta = {
  name: 'roadmap-background-lanes',
  description: 'Run ROADMAP16 background lanes (new directories behind build tags) as independent pipelines: build, adversarial review, fix; each lane merges on its own gate',
  phases: [{ title: 'Build' }, { title: 'Review' }, { title: 'Fix' }],
}

// args: { base: "<sha>", lanes: [{key, task, own}] }
const SP = '/tmp/claude-0/-home-user-cuven-vpn/9367f33a-7f1c-5c9f-9fe9-5a83dcb271e7/scratchpad'
const A = args
const RULES = `Read first: ${SP}/BRIEF8.md (git trailers, Go/Swift tooling, product rules, report format), ${SP}/PRINCIPLES.md, ${SP}/DECISIONS.md (owner's binding answers; no lab devices or second relay; the container's pre-installed Chromium may be used for local captures and must be called Chromium, not Chrome), ${SP}/ROADMAP16.md (§0, §1 binding decisions incl. registries and the steward table, and where your package appears in §2), and the design sections your package names in ${SP}/DESIGN12-neural.md, DESIGN13-privacy.md, DESIGN14-antidpi.md, DESIGN15-protocols.md.
This is a BACKGROUND lane: it touches only new directories (behind the build tag your package names, if any) and must not change the behaviour of the shipping app, extension or relay. Never import it from a framework package (mobile, mobileenroll, mobileexempt, mobilespeed, mobilemodules) and add a test proving that. Repository: /home/user/cuven-vpn; never touch its checked-out branch or main worktree; never push; no tags, releases or PRs.`

const REPORT = {
  type: 'object',
  properties: {
    branch: { type: 'string' }, commits: { type: 'array', items: { type: 'string' } }, changes: { type: 'string' },
    verification: { type: 'string' }, unverified: { type: 'string' }, decisions: { type: 'string' }, handoff: { type: 'string' },
  },
  required: ['branch', 'commits', 'changes', 'verification', 'unverified', 'decisions', 'handoff'],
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

const results = await pipeline(
  A.lanes,
  l => agent(`${RULES}
Package(s): ${l.task}
You own: ${l.own}
Set up: git -C /home/user/cuven-vpn worktree add -b wf16/bg-${l.key} ${SP}/wt16-bg-${l.key} ${A.base}
Work only there. Build the package to its own gate as the designs define it (offline oracles, determinism, fuzzing of parsers 60 s, benchmarks against the ROADMAP16 §1.7 budgets where it applies), with gofmt, go vet and go test -race (with the build tag) on your packages and once ./... without tags to prove nothing else changed. Commit with the trailers. Return the report.`, { label: `bg:${l.key}`, phase: 'Build', schema: REPORT }),
  (rep, l) => rep && agent(`${RULES}
You are an independent, skeptical reviewer of branch wf16/bg-${l.key} (worktree ${SP}/wt16-bg-${l.key}). Do NOT edit it; probe in a throwaway detached worktree and remove it afterwards.
Check that the package really meets its design and gate (tests that would fail without the code, honest oracles, no fabricated measurements), that it is isolated (new directories, build tag, never linked into a framework, nothing else changed), its correctness and determinism, and any licence or privacy issue (captures, datasets).
Implementer report: ${JSON.stringify(rep)}`, { label: `bg:review:${l.key}`, phase: 'Review', schema: REVIEW }).then(rv => ({ rep, rv })),
  (x, l) => {
    if (!x) return null
    const f = (x.rv && x.rv.findings) || []
    if (!f.length) return { key: l.key, rep: x.rep, review: x.rv, fix: null }
    return agent(`${RULES}
Fix the review findings on branch wf16/bg-${l.key} in worktree ${SP}/wt16-bg-${l.key}. Check each against the code; reject wrong ones with reasons; fix the rest with tests. Re-run the lane's verification. Commit with the trailers.
Findings: ${JSON.stringify(f)}`, { label: `bg:fix:${l.key}`, phase: 'Fix', schema: FIX }).then(fx => ({ key: l.key, rep: x.rep, review: x.rv, fix: fx }))
  },
)
return results.filter(Boolean).map(r => ({ key: r.key, branch: r.rep.branch, commits: r.rep.commits.concat(r.fix ? r.fix.commits : []), unverified: r.rep.unverified, handoff: r.rep.handoff, findings: (r.review && r.review.findings || []).map(f => f.severity + ' ' + f.summary), rejected: r.fix && r.fix.rejected }))
