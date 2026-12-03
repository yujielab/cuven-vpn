export const meta = {
  name: 'learn-proton-accelerator',
  description: 'Research Proton VPN Accelerator and related Proton performance features from official, code and third-party sources, fact-check each claim, map against Cuven, and draft DESIGN17',
  phases: [
    { title: 'Research', detail: 'four independent sweeps: official docs, client source code, server-side techniques and measurements, neighbouring Proton features' },
    { title: 'Verify', detail: 'adversarial fact-check of every claim against its source' },
    { title: 'Map', detail: 'what Cuven has today, and how each technique would fit its architecture' },
    { title: 'Draft', detail: 'DESIGN17 draft, completeness critic, revision' },
  ],
}

const SP = '/tmp/claude-0/-home-user-cuven-vpn/9367f33a-7f1c-5c9f-9fe9-5a83dcb271e7/scratchpad'
const REPO = '/home/user/cuven-vpn'
const RULES = `Rules for this research:
- Use WebSearch and WebFetch (load them with ToolSearch if they are deferred). If a site refuses automated fetches, use another source; never disable TLS checks.
- Never put anything about the user or the Cuven project into a search query or request: search only for public information about Proton VPN and the techniques.
- Paraphrase. Quotes at most 15 words, always with the URL. No long verbatim third-party text.
- Every claim needs a source URL and a source type: official (proton.me pages, Proton blog, support, release notes), code (Proton's public GitHub repositories, with file path and a commit or tag when possible), third-party (independent tests, articles, papers), or inference (your own reasoning; say so).
- Distinguish what Proton states, what its code shows, and what others measured. Mark marketing figures as claims, not measurements.
- Do not write domain-name generators or look-alike lists. Do not modify the repository at ${REPO}.`

const FINDINGS = {
  type: 'object',
  properties: {
    findings: { type: 'array', items: { type: 'object', properties: {
      topic: { type: 'string' },
      claim: { type: 'string', description: 'one precise statement, paraphrased' },
      mechanism: { type: 'string', description: 'how it works technically, as far as the sources show' },
      sources: { type: 'array', items: { type: 'object', properties: { url: { type: 'string' }, type: { type: 'string', enum: ['official', 'code', 'third-party', 'inference'] }, detail: { type: 'string', description: 'what exactly this source shows; file path and commit for code; at most a 15-word quote' } }, required: ['url', 'type', 'detail'] } },
      confidence: { type: 'string', enum: ['high', 'medium', 'low'] },
    }, required: ['topic', 'claim', 'mechanism', 'sources', 'confidence'] } },
    openQuestions: { type: 'array', items: { type: 'string' } },
    summary: { type: 'string' },
  },
  required: ['findings', 'openQuestions', 'summary'],
}
const VERDICTS = {
  type: 'object',
  properties: {
    verdicts: { type: 'array', items: { type: 'object', properties: {
      claim: { type: 'string' },
      verdict: { type: 'string', enum: ['confirmed', 'corrected', 'unsupported', 'refuted'] },
      correctedClaim: { type: 'string' },
      evidence: { type: 'string', description: 'what you re-checked (URL, file, commit) and what it shows' },
    }, required: ['claim', 'verdict', 'evidence'] } },
    missed: { type: 'array', items: { type: 'string' }, description: 'important facts the report missed, with sources' },
  },
  required: ['verdicts', 'missed'],
}

const SWEEPS = [
  { key: 'official', p: `Sweep 1, official material: everything Proton itself has published about "VPN Accelerator" (blog announcement and later posts, support articles, release notes of each app, the feature's settings text, any engineering talk or interview). What does it do, on which platforms and protocols, on by default or not, which plans, which server-side changes, what speed claims (and under which conditions), how it interacts with other features (Stealth, Secure Core, NetShield, port forwarding, kill switch, split tunnelling, moderate NAT), and any stated limitations or privacy statements about it.` },
  { key: 'code', p: `Sweep 2, Proton's public client source code on GitHub (the ProtonVPN organisation: Android, iOS/macOS, Windows and Linux apps, and shared libraries such as the Go local agent library and its Python bindings). Find exactly how the VPN Accelerator setting is implemented in the clients: the setting key, what the client sends to the server and over which channel (for example a TLS "local agent" connection to the VPN server and its feature fields), which protocols it applies to, defaults, and what the server is asked to do (look for feature names such as split TCP, NAT type, NetShield level, jail, bouncing). Cite file paths and commits or tags. Also note the local agent protocol itself (authentication with a certificate, what status it returns) since it shows how Proton negotiates per-connection features with a server.` },
  { key: 'server', p: `Sweep 3, the techniques underneath and their measured effect: what is known about Proton's server-side side of VPN Accelerator (for example terminating and re-originating TCP connections at the VPN server, i.e. split TCP / a performance-enhancing proxy in the sense of RFC 3135, larger buffers, congestion control choices, multi-threaded server processes, routing changes for long-distance connections). Then the general engineering: how split-TCP proxies at a VPN exit improve throughput over long, lossy paths (shorter control loops, local retransmission), their costs and failure modes (end-to-end semantics, ACK before delivery, memory per flow, MSS/MTU, ECN, TCP Fast Open, interaction with QUIC/UDP traffic which they cannot help), and independent measurements of VPN Accelerator or comparable split-TCP VPNs. Include academic or standards sources where they exist.` },
  { key: 'neighbours', p: `Sweep 4, neighbouring Proton features that also aim at speed, reliability or reachability, to learn from: Smart Protocol (automatic protocol and port selection and its fallback order), Stealth (WireGuard inside TLS), alternative routing for API reachability when Proton's API is blocked, connection retry and server selection (load scores, latency probing), how Proton handles MTU, reconnection after network changes, and its WireGuard-over-TCP option. For each: what it does, how (sources), and what is stated about results.` },
]

phase('Research')
const verified = await pipeline(
  SWEEPS,
  s => agent(`${RULES}\n\n${s.p}\n\nReport findings with sources, then open questions you could not resolve.`, { label: `research:${s.key}`, phase: 'Research', schema: FINDINGS }).then(r => r && ({ key: s.key, ...r })),
  (rep, s) => rep && agent(`${RULES}\n\nYou are an adversarial fact-checker. Another researcher produced the findings below about Proton VPN (sweep "${s.key}"). For EACH finding, re-open its sources (and look for better ones) and try to refute it: is the claim really stated or shown there, is the mechanism over-read, is a marketing figure presented as a measurement, is the code citation real (fetch the file at that path)? Default to "unsupported" when you cannot confirm. Give a corrected claim where the finding is partly right. Then list important facts the report missed, with sources.\n\nFindings: ${JSON.stringify(rep.findings)}`, { label: `verify:${s.key}`, phase: 'Verify', schema: VERDICTS }).then(v => ({ ...rep, check: v })),
)
const research = verified.filter(Boolean)
log(`research: ${research.length}/${SWEEPS.length} sweeps verified`)

const facts = research.map(r => ({
  sweep: r.key,
  summary: r.summary,
  findings: r.findings.map((f, i) => {
    const v = r.check && r.check.verdicts && r.check.verdicts.find(x => x.claim === f.claim)
    return { ...f, verdict: v ? v.verdict : 'unchecked', correctedClaim: v && v.correctedClaim, checkEvidence: v && v.evidence }
  }),
  missed: (r.check && r.check.missed) || [],
  openQuestions: r.openQuestions,
}))

phase('Map')
const MAP = {
  type: 'object',
  properties: { rows: { type: 'array', items: { type: 'object', properties: {
    technique: { type: 'string' }, cuvenToday: { type: 'string', description: 'what Cuven has, with file paths' }, gap: { type: 'string' }, fit: { type: 'string' }, risks: { type: 'string' },
  }, required: ['technique', 'cuvenToday', 'gap', 'fit', 'risks'] } }, notes: { type: 'string' } },
  required: ['rows', 'notes'],
}
const CTX = `Cuven is an iOS VPN (repository ${REPO}, read only; do not modify it or its worktrees). Read docs/roadmap/PRINCIPLES.md, DECISIONS.md, ROADMAP16.md (§1 binding decisions), DESIGN14-antidpi.md, DESIGN15-protocols.md, DESIGN12-neural.md, core/REGISTRY.md and the code under core/ (wg carriers and throttle controller, cuventransport relay, the patched quic-go in core/third_party/quic-go with BBR, cover, netpath, the in-tunnel client stack core/tunnel) and scripts/vps (the relay installer: kernel WireGuard plus cuven-wg-relay). Non-negotiables: fail closed; 高安全模式 never weaker; old relays, old clients and saved QR codes keep working (new behaviour only through negotiation); privacy (on-device only, no telemetry, nothing new persisted about sites, addresses, keys or traffic); the Network Extension stays within about 50 MB; honest claims, untested work ships as 实验性; in-house solutions preferred, and the higher-quality option even when it takes much more engineering. Owner resources: one VPS whose network the owner can adjust; Cloudflare R2; no lab devices, no Mac, no second relay.`
const maps = await parallel([
  () => agent(`${CTX}\n\nVerified research on Proton VPN Accelerator and related features (only rely on findings whose verdict is confirmed or corrected; treat others as unproven): ${JSON.stringify(facts)}\n\nMap each technique Proton uses (and each general technique the research covers) to what Cuven has today, with file paths, and state the gap.`, { label: 'map:today', phase: 'Map', schema: MAP }),
  () => agent(`${CTX}\n\nVerified research on Proton VPN Accelerator and related features (rely only on confirmed or corrected findings): ${JSON.stringify(facts)}\n\nDesign how each worthwhile technique would fit Cuven's architecture, going beyond Proton where possible. In particular: (1) split TCP at the relay exit (terminate the inner TCP flows that leave the relay, re-originate them with a strong congestion controller and right-sized buffers; Linux mechanisms such as TPROXY or a userspace stack; per-flow memory; negotiation with old clients via the WP-NEG feature bits; what happens on relay restart); (2) a client-side counterpart inside the Network Extension using the core's userspace TCP/IP stack (acknowledge device TCP locally and carry byte streams to the relay over QUIC streams or the TCP carrier instead of packets, avoiding TCP-over-lossy-tunnel effects), within the 50 MB budget; (3) anything else from the research (protocol auto-selection, reachability fallbacks, server selection, MTU). For each: mechanism, expected effect and how to measure it here (in-process harness, the VPS, CI), costs, failure modes, privacy and 高安全模式 impact, compatibility, and which of the tracks (hs, edge, shield, dns, tlab, shape, decide, wire, agile, app) should own it given docs/roadmap/SESSIONS.md.`, { label: 'map:design', phase: 'Map', schema: MAP }),
])
const [today, design] = maps

phase('Draft')
const DRAFT = { type: 'object', properties: { markdown: { type: 'string' }, workItems: { type: 'array', items: { type: 'object', properties: { id: { type: 'string' }, title: { type: 'string' }, track: { type: 'string' }, wave: { type: 'string' }, gate: { type: 'string' }, owner_decision_needed: { type: 'string' } }, required: ['id', 'title', 'track', 'wave', 'gate'] } } }, required: ['markdown', 'workItems'] }
const writeDraft = (extra) => agent(`${CTX}\n\nWrite DESIGN17 "What Cuven learns from Proton VPN Accelerator" in the style of the repository's other DESIGN documents (English prose, Chinese only for UI copy; sections numbered; short paragraphs; tables where they help). Structure: §0 summary and decisions; §1 what Proton does (only confirmed or corrected findings, each with its source URL; say clearly what is a Proton claim versus measured; list what remains unknown); §2 what Cuven has (from the mapping); §3 designs (one subsection per adopted technique with an id A1, A2, …: mechanism, negotiation and compatibility, privacy, 高安全模式, budget lines for memory and CPU, failure modes and fail-closed behaviour, the gate that must pass before it may be on, and the owner track and wave); §4 what we deliberately do not adopt and why; §5 open questions; §6 sources. No long quotes. Return the full markdown and the work items.\n\nResearch (with verdicts): ${JSON.stringify(facts)}\n\nMapping (today): ${JSON.stringify(today)}\n\nMapping (design): ${JSON.stringify(design)}${extra || ''}`, { label: extra ? 'draft:revise' : 'draft:first', phase: 'Draft', schema: DRAFT })
const first = await writeDraft()
const critic = await agent(`${CTX}\n\nYou are a completeness and honesty critic for the design draft below. Check: every statement about Proton is backed by a confirmed or corrected finding with its URL (list any that are not); nothing claims a speed-up as measured when it is not; each design keeps the non-negotiables (fail closed, 高安全模式, compatibility via negotiation, privacy, 50 MB, honest 实验性); each has a gate that can actually run here (in-process, CI, the owner's VPS) or is marked as a device/field gate; owners match docs/roadmap/SESSIONS.md; nothing important from the research is missing; and anything that conflicts with ROADMAP16 §1 binding decisions. Report concrete fixes.\n\nResearch: ${JSON.stringify(facts)}\n\nDraft: ${first ? first.markdown : '(missing)'}`, { label: 'draft:critic', phase: 'Draft' })
const final = await writeDraft(`\n\nThis is the revision. Previous draft: ${first ? first.markdown : '(missing)'}\n\nCritic's findings to fix: ${critic}`)
return { facts: facts.map(f => ({ sweep: f.sweep, summary: f.summary, counts: f.findings.reduce((a, x) => (a[x.verdict] = (a[x.verdict] || 0) + 1, a), {}), missed: f.missed, openQuestions: f.openQuestions })), workItems: final && final.workItems, markdown: final && final.markdown }
