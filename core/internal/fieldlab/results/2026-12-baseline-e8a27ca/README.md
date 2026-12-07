# Field lab baseline, dev e8a27ca (2026-12-06/07)

Measured with `cuven-fieldlab run -direction both -n 10 -paths <path>` from a clean build of e8a27ca, one run per
path, in a 4-CPU session container (see each JSON's machine block). The JSON files are the runner's scorecards, written
on one line each; nothing else was changed. The 1400-byte cell was named "cellular-like" then; it is the PMTU black hole
(no ICMP), which render now appends to its path.

`scorecard.md` is rendered from them with the verdict rules of the commit that added this directory:

    cd core && go build -tags 'fieldlab advlab' -o /tmp/fl ./internal/fieldlab/cmd/cuven-fieldlab
    d=internal/fieldlab/results/2026-12-baseline-e8a27ca
    /tmp/fl render -label "BASELINE e8a27ca, before the fixes, not for the README" -title "Baseline before hs A+B, patch 22 and edge's relay raise (dev e8a27ca) — not for the README" -note "$(cat $d/note.txt)" -out $d/scorecard.md \
        $d/clean.json $d/deep_queue.json $d/cellular-like.json $d/3_pct_loss.json

This is the BASELINE before the HTTPS/3 throughput fixes (hs's A+B, patch 22, edge's relay raise). It is not quoted in
the README. The post-fix table replaces it.
