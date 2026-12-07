# Option C arms, pre-merge (2026-12-07)

Measured with `internal/fieldlab/quotable.sh` (PATHS="clean deep-queue loss-1 blackhole-1400 fragment-1400", N=3,
ROWS="solomon:split=0,ref=1,solomon:split=1,wireguard,wireguard-1280") from a clean build of a local merge (05b98c05)
of dev 86af8eb0, shape 18a75349 and hs 6d111538. Not for the README. Re-render:

    cd core && go build -tags 'fieldlab advlab' -o /tmp/fl ./internal/fieldlab/cmd/cuven-fieldlab
    d=internal/fieldlab/results/2026-12-option-c-arms-premerge
    /tmp/fl render -label "pre-merge, not for the README (option C arms; dev 86af8eb0 + hs 6d111538)" -title "Option C arms, pre-merge, not for the README: dev 86af8eb0 + shape 18a75349 + hs 6d111538 (local merge 05b98c05)" -note "$(cat $d/note.txt)" -out $d/scorecard.md \
        $d/clean.json $d/deep-queue.json $d/loss-1.json $d/blackhole-1400.json $d/fragment-1400.json
