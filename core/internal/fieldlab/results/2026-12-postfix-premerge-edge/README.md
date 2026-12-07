# Field lab, post-fix, pre-merge for edge's relay (2026-12-07)

Measured with `internal/fieldlab/quotable.sh` (PATHS="clean deep-queue loss-3", N=10) from a clean build of a local
merge (9aacc08f) of dev 4a5581fc, shape 1b399075 and edge fdf204b0, in a 4-CPU session container. The JSON files are
the runner's per-path scorecards on one line each, content unchanged. `scorecard.md` is rendered from them:

    cd core && go build -tags 'fieldlab advlab' -o /tmp/fl ./internal/fieldlab/cmd/cuven-fieldlab
    d=internal/fieldlab/results/2026-12-postfix-premerge-edge
    /tmp/fl render -label "post-fix, pre-merge for edge's relay (dev 4a5581fc + edge fdf204b0), not for the README" -title "Post-fix table, pre-merge for edge's relay: dev 4a5581fc + shape 1b399075 + edge fdf204b0 (local merge 9aacc08f)" -note "$(cat $d/note.txt)" -out $d/scorecard.md \
        $d/clean.json $d/deep-queue.json $d/loss-3.json

Pre-merge for edge's relay: not for the README until edge's relay is on dev and the table is rerun or confirmed there.
