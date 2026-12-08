LAB WORKER brief (R18 robustness, coordinator's 高安全 loss-robustness prototype "reliable carriage", rc)

You run measurements only; you write no product code. Read BRIEF-common.md first (lab setup, HARD RULES, commit
trailer, push protocol). Your container must run NOTHING else while a measurement runs (no go build/test: CPU load
voids runs).

Build once, at the pinned prototype commit (other sub-tracks push work in progress to the same branch, so do not
build from the branch tip):

    apt-get install -y iproute2 util-linux wireguard-tools libnss3-tools
    scripts/lab/build-rivals.sh                       # ~10 min
    git fetch origin claude/r18-fable-robustness
    git worktree add /tmp/rc-pin 9429b376a852efe36a58375cdeff33567688dca8
    mkdir -p /tmp/rc-out-<KEY>
    (cd /tmp/rc-pin/core && go build -tags 'fieldlab advlab' -o /tmp/rc-out-<KEY>/cuven-matrix ./internal/fieldlab/cmd/cuven-matrix)

Run (from /tmp/rc-pin/core, so the relay is built from the pinned commit and the scorecard records it), as
background jobs that end on their own (add -stop-after 75m and re-run the same command until it exits 0; it resumes):

    cd /tmp/rc-pin/core && /tmp/rc-out-<KEY>/cuven-matrix -bin $HOME/.cache/cuven-fieldlab/bin -out /tmp/rc-out-<KEY> \
      -n 10 -paths <PATHS> -measures up,down -stop-after 75m \
      -rivals "wireguard,hysteria2-bbr,hysteria2-brutal,tuic-v5,vless-reality-vision" \
      -solomon "高安全-rc=obf:1,transport:0,hs:1,ref:1,env:CUVEN_R18_RC=1,relay:-reliable-carriage=on;高安全=obf:1,transport:0,hs:1;标准=obf:1,transport:0,cc:0"

- Worker A (KEY=a): PATHS = loss3,clean
- Worker B (KEY=b): PATHS = loss10,loss1

Check in the first run's JSON that the 高安全-rc row's session line shows "granted=...+rc" (the relay granted reliable
carriage) and the 标准 row shows "trm"; if not, stop and report.

Hand in: copy settings.json, matrix-*.json, MATRIX.md and matrix-*.md from /tmp/rc-out-<KEY> to
core/internal/fieldlab/results/r18-robustness-rc/<KEY>/ on the branch (in your normal checkout, not the worktree),
commit (trailer lines from BRIEF-common.md), fetch+merge, push. Push partial results after each finished path.
Report to "@parent" after each path: the path, and per row mean [95 % CI] n for up and down, the void counts, and
anything odd (rows that failed to connect, "NOT COMPARABLE" notes). Final report by SGT 2026-12-09 00:00 at the
latest; if a path is not finished by then, report what is done.
