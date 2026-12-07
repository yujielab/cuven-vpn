# romelab

Cuven Rome against Hysteria 2 on fieldlab's emulated paths. See `docs/roadmap/handoff/rome-fieldlab.md` for the plan,
the rows and the rules. Run output goes to `results/`, which is not committed on the release line: the measured
results are on branch claude/dazzling-cannon-a8slgc (c5896d56).

```sh
./setup.sh /tmp/romelab-bin
ROMELAB_CELLS=bulk-down CUVEN_FIELDLAB_PATHS='3 % loss' ROMELAB_OUT=/tmp/out.md ./run.sh /tmp/romelab-bin
```
