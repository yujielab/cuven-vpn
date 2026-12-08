# Lab worker A (loss3, clean): paused hand-in

Paused by the coordinator on 2026-12-08 07:26 UTC, 13 min into the run. Build: prototype pin 9429b37.

- Finished: `clean`, bulk upload, rows 高安全-rc and 高安全 (n=10 each), in `matrix-clean.partial.json`.
- Not run: `clean` upload for 标准 and all rivals, `clean` download, all of `loss3`. No `MATRIX.md` exists yet
  (the harness writes it when a path finishes).
- Grant check: the 高安全-rc row's 10 session lines show `granted=cw+ev4+rc`. The 标准 row was interrupted
  mid-cell, so its `trm` grant is not yet checked.
- Resume: rerun the same command into the same OUT directory (`/tmp/rc-out-a`, if the container survives).
