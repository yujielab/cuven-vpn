# The `bbrq` download cells (2026-12-06, evening)

`download.md` and `download.md.json` are the lab's own output, unedited. Provenance:

- The relay and lab client were built from 4e13ba2 with the uncommitted change that became 5dd7c88 (quic-go patch
  23 and Rome's `bbrq` default): `download.md` says `4e13ba2…+dirty`, and its binary hashes are that build's.
- The JSON's `commit` (5dd7c88) was read when the file was written, after 5dd7c88 was committed. The hashes in both
  files are the same dirty build.
- In that build the rows ran the lab client's own sender, which only acknowledges in a download, as BBRv1
  (`-cc bbr`); 5dd7c88's `rows.go` changed it to `bbrq` for uploads.
- The relay's sender is what these cells measure: `bbrq` for `rome-bbr`, plain BBRv1 for `rome-bbr1`. Patch 23's
  later fallback to the 4-packet window (when the gentle PROBE_RTT finds no RTT within 1.125 times the expired
  minimum) is not in this build; `../../2026-12-07-lead.md` measures the build with it.
