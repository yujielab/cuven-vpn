# Solomon's upload controller: NewReno against BBRv3 (lab install), with WireGuard-1280

`TestUplinkCC` in `core/internal/fieldlab/speed` (dns's netns lab), branch claude/r16-shield-fq.

- **Setup:** n = 3, sender set cubic, an 8 s window after a warm-up of max(5 s, 20 RTT). This is a diagnostic run,
  not for publication (n < 10). The full scorecard is in `scorecard.md`.
- **The rows:**
  - BBRv3 is installed for the client's upload before its gate (`wg.LabInstallBBR3`).
  - The download stays NewReno in both Solomon rows, because the relay grants no `bb3` before the gate. The download
    columns are a control.
  - The clean 80 ms path has a 1-BDP drop-tail queue, so it is also the 1-BDP cell.

| path | metric | Solomon NewReno (ref) | Solomon BBRv3 upload | WireGuard-1280 |
|---|---|---|---|---|
| clean 20 Mbit/s 80 ms (1 BDP) | RPM under upload | 428 (389–468) | 469 (301–638) | 441 |
| | RPM under download (control) | 440 | 440 | 441 |
| | goodput up, Mbit/s | 17.18 | **16.91 (−1.6 %)** | 18.33 |
| | goodput down (control) | 17.11 | 17.10 | 18.31 |
| 1 s FIFO | RPM under upload | 144 (38–251) | **651 (318–983)** | 117 |
| | RPM under download (control) | 220 (4–436) | 162 (94–229) | 118 |
| | goodput up | 17.19 | **16.44 (−4.4 %)** | 18.33 |
| | goodput down (control) | 17.10 | 17.27 | 18.33 |
| | upload share against one direct NewReno flow (50 = even) | 7.1 % (3.4–10.9) | 7.5 % (2.7–12.3) | 13.2 % (4.4–21.9) |
| 1 % loss | RPM | not measured: no row loads the line (< 2 Mbit/s), so the cell's floor rejects every run | | |
| | goodput up | 1.59 (0.29–2.88) | 1.53 (0.56–2.49) | 1.41 |
| | goodput down (control) | 1.24 | 1.03 | 1.16 |

- **Working latency under upload:** BBRv3 wins clearly on the 1 s FIFO path, 4.5× NewReno and 5.6× WireGuard. On the
  clean 1-BDP path the gain is not significant.
- **Goodput cost:** small, but in every loaded cell. −1.6 % clean and −4.4 % on the FIFO path (intervals do not
  overlap). At 1 % loss there is no difference.
- **Fairness:** no cost against NewReno. Beside one direct NewReno flow, every tunnel row gets under 15 % of the
  FIFO bottleneck, BBRv3 like NewReno. The tunnel is the one being starved, not the aggressor; that is worth its own
  look, since WireGuard also gets only 13 %.
- **Not measured:** download with BBRv3 (needs the relay gate) and the 1 % loss RPM.
