//go:build fieldlab && advlab && linux

package speed

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
)

// BlockDeadline is how long a block cell waits for a row to recover: a row still blocked then counts as failed at
// this value. The best rival for this cell, a multi-protocol sing-box urltest, takes about 97 s (median, n=5;
// docs/roadmap/handoff/2026-12-08/STATUS-2026-12-08.md): longer than the deadline, cited rather than run.
var BlockDeadline = 30 * time.Second

// BlockCells measure recovery from a censor that starts blocking one transport in the middle of a session (Solomon
// reconnect track, "survives a QUIC or a TCP block" with a time): after one connect proves the row up, the bridge drops
// every UDP packet (first cell) or every TCP packet (second cell), both ways, from then on; the figure is the time
// from the block to the first response byte of a new inner connection. A new attempt starts every 100 ms (each with
// max(1 s, 4 RTT) to answer), as in ReconnectCell. A single-transport row is expected to fail one of the two: the
// cell's question is the worst of the two per row. Optional measure "block" (matrix.OptionalMeasures).
func BlockCells(path Path, protocols []Protocol, set Settings) []fieldlab.Cell {
	return []fieldlab.Cell{
		blockCell(path, protocols, set, "UDP", 17),
		blockCell(path, protocols, set, "TCP", 6),
	}
}

func blockCell(path Path, protocols []Protocol, set Settings, name string, proto byte) fieldlab.Cell {
	c := newCell("recover after a mid-session "+name+" block, "+path.Name,
		"block to the first response byte of a new inner connection", "ms", false, path, protocols, set)
	attempt := max(time.Second, 4*(path.Up.Delay+path.Down.Delay))
	prepare(&c, preflight(path, protocols, set))
	runCell(&c, set.N, set.MaxRuns, seeds, func(k, i int, seed uint64) fieldlab.Run {
		var v float64
		err := withSession(path, protocols[k], set, seed, func(b *Bridge, s Session) error {
			job := Job{Kind: "connect", Deadline: 30 * time.Second, Sender: set.Sender}
			if _, err := Run(b, s, job); err != nil {
				return fmt.Errorf("connect before the block: %w", err)
			}
			time.Sleep(time.Second) // the session settles, as a page in use
			b.SetFilter(Filter(func(pkt []byte, _ bool, _ time.Time) (bool, bool) { return ipProto(pkt) == proto, false }))
			start := time.Now()
			noteBlock(name, protocols[k].Name(), start)
			job.Deadline = attempt
			won := make(chan time.Time, 1)
			stop := make(chan struct{})
			var wg sync.WaitGroup
			tick := time.NewTicker(100 * time.Millisecond)
			timeout := time.After(BlockDeadline)
			defer func() { close(stop); tick.Stop(); wg.Wait() }()
			for {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if r, err := Run(b, s, job); err == nil {
						select {
						case won <- time.Unix(0, r.End):
						default:
						}
					}
				}()
				select {
				case end := <-won:
					v = float64(end.Sub(start)) / float64(time.Millisecond)
					return nil
				case <-timeout:
					return ConnectError{fmt.Errorf("no inner connection within %v of the %s block", BlockDeadline, name)}
				case <-tick.C:
				}
			}
		})
		return result(v, err, BlockDeadline.Seconds()*1000)
	})
	judge(&c, path)
	return c
}

// ipProto is an IP packet's transport protocol (IPv4's protocol, IPv6's next header), or 0.
func ipProto(pkt []byte) byte {
	switch {
	case len(pkt) >= 20 && pkt[0]>>4 == 4:
		return pkt[9]
	case len(pkt) >= 40 && pkt[0]>>4 == 6:
		return pkt[6]
	}
	return 0
}

// noteBlock records when a block started in FIELDLAB_SPEED_STATS/blocks.log (with the engines' carrier logs there),
// when that directory is set.
func noteBlock(transport, row string, at time.Time) {
	dir := os.Getenv("FIELDLAB_SPEED_STATS")
	if dir == "" {
		return
	}
	if f, err := os.OpenFile(filepath.Join(dir, "blocks.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		fmt.Fprintf(f, "%s %s block, %s\n", at.UTC().Format("15:04:05.000"), transport, row)
		f.Close()
	}
}
