//go:build sim

package sim

import (
	"context"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

// TestStackBulk runs the real stack (wg.Tunnel, the HTTPS/3 relay, wireguard-go) in the bubble: a WireGuard
// handshake through the relay and a 4 MiB inner TCP download through a 20 Mbit/s, 40 ms path.
func TestStackBulk(t *testing.T) {
	done := make(chan string, 1)
	go func() {
		synctest.Test(t, func(t *testing.T) {
			imp := Impairment{RateBps: 20e6, Delay: 20 * time.Millisecond}
			path := NewPath(imp, imp, 1)
			start := time.Now()
			stack, err := StartStack(path, nil)
			if err != nil {
				t.Errorf("start: %v", err)
				_ = path.Endpoint(0).Close()
				_ = path.Endpoint(1).Close()
				done <- "start failed"
				return
			}
			opened := time.Since(start)
			ctx, cancel := context.WithCancel(context.Background())
			client, server := stack.Conns(ctx)
			r := TCPTransfer(client, server, TCPOptions{Bytes: 4 << 20, MSS: 1200, CC: Cubic, Deadline: 2 * time.Minute})
			cancel()
			stack.Close()
			_ = path.Endpoint(0).Close()
			_ = path.Endpoint(1).Close()
			synctest.Wait()
			t.Logf("opened in %v virtual; %d bytes in %v (%.2f Mbit/s), %d retransmits, partial %v",
				opened, r.Bytes, r.Duration, r.Goodput()/1e6, r.Retransmits, r.Partial)
			if r.Partial || r.Goodput() < 10e6 {
				t.Errorf("goodput %.2f Mbit/s", r.Goodput()/1e6)
			}
			done <- "ok"
		})
	}()
	select {
	case outcome := <-done:
		if outcome != "ok" {
			t.Fatal(outcome)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the stack did not finish within 60 s of real time: something in it blocks non-durably")
	}
}

// TestStackCalibration is F8 on the real stack: the cells that the real-time harness also ran
// (pathclass/testdata/realtime-2026-12-02.jsonl), compared by their mean downstream loss and rate. By default it runs
// one cell, policed-10mbit-64k, and holds its loss to the band path.go documents; CUVEN_SIM_CALIBRATE=1 runs all
// five and prints them (the figures path.go quotes).
func TestStackCalibration(t *testing.T) {
	all := os.Getenv("CUVEN_SIM_CALIBRATE") == "1"
	want := map[string]bool{"policed-10mbit-64k": true}
	if all {
		want = map[string]bool{"clean": true, "udp-policed-2mbit": true, "policed-10mbit-64k": true, "bloat": true, "lossy-1pct": true}
	}
	for _, cell := range Cells() {
		if !want[cell.Name] {
			continue
		}
		cell.Duration = 60 * time.Second
		ws := RunStack(t, cell, 1)
		var sent, recv, missing, bytes uint64
		for _, w := range ws[1:] {
			sent += w.Window.Sent
			recv += w.Window.Received
			missing += w.Window.Missing
			bytes += w.Window.Bytes
		}
		n := float64(len(ws) - 1)
		loss := 100 * float64(missing) / float64(recv+missing)
		t.Logf("%-20s down loss %.2f %%, %.2f Mbit/s, up/down packets %.2f, srtt %v",
			cell.Name, loss, float64(bytes)*8/10e6/n, float64(sent)/float64(recv), ws[len(ws)-1].Window.SRTT)
		// path.go: the Sim reads 1.36 % here, the real tunnel 1.16–1.29 %; a drift of more than 0.3 points means the
		// documented calibration no longer holds.
		if cell.Name == "policed-10mbit-64k" && (loss < 1.06 || loss > 1.66) {
			t.Errorf("policed-10mbit-64k loses %.2f %%, outside the documented 1.36 ± 0.3 %%", loss)
		}
	}
}
