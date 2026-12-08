//go:build sim

package sim

import (
	"context"
	"fmt"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/yujielab/cuven-vpn/core/wg"
)

// The first data packet after a redial (efficiency handoff, open bug 1: "the first data datagram sent within ~2 ms
// of a new HTTPS/3 carrier is lost in 2–3 of 30 single-packet runs; 30/30 with a 30 ms pause"). Each trial: a
// fresh stack on a clean 20 Mbit/s, 80 ms path; one exchange; Sleep; 200 s (WireGuard's keys expire after 180 s,
// the carrier idles); Wake with the redial; after SIM_SETTLE_MS, one inner UDP packet; it must reach the server
// within 3 s. Run: go test -tags sim -run TestFirstPacketAfterRedial ./internal/sim -v (SIM_TRIALS, SIM_SETTLE_MS).

func firstPacketTrial(t *testing.T, seed uint64, settle time.Duration) (arrived bool, after time.Duration, note string) {
	synctest.Test(t, func(t *testing.T) {
		imp := Impairment{RateBps: 20e6, Delay: 40 * time.Millisecond, Overhead: 28}
		path := NewPath(imp, imp, seed)
		defer func() {
			_ = path.Endpoint(0).Close()
			_ = path.Endpoint(1).Close()
		}()
		stack, err := StartStackWith(path, StackOptions{})
		if err != nil {
			note = "start: " + err.Error()
			return
		}
		defer synctest.Wait()
		defer stack.Close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		client, server := stack.Conns(ctx)
		got := make(chan string, 16)
		go func() {
			buf := make([]byte, 2048)
			for {
				n, _, err := server.ReadFrom(buf)
				if err != nil {
					return
				}
				got <- string(buf[:n])
			}
		}()
		// One exchange first: the tunnel is up and has carried data.
		for i := 0; ; i++ {
			_, _ = client.WriteTo([]byte("hello"), nil)
			select {
			case <-got:
			case <-time.After(time.Second):
				if i < 10 {
					continue
				}
				note = "no first exchange"
				return
			}
			break
		}
		stack.Client.Sleep()
		time.Sleep(200 * time.Second)
		redial := stack.Client.Wake(true)
		time.Sleep(settle)
		sent := time.Now()
		_, _ = client.WriteTo([]byte("first"), nil)
		deadline := time.After(3 * time.Second)
		for {
			select {
			case m := <-got:
				if m == "first" {
					arrived, after = true, time.Since(sent)
					note = fmt.Sprintf("redial=%v carrier=%s", redial, stack.Client.Carrier())
					return
				}
			case <-deadline:
				note = fmt.Sprintf("redial=%v carrier=%s", redial, stack.Client.Carrier())
				return
			}
		}
	})
	return arrived, after, note
}

func TestFirstPacketAfterRedial(t *testing.T) {
	if os.Getenv("SIM_TRIALS") == "" {
		t.Skip("set SIM_TRIALS")
	}
	trials, settle := envInt("SIM_TRIALS", 30), time.Duration(envInt("SIM_SETTLE_MS", 0))*time.Millisecond
	if os.Getenv("SIM_GAPHOLD") == "1" {
		wg.EnableGapHold(true)
		defer wg.EnableGapHold(false)
	}
	lost, slow := 0, 0
	for i := range trials {
		ok, after, note := firstPacketTrial(t, uint64(7000+i), settle)
		switch {
		case !ok:
			lost++
		case after > 500*time.Millisecond:
			slow++
		}
		t.Logf("trial %d: arrived=%v after=%v %s", i, ok, after.Round(time.Millisecond), note)
	}
	fmt.Printf("FIRSTPACKET settle=%v trials=%d lost=%d slow(>500ms)=%d\n", settle, trials, lost, slow)
}
