package store

import (
	"bytes"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/pqpsk"
)

// TestStorePQChaos is a simulation standing in for DESIGN15 I12b's chaos runs: 1,000 runs, each with one fault at
// a random step of a rotation, through the real helper code (Store.PQ, keepRotated, revertStale) and the real key
// schedule, with virtual time, one device and a fake wg that never fails. It does not kill processes: the
// extension, helper and relay restarts of the design's oracle are device and VPS gates, not run here. The 10 s
// bound assumes the app reconnects once a second; a key reverted while connected takes the tunnel's 200 s stale
// check to notice. The
// device follows the extension's policy (wg/pq_psk.go):
//
//   - switch on: every connect rotates first; a failed rotation fails the connect, and the next connect, one
//     second later, rotates again;
//   - switch off: a device whose first handshake does not come within 5 s asks for a revert.
//
// After the fault the device and the kernel must agree on the peer's key (a working handshake) within 10 s.
// Faults: the request is lost; the helper dies before it sets the key; the answer is lost after it did; the
// extension restarts (losing PSK') and comes back with the switch on or off; an enrollment's syncconf runs
// before or after the rotation.
func TestStorePQChaos(t *testing.T) {
	const runs = 1000
	rng := rand.New(rand.NewPCG(7, 12))
	faults := []string{"request lost", "helper dies before set", "answer lost", "extension restarts on",
		"extension restarts off", "syncconf before", "syncconf after"}
	seen := map[string]int{}
	f := newPQFixture(t)
	name := "a"
	pub := f.pub(name)
	var device [32]byte
	copy(device[:], f.peers[name].PublicKey().Bytes())
	for run := range runs {
		fault := faults[rng.IntN(len(faults))]
		seen[fault]++
		// Each run starts a minute later, past the rate window, on a working rotated key.
		f.now = f.now.Add(2 * time.Minute)
		f.wg.handshakes[pub] = f.now
		clientKey, refused := f.rotate(name, bytes.Repeat([]byte{9}, 32))
		if refused != "" {
			t.Fatalf("run %d: setup rotation refused: %s", run, refused)
		}
		switchOn := true
		start := f.now
		// One faulty rotation attempt.
		switch fault {
		case "request lost", "helper dies before set":
			// Nothing reached the kernel; the connect failed.
		case "answer lost":
			if _, refused := f.rotate(name, bytes.Repeat([]byte{9}, 32)); refused != "" {
				t.Fatalf("run %d: %s", run, refused)
			}
			// The kernel has a key the device never saw.
		case "extension restarts on":
			clientKey = nil
		case "extension restarts off":
			clientKey, switchOn = nil, false
		case "syncconf before", "syncconf after":
			if fault == "syncconf after" {
				if clientKey, refused = f.rotate(name, bytes.Repeat([]byte{9}, 32)); refused != "" {
					t.Fatalf("run %d: %s", run, refused)
				}
			}
			if err := f.s.syncConf(t.Context()); err != nil {
				t.Fatalf("run %d: syncconf: %v", run, err)
			}
		}
		if fault != "syncconf before" && fault != "syncconf after" {
			clientKey = nil // the failed or restarted connect holds no key
		}
		// Recovery under the device's policy, one connect per virtual second.
		recovered := false
		for f.now.Sub(start) <= 10*time.Second {
			f.now = f.now.Add(time.Second)
			if clientKey != nil && bytes.Equal(clientKey, f.wg.psks[pub]) {
				recovered = true
				break
			}
			if switchOn {
				clientKey, refused = f.rotate(name, bytes.Repeat([]byte{9}, 32))
				if refused != "" {
					clientKey = nil
				}
				continue
			}
			// Switch off: the device uses the static key; after 5 s without a handshake it reverts.
			clientKey = f.static[name]
			if !bytes.Equal(clientKey, f.wg.psks[pub]) && f.now.Sub(start) >= 5*time.Second {
				body, _ := pqpsk.RevertRequest(device, f.dh(name), bytes.Repeat([]byte{4}, 32))
				req, _ := pqpsk.ParseRequest(body)
				if _, refused := f.s.PQ(t.Context(), req, bytes.Repeat([]byte{4}, 32)); refused != "" {
					t.Fatalf("run %d: revert refused: %s", run, refused)
				}
			}
		}
		if !recovered {
			t.Fatalf("run %d (%s): no working handshake within 10 s", run, fault)
		}
	}
	for _, fault := range faults {
		if seen[fault] == 0 {
			t.Fatalf("fault %q never ran", fault)
		}
	}
	t.Logf("faults: %v", seen)
}
