package rometest

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// labExp sets the experiment switches for one cell (client and relay share the process's set).
func labExp(t testing.TB, csv string) {
	t.Helper()
	exp.Set(csv)
	t.Cleanup(func() { exp.Set("") })
}

// labArmSet applies an arm for one cell.
func labArmSet(t testing.TB, a labArm) { labExp(t, a.exp) }

// labArm is one switch set a cell runs with.
type labArm struct {
	name, exp string
	cc        string // the relay's Rome sender (-rome-quic-cc); "" its default
}

// opts is the relay's options for the arm.
func (a labArm) opts() Options {
	if a.cc == "" {
		return Options{}
	}
	return Options{Configure: func(o *cuventransport.RomeOptions) { o.QUICSender = a.cc }}
}

// romeAllExp is rome-final.sh's Rome-all switch list as merged into this branch (connect, cc, udpfec), both ends.
const romeAllExp = "pipeline,early-flows,cc-rttconfirm,cc-drain,cc-lt-police,up-cc=losstol,udpfec"

// labArms are the switch sets the cells compare; ROME_UDP_LAB_ARMS=name,name picks some.
func labArms() []labArm {
	all := []labArm{
		{"default", "", ""},
		{"udpfec", "udpfec", ""},
		{"all", romeAllExp, "losstol"},
		{"udpfec-deflevels", "udpfec,udpfec-levels=default", ""},
		{"all-nofec", strings.Replace(romeAllExp, ",udpfec", "", 1), "losstol"},
	}
	pick := os.Getenv("ROME_UDP_LAB_ARMS")
	if pick == "" {
		return all
	}
	var out []labArm
	for _, a := range all {
		for _, p := range strings.Split(pick, ",") {
			if a.name == p {
				out = append(out, a)
			}
		}
	}
	return out
}

func lossName(l float64) string {
	switch l {
	case 0:
		return "clean"
	case 0.01:
		return "loss1"
	case 0.03:
		return "loss3"
	case 0.10:
		return "loss10"
	}
	return "loss"
}

// The inner QUIC download cell (in-process emulation): goodput of a NewReno inner download across the tunnel.
// origin-1200 is an origin that keeps 1200-byte packets (most of the Internet's QUIC servers), origin-pmtud one
// that grows them to what its path to the relay takes (quic-go, the field lab's origin: 1452 on loopback).
func TestRomeUDPLabDownload(t *testing.T) {
	warm, measure := 2*time.Second, 6*time.Second
	losses := []float64{0}
	if labLong() {
		warm, measure = 3*time.Second, 17*time.Second
		losses = []float64{0, 0.01, 0.03, 0.10}
	}
	for _, origin := range []struct {
		name string
		max  int
	}{{"origin-1200", 1200}, {"origin-pmtud", 0}} {
		for _, loss := range losses {
			for _, arm := range labArms() {
				t.Run(origin.name+"/"+arm.name+"/"+lossName(loss), func(t *testing.T) {
					labArmSet(t, arm)
					s, link, _ := labSession(t, labPath(loss), arm.opts())
					u, err := s.OpenUDP()
					if err != nil {
						t.Fatal(err)
					}
					res := runDownload(t, u, link, originQUIC(t, origin.max), 1252, warm, measure)
					t.Logf("in-process emulation, %v, %s, switches %q: %v; link down %+v; udp %+v; relay %s", labPath(loss), origin.name, arm.exp, res, link.down.snapshot(), s.Stats().UDP, relayFEC())
				})
			}
		}
	}
}

// The real-time cell (in-process emulation): 250 packets a second of 1000 bytes echoed by the origin.
func TestRomeUDPLabRealtime(t *testing.T) {
	d := 4 * time.Second
	losses := []float64{0}
	if labLong() {
		d = 20 * time.Second
		losses = []float64{0, 0.01, 0.03, 0.10}
	}
	for _, loss := range losses {
		for _, arm := range labArms() {
			t.Run(arm.name+"/"+lossName(loss), func(t *testing.T) {
				labArmSet(t, arm)
				s, link, _ := labSession(t, labPath(loss), arm.opts())
				u, err := s.OpenUDP()
				if err != nil {
					t.Fatal(err)
				}
				res := runRealtime(t, u, link, originEcho(t), 250, 1000, d)
				t.Logf("in-process emulation, %v, switches %q: %v; udp %+v; relay %s", labPath(loss), arm.exp, res, s.Stats().UDP, relayFEC())
				if loss == 0 && res.loss() > 0.02 {
					t.Errorf("clean path: %.2f %% of the packets had no echo", res.loss()*100)
				}
			})
		}
	}
}

// relayFEC is the relay's udpfec counters so far (process-wide, cumulative across cells).
func relayFEC() string {
	c := &cuventransport.RomeFECCounters
	return fmt.Sprintf("{over room %d, fit drops %d, capband %d, repairs %d, retransmits %d, recovered %d, local drops %d, split %d}", cuventransport.RomeUDPOverRoom.Load(), cuventransport.RomeFitDrops.Load(), cuventransport.RomeCapBand.Load(), c.RepairsSent.Load(),
		c.Retransmits.Load(), c.Recovered.Load(), c.LocalDrops.Load(), cuventransport.RomeFECSplit.Load())
}
