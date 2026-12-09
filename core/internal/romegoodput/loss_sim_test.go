//go:build sim

package romegoodput

import (
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// hyBrutal is a port of Hysteria 2's Brutal (apernet/hysteria core/internal/congestion/brutal, v2): it paces at the
// configured rate (bytes per second of QUIC packets, as quic-go counts them: UDP payload, no IP or UDP header)
// divided by the acknowledged share of the last five one-second slots' packets (1 under 50 samples, never under
// 0.8), with a window of twice that rate times the smoothed RTT.
type hyBrutal struct {
	bps     float64
	rtt     congestion.RTT
	mss     int
	epoch   time.Time
	slots   [5]struct{ sec, acked, lost int64 }
	ackRate float64
}

func newHyBrutal(bps float64) *hyBrutal { return &hyBrutal{bps: bps, ackRate: 1} }

func (b *hyBrutal) Start(st congestion.State) {
	b.rtt, b.mss, b.epoch = st.RTT, st.MaxDatagramSize, st.Now
}
func (b *hyBrutal) OnPacketSent(congestion.SentPacket) {}
func (b *hyBrutal) OnRTTUpdated()                      {}
func (b *hyBrutal) OnCongestionEvent(int64, bool)      {}
func (b *hyBrutal) OnPacketAcked(int64, int)           {}
func (b *hyBrutal) OnSpuriousLoss(int64)               {}
func (b *hyBrutal) OnPTO(time.Time)                    {}
func (b *hyBrutal) SetMaxDatagramSize(n int) {
	if n > 0 {
		b.mss = n
	}
}
func (b *hyBrutal) OnAckEvent(e congestion.AckEvent) {
	sec := int64(e.Time.Sub(b.epoch) / time.Second)
	sl := &b.slots[sec%5]
	if sl.sec != sec {
		sl.sec, sl.acked, sl.lost = sec, 0, 0
	}
	sl.acked += int64(len(e.Acked))
	sl.lost += int64(len(e.Lost))
	var acked, lost int64
	for _, s := range b.slots {
		if s.sec > sec-5 {
			acked, lost = acked+s.acked, lost+s.lost
		}
	}
	if acked+lost < 50 {
		b.ackRate = 1
		return
	}
	b.ackRate = max(float64(acked)/float64(acked+lost), 0.8)
}
func (b *hyBrutal) PacingRate() float64 { return b.bps / b.ackRate }
func (b *hyBrutal) Window() int {
	srtt := b.rtt.SmoothedRTT()
	if srtt <= 0 {
		return 10240
	}
	return max(int(2*b.PacingRate()*srtt.Seconds()), b.mss)
}
func (b *hyBrutal) CanSend(inFlight int) bool { return inFlight < b.Window() }

// romeFinal is scripts/lab/final.sh's ROME_ALL_SWITCHES as far as a bulk transfer sees them: pmtu1500, ackdec,
// ackdec-loss, nofullpad, udpfec's envelope, and losstol on both ends with the cc switches of the final row;
// romeFinal("prev") is the row before rome-goodput2 added ackdec-loss and cc-lt-bias=3.
func romeFinal(extra string) row {
	r := romeRow("Rome final", true, true, true)
	r.datagramPrefix = udpfecPrefix
	r.cc = "losstol"
	r.exp = "pmtu1500,ackdec,ackdec-loss,nofullpad,udpfec,cc-rttconfirm,cc-drain,cc-lt-police,cc-lt-bias=3,cc-resume,losstol"
	r.client.AckDecimationLossPause, r.server.AckDecimationLossPause = true, true // ackdec-loss, as the ends set it
	if extra == "prev" {                                                          // the final row before rome-goodput2: no ackdec-loss, no cc-lt-bias
		r.name = "Rome final (before)"
		r.exp = "pmtu1500,ackdec,nofullpad,udpfec,cc-rttconfirm,cc-drain,cc-lt-police,cc-resume,losstol"
		r.client.AckDecimationLossPause, r.server.AckDecimationLossPause = false, false
		return r
	}
	if strings.Contains(extra, "noackdec") { // an A/B arm: the row without ackdec
		r.client.AckDecimation, r.server.AckDecimation = false, false
		r.exp = strings.Replace(r.exp, "ackdec,", "", 1)
		extra = strings.Trim(strings.Replace(extra, "noackdec", "", 1), ",")
		r.name += "-ackdec"
	}
	if strings.Contains(extra, "ackdec-loss") { // quic-go patch 52, as the relay and the client set it
		r.client.AckDecimationLossPause, r.server.AckDecimationLossPause = true, true
	}
	if extra != "" {
		r.name += "+" + extra
		r.exp += "," + extra
	}
	return r
}

// romeDefaults is Rome as it ships after rome-builtin2: the built-in switches only (core/rome/exp's builtin
// table: ackdec with ackdec-loss, losstol both ways with cc-rttconfirm, cc-drain and cc-lt-police), FullPad, no
// pmtu1500 or nofullpad (held), the client's rwin=6144 receive window.
func romeDefaults() row {
	r := romeRow("Rome defaults", false, true, false)
	r.cc = "losstol"
	r.exp = "" // the builtin table
	r.client.AckDecimationLossPause, r.server.AckDecimationLossPause = true, true
	r.client.MaxStreamReceiveWindow = 6144 << 10
	return r
}

func hy2Brutal() row {
	r := hy2Row()
	r.name = "HY2-brutal"
	line := float64(rateBps)
	if policedPath {
		line = policedLine
	}
	r.ctrl = func() congestion.Controller { return newHyBrutal(line / 8) } // the lab's config: the path's rate
	return r
}

// TestGoodputLoss is the lab's loss paths (ROME_GOODPUT_LOSS, default 0.10: Bernoulli loss each way before the
// queue, as advlab/emulate drops; ROME_GOODPUT_POLICED=1: the policed path) with the real quic-go stacks: HY2-bbr,
// HY2-brutal at the line's rate, and Rome's final row before and after rome-goodput2. ROME_GOODPUT_EXTRA adds rows
// (switch sets separated by ';', "noackdec" drops ackdec); ROME_GOODPUT_SEED moves the seeds; ROME_GOODPUT_CELLS=down
// runs the download alone. It reports goodput over the lab's window, the paired difference against Brutal with its 95 % CI, the
// sender's queue (SRTT − min RTT) and the bytes it sent per payload byte delivered.
//
// Run: ROME_GOODPUT_N=6 go test -tags sim -run TestGoodputLoss -v ./internal/romegoodput
func TestGoodputLoss(t *testing.T) {
	t.Cleanup(func() { quic.SetMaxReceivePacketSize(0); exp.Set("") })
	n := 3
	if v, err := strconv.Atoi(os.Getenv("ROME_GOODPUT_N")); err == nil && v > 0 {
		n = v
	}
	loss := 0.10
	if v, err := strconv.ParseFloat(os.Getenv("ROME_GOODPUT_LOSS"), 64); err == nil && v >= 0 {
		loss = v
	}
	seed0 := uint64(2000)
	if v, err := strconv.Atoi(os.Getenv("ROME_GOODPUT_SEED")); err == nil && v > 0 {
		seed0 = uint64(v)
	}
	policedPath = os.Getenv("ROME_GOODPUT_POLICED") != ""
	t.Cleanup(func() { policedPath, oneWay, queueBytes = false, 40*time.Millisecond, 0 })
	if v, err := strconv.Atoi(os.Getenv("ROME_GOODPUT_RTT_MS")); err == nil && v > 0 {
		oneWay = time.Duration(v) * time.Millisecond / 2
	}
	if v, err := strconv.Atoi(os.Getenv("ROME_GOODPUT_QUEUE_BYTES")); err == nil && v > 0 {
		queueBytes = v // the lab's bloated path: 2500000 (1 s at 20 Mbit/s)
	}
	rows := []row{hy2Brutal(), hy2Row(), romeFinal("prev"), romeFinal(""), romeDefaults()}
	if os.Getenv("ROME_GOODPUT_ROMEONLY") != "" {
		rows = rows[3:]
	}
	sweep := os.Getenv("ROME_GOODPUT_SWEEP") != ""
	if sweep { // HY2-brutal, HY2-bbr and Rome's defaults; ROME_GOODPUT_EXTRA rows are the defaults plus switches
		rows = []row{hy2Brutal(), hy2Row(), romeDefaults()}
	}
	for _, x := range strings.Split(os.Getenv("ROME_GOODPUT_EXTRA"), ";") {
		switch {
		case x == "":
		case sweep:
			r := romeDefaults()
			r.name, r.exp = "defaults+"+x, x
			rows = append(rows, r)
		default:
			rows = append(rows, romeFinal(x))
		}
	}
	dirs := []bool{false, true}
	if os.Getenv("ROME_GOODPUT_CELLS") == "down" {
		dirs = dirs[:1]
	}
	if policedPath {
		t.Logf("policed: 10 Mbit/s token bucket (30 KB) on a 50 Mbit/s line; Brutal told the line's rate")
	}
	t.Logf("20 Mbit/s, %v RTT, queue %d B (0: 1 BDP), %.0f %% loss each way before the queue, n=%d; ceiling %.2f Mbit/s",
		2*oneWay, queueBytes, loss*100, n, ceiling(1452))
	for _, up := range dirs {
		cell := "down"
		if up {
			cell = "up"
		}
		var ref []float64
		for i, r := range rows {
			r.loss = loss
			exp.Set(r.exp)
			var g, q, w, lost []float64
			for s := range n {
				t.Logf("run %s %s seed %d", cell, r.name, seed0+uint64(s))
				res := bulk(t, r, seed0+uint64(s), up)
				g, q = append(g, res.full), append(q, res.queueMs)
				w = append(w, float64(res.sentBytes)/float64(max(res.payload, 1)))
				lost = append(lost, float64(res.lost))
			}
			exp.Set("")
			gm, gsd := meanSD(g)
			qm, _ := meanSD(q)
			wm, _ := meanSD(w)
			lm, _ := meanSD(lost)
			diff := ""
			if i == 0 {
				ref = g
			} else {
				d := make([]float64, n)
				for k := range d {
					d[k] = g[k]/ref[k] - 1
				}
				dm, dsd := meanSD(d)
				h := tCrit(n-1) * dsd / math.Sqrt(float64(n))
				diff = strconv.FormatFloat(dm*100, 'f', 2, 64) + "% [" + strconv.FormatFloat((dm-h)*100, 'f', 2, 64) + ", " +
					strconv.FormatFloat((dm+h)*100, 'f', 2, 64) + "]"
			}
			t.Logf("%-4s %-28s %6.2f±%.2f Mbit/s (%.4f of ceiling)  vs Brutal %-24s queue %5.1f ms  sent/payload %.3f  lost %6.0f",
				cell, r.name, gm, gsd, gm/ceiling(1452), diff, qm, wm, lm)
		}
	}
}

// tCrit is Student's t at 97.5 % for df degrees of freedom.
func tCrit(df int) float64 {
	tab := []float64{12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228, 2.201, 2.179, 2.160, 2.145}
	if df >= 1 && df <= len(tab) {
		return tab[df-1]
	}
	return 1.96
}
