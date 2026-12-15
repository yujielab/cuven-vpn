//go:build sim

package romegoodput

import (
	"math"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// TestH3Fit (rome-mtu) is H3 in the tunnel with exp:fit, paired over seeds against both Hysteria 2 rows: Rome's
// final row with fit and the relay's default FullPad, the same with nofullpad, and with FullPad but no fit. Cells:
// the inner path of a 1500-byte TUN (the origin's PMTUD can reach 1452) and of the lab's 1280-byte TUN, on the
// paths in ROME_FIT_LOSS (default "0,0.03"). The emulation carries udpfec's envelope but not its repairs, so lossy
// cells compare loss handling without FEC on either side.
//
// Run: ROME_GOODPUT_N=8 go test -tags sim -run TestH3Fit -v ./internal/romegoodput
func TestH3Fit(t *testing.T) {
	t.Cleanup(func() { quic.SetMaxReceivePacketSize(0); exp.Set("") })
	n := 3
	if v, err := strconv.Atoi(os.Getenv("ROME_GOODPUT_N")); err == nil && v > 0 {
		n = v
	}
	losses := []float64{0, 0.03}
	if v := os.Getenv("ROME_FIT_LOSS"); v != "" {
		losses = nil
		for _, f := range strings.Split(v, ",") {
			x, _ := strconv.ParseFloat(f, 64)
			losses = append(losses, x)
		}
	}
	// pmtu1500 is held (a tell), so the Rome rows run without it unless ROME_FIT_PMTU1500 is set.
	noPMTU1500 := func(r row) row {
		if os.Getenv("ROME_FIT_PMTU1500") != "" {
			return r
		}
		r.receivePacketMax = 0
		r.client.MaxPacketSize, r.client.FastPMTUD = 0, false
		r.server.MaxPacketSize, r.server.FastPMTUD = 0, false
		r.exp = strings.Replace(r.exp, "pmtu1500,", "", 1)
		return r
	}
	pad := func(name string, fit bool) row {
		r := noPMTU1500(romeFinal(""))
		r.name, r.fit = name, fit
		r.fullPad, r.bulkKeep = true, false
		r.exp = strings.Replace(r.exp, "nofullpad,", "", 1)
		return r
	}
	nopadFit := noPMTU1500(romeFinal(""))
	nopadFit.name, nopadFit.fit = "Rome final+fit, nofullpad", true
	capband := pad("Rome final+fit+capband, FullPad", true)
	capband.capband = true
	rows := []row{hy2Row(), hy2Brutal(), pad("Rome final+fit, FullPad", true), nopadFit, pad("Rome final, FullPad, no fit", false), capband}
	if os.Getenv("ROME_FIT_ROWS") == "capband" {
		rows = []row{hy2Row(), hy2Brutal(), pad("Rome final+fit, FullPad", true), capband}
	}
	cells := []struct {
		name     string
		innerMax int
	}{{"h3-tun1500", 0}, {"h3-tun1280", 1280 - ipv4UDP}}
	if v := os.Getenv("ROME_FIT_CELLS"); v != "" {
		cells = cells[:0:0]
		for _, c := range []struct {
			name     string
			innerMax int
		}{{"h3-tun1500", 0}, {"h3-tun1280", 1280 - ipv4UDP}} {
			if strings.Contains(","+v+",", ","+c.name+",") {
				cells = append(cells, c)
			}
		}
	}
	for _, c := range cells {
		for _, loss := range losses {
			got := make([][]float64, len(rows))
			classes := make([]string, len(rows))
			for i, r := range rows {
				r.loss = loss
				exp.Set(r.exp)
				sizes := &sizeCount{n: map[int]uint64{}}
				serverSizes = sizes
				for s := range n {
					got[i] = append(got[i], tunnel(t, r, uint64(3000+s), c.innerMax).full)
				}
				serverSizes = nil
				classes[i] = sizeClasses(sizes.n)
			}
			for i, r := range rows {
				line := ""
				for ref := range 2 {
					if i < 2 {
						break
					}
					d := make([]float64, n)
					for s := range n {
						d[s] = got[i][s]/got[ref][s] - 1
					}
					m, h := pairedCI(d)
					line += " vs " + rows[ref].name + " " + pct(m) + " [" + pct(m-h) + ", " + pct(m+h) + "]"
				}
				mean, sd := meanSD(got[i])
				t.Logf("FIT %s loss %g %-28s %.2f±%.2f%s", c.name, loss, r.name, mean, sd, line)
				t.Logf("SIZES %s loss %g %-28s %s", c.name, loss, r.name, classes[i])
			}
		}
	}
}

func pct(x float64) string { return strconv.FormatFloat(100*x, 'f', 2, 64) + " %" }

// pairedCI is the mean of d and the half-width of its 95 % t interval.
func pairedCI(d []float64) (float64, float64) {
	m, sd := meanSD(d)
	tq := []float64{0, 0, 12.71, 4.30, 3.18, 2.78, 2.57, 2.45, 2.36, 2.31, 2.26, 2.23, 2.20}
	q := 2.0
	if len(d) < len(tq) {
		q = tq[len(d)]
	}
	return m, q * sd / math.Sqrt(float64(len(d)))
}

// sizeClasses is the share of the server's datagrams of 1100 B and more in each size class, and their count: the
// R17 tell is full tunnel packets in a class of their own (1280–1319) instead of at the path maximum.
func sizeClasses(n map[int]uint64) string {
	bounds := []struct {
		name   string
		lo, hi int
	}{{"1100-1279", 1100, 1279}, {"1280-1319", 1280, 1319}, {"1320-1419", 1320, 1419}, {"1420-1451", 1420, 1451},
		{"1452", 1452, 1452}, {"1453-1471", 1453, 1471}, {"1472", 1472, 1472}}
	var total uint64
	for size, c := range n {
		if size >= 1100 {
			total += c
		}
	}
	var b strings.Builder
	for _, k := range bounds {
		var c uint64
		for size, m := range n {
			if size >= k.lo && size <= k.hi {
				c += m
			}
		}
		b.WriteString(k.name + ": " + strconv.FormatFloat(100*float64(c)/float64(max(total, 1)), 'f', 1, 64) + " %  ")
	}
	return b.String() + "of " + strconv.FormatUint(total, 10)
}
