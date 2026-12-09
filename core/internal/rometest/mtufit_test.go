package rometest

import (
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// romeFinalExp is final.sh's Rome-all as it bears on a UDP flow: romeAllExp with the goodput switches.
const romeFinalExp = romeAllExp + ",pmtu1500,ackdec,ackdec-loss,nofullpad"

// TestRomeMTUFitPaired (ROME_MTU_FIT=n, in-process emulation) runs the inner QUIC download cell paired: each
// repetition runs every arm on the same path and loss seed, in a random order, and the log gives each arm's mean
// and the paired difference against the first arm with its 95 % CI. ROME_MTU_FIT_PATHS and ROME_MTU_FIT_ARMS
// (base,fit or final,final-fit) narrow it.
func TestRomeMTUFitPaired(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("ROME_MTU_FIT"))
	if n <= 0 {
		t.Skip("ROME_MTU_FIT=n runs it")
	}
	paths := map[string]linkSpec{
		"clean":  labPath(0),
		"loss1":  labPath(0.01),
		"loss3":  labPath(0.03),
		"loss10": labPath(0.10),
		"rtt150": {mbps: 20, delay: 75 * time.Millisecond, queue: 100 * time.Millisecond},
	}
	names := strings.Split(envOr("ROME_MTU_FIT_PATHS", "clean,loss1,loss3,loss10,rtt150"), ",")
	arms := map[string]labArm{
		"base":      {"base", "", ""},
		"fit":       {"fit", "fit", ""},
		"capband":   {"capband", "fit,capband", ""},
		"final":     {"final", romeFinalExp, "losstol"},
		"final-fit": {"final-fit", romeFinalExp + ",fit", "losstol"},
		// final-fit with the relay's default FullPad (no nofullpad): the size-class tell stays closed.
		"fit-pad": {"fit-pad", strings.Replace(romeFinalExp, ",nofullpad", "", 1) + ",fit", "losstol"},
	}
	armNames := strings.Split(envOr("ROME_MTU_FIT_ARMS", "final,final-fit"), ",")
	origins := strings.Split(envOr("ROME_MTU_FIT_ORIGINS", "pmtud,1200"), ",")
	warm, measure := 3*time.Second, 12*time.Second
	for _, origin := range origins {
		maxPacket := 0
		switch origin {
		case "1200":
			maxPacket = 1200
		case "1252":
			maxPacket = 1252 // quic-go's and Chrome's initial size class, without PMTUD
		}
		for _, pn := range names {
			spec := paths[pn]
			got := make([][]float64, len(armNames))
			for rep := range n {
				order := rand.Perm(len(armNames))
				for _, i := range order {
					arm := arms[armNames[i]]
					spec.seed = uint64(2*rep + 1)
					t.Run(fmt.Sprintf("origin-%s/%s/%s/%d", origin, pn, arm.name, rep), func(t *testing.T) {
						labArmSet(t, arm)
						s, link, _ := labSession(t, spec, arm.opts())
						u, err := s.OpenUDP()
						if err != nil {
							t.Fatal(err)
						}
						res := runDownload(t, u, link, originQUIC(t, maxPacket), 1252, warm, measure)
						got[i] = append(got[i], res.mbps)
						t.Logf("%v; link down %+v; relay %s", res, link.down.snapshot(), relayFEC())
					})
				}
			}
			for i := range armNames {
				line := fmt.Sprintf("PAIRED origin-%s %s %s n=%d mean %.2f", origin, pn, armNames[i], len(got[i]), mean(got[i]))
				if i > 0 && len(got[i]) == len(got[0]) {
					d := make([]float64, len(got[i]))
					for j := range d {
						d[j] = got[i][j]/got[0][j] - 1
					}
					m, h := meanCI(d)
					line += fmt.Sprintf(" vs %s %+.2f %% [%+.2f, %+.2f]", armNames[0], 100*m, 100*(m-h), 100*(m+h))
				}
				t.Log(line, " runs", fmtRuns(got[i]))
			}
		}
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func mean(x []float64) float64 {
	var s float64
	for _, v := range x {
		s += v
	}
	return s / float64(max(len(x), 1))
}

// meanCI is the mean and the half-width of its 95 % t interval.
func meanCI(x []float64) (float64, float64) {
	m := mean(x)
	if len(x) < 2 {
		return m, math.NaN()
	}
	var ss float64
	for _, v := range x {
		ss += (v - m) * (v - m)
	}
	tq := []float64{0, 0, 12.71, 4.30, 3.18, 2.78, 2.57, 2.45, 2.36, 2.31, 2.26, 2.23, 2.20, 2.18, 2.16, 2.14, 2.13}
	q := 2.0
	if len(x) < len(tq) {
		q = tq[len(x)]
	}
	return m, q * math.Sqrt(ss/float64(len(x)-1)/float64(len(x)))
}

func fmtRuns(x []float64) string {
	var b strings.Builder
	for _, v := range x {
		fmt.Fprintf(&b, " %.2f", v)
	}
	return b.String()
}
