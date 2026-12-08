package bbr

import (
	"os"
	"strconv"
	"strings"
)

// Cuven: R18 throughput research prototype (lab only; unset is upstream's standard profile, unchanged).
//
// CUVEN_R18_BBR_LQ is a list (separated by "," or "+") that turns the standard profile into a low-queue one, using switches
// the port already has from QUICHE:
//
//	drain=1   drain_to_target: after the 1.25 probe, stay at gain 0.75 until bytes in flight are back at one BDP
//	cwnd=G    PROBE_BW's congestion window gain (2.0 upstream): the cap on the standing queue is (G - 1) BDP
//	oa=1      bandwidth overestimate avoidance (the ack-aggregation-aware sampler)
func r18LowQueue(c profileConfig) profileConfig {
	for _, f := range strings.FieldsFunc(os.Getenv("CUVEN_R18_BBR_LQ"), func(r rune) bool { return r == ',' || r == '+' }) {
		k, v, _ := strings.Cut(strings.TrimSpace(f), "=")
		switch k {
		case "drain":
			c.drainToTarget = v == "1"
		case "oa":
			c.enableOverestimateAvoidance = v == "1"
		case "cwnd":
			if g, err := strconv.ParseFloat(v, 64); err == nil && g >= 1.1 && g <= 3 {
				c.congestionWindowGainConstant = g
			}
		}
	}
	return c
}
