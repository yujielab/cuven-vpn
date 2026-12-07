//go:build advlab

package wg

import (
	"os"
	"testing"
	"time"

	"github.com/quic-go/quic-go/congestion"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/cc/police"
)

// TestPoliceAB is a quick local A/B of the LOSSY-3/4 guard (internal/cc/police) on NewReno, both directions:
// CUVEN_POLICE_AB_CELLS picks cells by name (default policer, bloat, clean 80 ms).
func TestPoliceAB(t *testing.T) {
	perfRequire(t)
	saved := cuventransport.GuardDefault
	t.Cleanup(func() { cuventransport.GuardDefault = saved; police.SetEnabled(true) })
	want := map[string]bool{"policer_20mbit": true, "bloat_2s": true, "clean_80ms": true}
	if v := os.Getenv("CUVEN_POLICE_AB_CELLS"); v != "" {
		want = map[string]bool{v: true}
	}
	measure := perfSeconds(6 * time.Second)
	for _, cell := range ccCells() {
		if !want[cell.name] {
			continue
		}
		for _, up := range []bool{false, true} {
			for _, on := range []bool{false, true} {
				police.SetEnabled(on)
				cuventransport.GuardDefault = nil
				if on {
					cuventransport.GuardDefault = func() congestion.Controller { return police.Wrap(congestion.NewReno()) }
				}
				name := cell.name + map[bool]string{false: "/down", true: "/up"}[up] + map[bool]string{false: "/off", true: "/on"}[on]
				t.Run(name, func(t *testing.T) {
					r := ccRun(t, ccController{name: "newreno"}, cell, up, measure)
					t.Logf("AB %s goodput %v Mbit/s p99 %v ms stats %+v", name, r["goodput_mbit"], r["probe_p99_ms"], police.ReadStats())
				})
			}
		}
	}
}
