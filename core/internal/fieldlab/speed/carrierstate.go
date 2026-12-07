//go:build fieldlab && advlab && linux

package speed

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
	"github.com/yujielab/cuven-vpn/core/mobile"
)

// CarrierStateFile is where the Solomon client role logs its carrier state: one line per change, the time since the
// client was ready and mobile.Engine.LabCarrierState (carrier kind, whether the QUIC connection used 0-RTT, and the
// WP-NEG positions the relay granted, which name the downlink controller). Runs are sequential on a host, so one
// file serves; the matrix's run wrapper clears it before a run and records it in Run.Session after.
var CarrierStateFile = "/run/fieldlab-solomon-carrier"

func logCarrierState(e *mobile.Engine) {
	start, last := time.Now(), ""
	for {
		if s := e.LabCarrierState(); s != last && s != "" {
			last = s
			if f, err := os.OpenFile(CarrierStateFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
				fmt.Fprintf(f, "+%.1fs %s\n", time.Since(start).Seconds(), s)
				f.Close()
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// withCarrierState runs one measurement with the carrier-state log cleared first and attaches what the Solomon
// client logged during it (several sessions per run, such as a cold connect's restart, each appear) to the run.
func withCarrierState(measure func() fieldlab.Run) fieldlab.Run {
	_ = os.Remove(CarrierStateFile)
	run := measure()
	if b, err := os.ReadFile(CarrierStateFile); err == nil {
		run.Session = strings.Join(strings.Fields(strings.ReplaceAll(string(b), "\n", " | ")), " ")
	}
	return run
}
