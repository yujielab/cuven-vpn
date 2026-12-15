//go:build fieldlab && advlab && linux

package speedrows

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

// TestUDPCells is shield's lossy-UDP comparison (owner's goal: no dimension where we trail): the app's UDP through
// Solomon HTTPS/3 (dev defaults) against Hysteria 2 with BBR and with Brutal. The cells are the real-time flow's
// loss and jitter, and an inner-QUIC (HTTP/3) download, on speed.UDPPaths (1/3/10 % × 80/200 ms). The usual
// settings() environment applies (CUVEN_FIELDLAB_RUNS, _SECONDS, CUVEN_FIELDLAB_PATHS as substrings of the path
// names, separated by "|"); CUVEN_FIELDLAB_UDP_CLEANPATHS adds speed.UDPCleanPaths; CUVEN_FIELDLAB_CELLS picks "rt" and/or "h3".
func TestUDPCells(t *testing.T) {
	bin := requireLab(t)
	relay, err := speed.BuildRelay(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	protocols := []speed.Protocol{speed.Solomon{Carrier: "https3", Relay: relay}}
	if os.Getenv("CUVEN_FIELDLAB_UDP_SHIPPED") == "1" {
		// Solomon as the app ships it, as the matrix's 标准 row: 平衡, 自动 carrier, mobile.ExperimentalSet, against a
		// relay with the installer's default flags.
		protocols = append(protocols, speed.Solomon{Carrier: "https3", Relay: relay, Mode: &speed.SolomonMode{
			Label: "标准 (as shipped)", Obfuscation: 1, Transport: 0, AppExperiments: true,
			RelayArgs: []string{"-tcp-decoy=true", "-tcp-termination", "-early-data", "-flow-duplication"},
			Note:      "the app's defaults with mobile.ExperimentalSet; relay with the installer's default flags"}})
	}
	// CUVEN_FIELDLAB_UDP_ROWS adds 自动 Solomon rows, one per comma-separated entry: its fields are KEY=VALUE
	// variables for the client engine and relay, or (starting with "-") cuven-wg-relay flags.
	for _, v := range strings.Split(os.Getenv("CUVEN_FIELDLAB_UDP_ROWS"), ",") {
		if v != "" {
			protocols = append(protocols, speed.Solomon{Carrier: "https3", Relay: relay, Mode: &speed.SolomonMode{
				Label: "HTTPS/3 " + v, Obfuscation: 1, Transport: 2, TunnelCC: 3, Env: envOf(v), RelayArgs: flagsOf(v)}})
		}
	}
	// CUVEN_FIELDLAB_UDP_CC adds Solomon rows with SetTunnelCC(n) for each listed n (shield's A/B of the outer
	// controller under the UDP flow), e.g. "1,4".
	for _, v := range strings.Split(os.Getenv("CUVEN_FIELDLAB_UDP_CC"), ",") {
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
			protocols = append(protocols, speed.Solomon{Carrier: "https3", Relay: relay, Mode: &speed.SolomonMode{
				Label: "HTTPS/3 cc" + v, Obfuscation: 1, Transport: 2, TunnelCC: n, Note: "SetTunnelCC A/B"}})
		}
	}
	for _, p := range []configs.Protocol{configs.Hysteria2BBR, configs.Hysteria2Brutal} {
		if err := Available(p, bin); err != nil {
			t.Logf("%s: %v (row skipped)", p, err)
			continue
		}
		protocols = append(protocols, Rival{Protocol: p, Bin: bin})
	}
	which := os.Getenv("CUVEN_FIELDLAB_CELLS")
	want := func(c string) bool { return which == "" || strings.Contains(","+which+",", ","+c+",") }
	filter := os.Getenv("CUVEN_FIELDLAB_PATHS")
	configs.ResetExecuted()
	for _, set := range settings() {
		sc := &fieldlab.Scorecard{Label: fieldlab.Label, Commit: buildCommit, When: time.Now(),
			Machine: fieldlab.ThisMachine(), Diagnostics: diagnostics(set)}
		paths := speed.UDPPaths()
		if os.Getenv("CUVEN_FIELDLAB_UDP_CLEANPATHS") != "" {
			paths = append(speed.UDPCleanPaths(), paths...)
		}
		for _, path := range paths {
			if filter != "" && !matchAny(path.Name, filter) {
				continue
			}
			if want("rt") {
				for _, c := range speed.RealtimeCells(path, protocols, set) {
					logCell(t, c)
					sc.Cells = append(sc.Cells, c)
				}
			}
			if want("h3") {
				c := speed.H3DownCell(path, protocols, set)
				logCell(t, c)
				sc.Cells = append(sc.Cells, c)
			}
		}
		write(t, sc, protocols, "udp-"+set.Sender)
	}
}

func matchAny(name, list string) bool {
	for _, f := range strings.Split(list, "|") {
		if f = strings.TrimSpace(f); f != "" && strings.Contains(name, f) {
			return true
		}
	}
	return false
}

func envOf(v string) (out []string) {
	for _, f := range strings.Fields(v) {
		if !strings.HasPrefix(f, "-") {
			out = append(out, f)
		}
	}
	return out
}

func flagsOf(v string) (out []string) {
	for _, f := range strings.Fields(v) {
		if strings.HasPrefix(f, "-") {
			out = append(out, f)
		}
	}
	return out
}
