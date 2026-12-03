//go:build fieldlab

package privacy

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

// TestServerGroupsFromRuns reads the ServerHello groups of TestMeasure's kept captures (FIELDLAB_OUT/runs) and logs
// them; it checks nothing when the captures are absent.
func TestServerGroupsFromRuns(t *testing.T) {
	out := os.Getenv("FIELDLAB_OUT")
	files, _ := filepath.Glob(filepath.Join(out, "runs", "*-default", "client.pcap"))
	if len(files) == 0 {
		t.Skip("no captures")
	}
	server := netip.MustParseAddrPort("10.200.0.1:443")
	for _, f := range files {
		packets, err := ReadPcap(f)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, g := range ServerGroups(packets, server) {
			names = append(names, groupName(g))
		}
		t.Logf("%s: %v", filepath.Base(filepath.Dir(f)), names)
	}
}

// TestBackfillServerGroups adds the ServerHello groups of the kept captures to FIELDLAB_OUT/privacy-linux.json (a
// result measured before ServerGroups existed) and re-renders the table.
func TestBackfillServerGroups(t *testing.T) {
	out := os.Getenv("FIELDLAB_OUT")
	data, err := os.ReadFile(filepath.Join(out, "privacy-linux.json"))
	if out == "" || err != nil || os.Getenv("FIELDLAB_BACKFILL") != "1" {
		t.Skip("set FIELDLAB_OUT and FIELDLAB_BACKFILL=1")
	}
	var rows []*Measured
	if err := json.Unmarshal(data, &rows); err != nil {
		t.Fatal(err)
	}
	server := netip.MustParseAddrPort("10.200.0.1:443")
	for _, m := range rows {
		packets, err := ReadPcap(filepath.Join(out, "runs", string(m.Protocol)+"-"+m.LogLevel, "client.pcap"))
		if err != nil {
			continue
		}
		m.ServerGroups = ServerGroups(packets, server)
	}
	data, _ = json.MarshalIndent(rows, "", "  ")
	if err := os.WriteFile(filepath.Join(out, "privacy-linux.json"), append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
