//go:build fieldlab && advlab && linux

package romelab

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

func TestMain(m *testing.M) {
	speed.RunRole() // the origin and driver roles re-execute this binary
	os.Exit(m.Run())
}

// requireLab returns the lab's bin directory, or skips: the cells need CUVEN_FIELDLAB=1, FIELDLAB_BIN and root.
func requireLab(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("FIELDLAB_BIN")
	if os.Getenv("CUVEN_FIELDLAB") != "1" || bin == "" || os.Geteuid() != 0 {
		t.Skip("set CUVEN_FIELDLAB=1 and FIELDLAB_BIN and run as root (see README.md)")
	}
	for _, name := range []string{"cuven-rome-relay", "cuven-rome-labclient", "hysteria"} {
		if _, err := os.Stat(bin + "/" + name); err != nil {
			t.Fatalf("%s is missing from FIELDLAB_BIN: run setup.sh", name)
		}
	}
	return bin
}

// rowsFromEnv returns the rows ROMELAB_ROWS names (default: DefaultRows), in that order.
func rowsFromEnv(t *testing.T, bin string) []speed.Protocol {
	t.Helper()
	names := DefaultRows
	if v := os.Getenv("ROMELAB_ROWS"); v != "" {
		names = strings.Split(v, ",")
	}
	all := Rows(bin, os.Getenv("FIELDLAB_KEEP"))
	var out []speed.Protocol
	for _, n := range names {
		p, ok := all[strings.TrimSpace(n)]
		if !ok {
			t.Fatalf("unknown row %q", n)
		}
		out = append(out, p)
	}
	return out
}

// TestTables runs dns's cells over the rows ROMELAB_ROWS names. ROMELAB_CELLS picks bulk-down, bulk-up, rpm, connect
// and page (comma-separated; default bulk-down); CUVEN_FIELDLAB_PATHS keeps matching paths; ROMELAB_OUT names the
// output file, rewritten after every table.
func TestTables(t *testing.T) {
	bin := requireLab(t)
	which := os.Getenv("ROMELAB_CELLS")
	if which == "" {
		which = "bulk-down"
	}
	want := func(c string) bool { return strings.Contains(","+which+",", ","+c+",") }
	protocols := rowsFromEnv(t, bin)
	rec := NewRecorder(bin, "")
	add := func(title, table string, set Settings, seedBase int, cells map[[2]string]Cell) {
		t.Helper()
		if err := rec.Add(title, table, set, seedBase, cells); err != nil {
			t.Fatal(err)
		}
	}
	for _, set := range SettingsFromEnv() {
		if err := rec.Note(Header(bin, protocols, set)); err != nil {
			t.Fatal(err)
		}
		for _, up := range []bool{false, true} {
			if !want(map[bool]string{false: "bulk-down", true: "bulk-up"}[up]) {
				continue
			}
			dir := map[bool]string{false: "download", true: "upload (counted at the receiver)"}[up]
			cells := map[[2]string]Cell{}
			for _, path := range KeepPaths(speed.BulkPaths()) {
				for _, p := range protocols {
					c := BulkCell(path, p, up, set)
					cells[[2]string{c.Protocol, c.Path}] = c
					t.Logf("bulk %s %s / %s: %s; lag p99 ≤ %v, %d void %v", dir, c.Protocol, c.Path, c.Summary.Fmt(1, 2), c.LagP99, c.Void, c.Errs)
				}
			}
			title := fmt.Sprintf("Bulk goodput, %s", dir)
			add(title, Table(fmt.Sprintf("%s, %v after a warm-up of max(5 s, 20 RTT)", title, set.Measure), protocols, KeepPaths(speed.BulkPaths()), cells, 1, "Mbit/s", 2), set, 3000, cells)
		}
		if want("rpm") {
			cells := map[[2]string]Cell{}
			for _, path := range KeepPaths(speed.RPMPaths()) {
				for _, p := range protocols {
					c := RPMCell(path, p, set)
					cells[[2]string{c.Protocol, c.Path}] = c
					t.Logf("rpm %s / %s: %s; %s; lag p99 ≤ %v, %d void %v", c.Protocol, c.Path, c.Summary.Fmt(1, 0), c.Note, c.LagP99, c.Void, c.Errs)
				}
			}
			add("RPM under a bulk download", Table("Round trips per minute under a bulk download (higher is better)", protocols, KeepPaths(speed.RPMPaths()), cells, 1, "RPM", 0), set, 4000, cells)
		}
		if want("page") {
			cells := map[[2]string]Cell{}
			for _, path := range KeepPaths(speed.PagePaths()) {
				for _, p := range protocols {
					c := PageCell(path, p, set)
					cells[[2]string{c.Protocol, c.Path}] = c
					t.Logf("page %s / %s: %s; lag p99 ≤ %v, %d void %v", c.Protocol, c.Path, c.Summary.Fmt(1, 2), c.LagP99, c.Void, c.Errs)
				}
			}
			add("Page load", Table("Page load, 50 hosts, 1–200 KB each, 20 Mbit/s, time to all bytes", protocols, KeepPaths(speed.PagePaths()), cells, 1, "s", 2), set, 1000, cells)
		}
		if want("connect") {
			cold, wire, warm := map[[2]string]Cell{}, map[[2]string]Cell{}, map[[2]string]Cell{}
			paths := KeepPaths(speed.ConnectPaths())
			for _, path := range paths {
				for _, p := range protocols {
					r := ConnectCells(path, p, set)
					k := [2]string{p.Name(), path.Name}
					cold[k], wire[k], warm[k] = r.Cold, r.Wire, r.Warm
					t.Logf("connect %s / %s: cold %s wire %s warm %s %v", p.Name(), path.Name, r.Cold.Summary.Fmt(1000, 0), r.Wire.Summary.Fmt(1000, 0), r.Warm.Summary.Fmt(1000, 0), r.Cold.Errs)
				}
			}
			add("Connect, cold", Table("Connect, cold: client launch to the first inner response byte", protocols, paths, cold, 1000, "ms", 0), set, 2000, cold)
			add("Connect, cold, on the wire", Table("Connect, cold, on the wire: the client's first packet to the first inner response byte", protocols, paths, wire, 1000, "ms", 0), set, 2000, wire)
			add("Connect, warm", Table("Connect, warm: a new inner connection on the running tunnel", protocols, paths, warm, 1000, "ms", 0), set, 2000, warm)
		}
	}
	t.Log("\n" + rec.Text())
}

// The product row's upload is named after its client switches: BBRv1 without up-cc, romecc's sender with it.
func TestProductUploadDescription(t *testing.T) {
	plain := Rome{Product: true}
	if !strings.Contains(plain.Crossing("cubic", "cubic"), "BBRv1") || !strings.Contains(plain.Config(), "BBRv1 (the fork's") {
		t.Errorf("default: %s", plain.Crossing("cubic", "cubic"))
	}
	up := Rome{Product: true, ClientExp: []string{"pipeline", "up-cc=losstol"}}
	if c := up.Crossing("cubic", "cubic"); !strings.Contains(c, "losstol (romecc") || strings.Contains(c, "BBRv1") {
		t.Errorf("up-cc=losstol: %s", c)
	}
	if !strings.Contains(up.Config(), "upload: the engine's own sender (losstol (romecc") {
		t.Errorf("config: %s", up.Config())
	}
	if c := (Rome{Product: true, ClientExp: []string{"up-cc"}}).Crossing("cubic", "cubic"); !strings.Contains(c, "bbrq (romecc") {
		t.Errorf("up-cc: %s", c)
	}
}
