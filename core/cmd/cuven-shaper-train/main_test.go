package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/shaping"
	"github.com/yujielab/cuven-vpn/core/shaping/train"
)

// quick keeps end-to-end runs short.
var quick = []string{"-iterations", "8", "-batch", "8", "-eval-train-windows", "40", "-eval-test-windows", "20",
	"-eval-epochs", "2", "-quiet"}

func TestParseFlagsRejectsBadUsage(t *testing.T) {
	for name, args := range map[string][]string{
		"no target":     {"-out", "m.json"},
		"two targets":   {"-synthetic-target", "-target-csv", "t.csv", "-out", "m.json"},
		"pcap no port":  {"-target-pcap", "t.pcap", "-out", "m.json"},
		"pcap big port": {"-target-pcap", "t.pcap", "-port", "70000", "-out", "m.json"},
		"stray port":    {"-synthetic-target", "-port", "443", "-out", "m.json"},
		"no out":        {"-synthetic-target"},
		"hidden":        {"-synthetic-target", "-out", "m.json", "-hidden", "32,x"},
		"few packets":   {"-synthetic-target", "-out", "m.json", "-target-packets", "10"},
		"arguments":     {"-synthetic-target", "-out", "m.json", "extra"},
		"unknown flag":  {"-synthetic-target", "-out", "m.json", "-bogus"},
	} {
		if _, err := parseFlags(args, io.Discard); !errors.Is(err, errUsage) {
			t.Errorf("%s: error %v", name, err)
		}
	}
	if _, err := parseFlags([]string{"-h"}, io.Discard); !errors.Is(err, flag.ErrHelp) {
		t.Errorf("-h: error %v", err)
	}
}

func TestRecordedCommandOmitsPathsAndOutputFlags(t *testing.T) {
	opts, err := parseFlags([]string{"-target-pcap", "/home/someone/private.pcap", "-port", "443",
		"-workload-csv", "/srv/w.csv", "-out", "/tmp/model.json", "-report", "/tmp/r.txt", "-quiet", "-seed", "7", "-hidden", "16"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	want := "cuven-shaper-train -hidden 16 -port 443 -seed 7 -target-pcap <file> -workload-csv <file>"
	if opts.command != want {
		t.Fatalf("command %q, want %q", opts.command, want)
	}
	if len(opts.config.Hidden) != 1 || opts.config.Hidden[0] != 16 || opts.config.Seed != 7 {
		t.Fatalf("config %+v", opts.config)
	}
}

func runCLI(t *testing.T, args ...string) (string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if err := run(args, &stdout, &stderr); err != nil {
		t.Fatalf("run %v: %v\n%s", args, err, stderr.String())
	}
	return stdout.String(), stderr.String()
}

func loadModel(t *testing.T, path string) *shaping.Model {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	m, err := shaping.LoadModel(file)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestSyntheticRunIsDeterministic(t *testing.T) {
	dir := t.TempDir()
	args := append([]string{"-synthetic-target", "-target-packets", "6000", "-workload-packets", "6000", "-seed", "3"}, quick...)
	report, _ := runCLI(t, append(args, "-out", filepath.Join(dir, "a.json"), "-report", filepath.Join(dir, "r.txt"))...)
	runCLI(t, append(args, "-out", filepath.Join(dir, "b.json"))...)
	a, _ := os.ReadFile(filepath.Join(dir, "a.json"))
	b, _ := os.ReadFile(filepath.Join(dir, "b.json"))
	if len(a) == 0 || !bytes.Equal(a, b) {
		t.Fatal("equal seeds produced different model files")
	}
	saved, _ := os.ReadFile(filepath.Join(dir, "r.txt"))
	if !strings.Contains(report, "bucket") || string(saved) != report {
		t.Fatalf("report %q, saved %q", report, saved)
	}
	m := loadModel(t, filepath.Join(dir, "a.json"))
	if !strings.HasPrefix(m.Description, "SYNTHETIC") || m.Training.Seed != 3 ||
		m.Training.Command != "cuven-shaper-train -batch 8 -eval-epochs 2 -eval-test-windows 20 -eval-train-windows 40 "+
			"-iterations 8 -seed 3 -synthetic-target -target-packets 6000 -workload-packets 6000" {
		t.Fatalf("model metadata %q / %+v", m.Description, m.Training)
	}
	info, err := os.Stat(filepath.Join(dir, "a.json"))
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("model file mode %v, %v", info.Mode(), err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 3 {
		t.Fatalf("temporary files left behind: %v", entries)
	}
}

func TestCSVTargetAndWorkload(t *testing.T) {
	dir := t.TempDir()
	targetPath, workloadPath := filepath.Join(dir, "target.csv"), filepath.Join(dir, "workload.csv")
	writeTrace(t, targetPath, train.SyntheticQUICTarget(8, 5000), false)
	writeTrace(t, workloadPath, train.SyntheticWireGuardWorkload(8, 5000), true)
	stdout, stderr := runCLI(t, append([]string{"-target-csv", targetPath, "-workload-csv", workloadPath, "-out", "-"}, quick...)...)
	m, err := shaping.LoadModel(strings.NewReader(stdout))
	if err != nil {
		t.Fatalf("stdout is not a model: %v", err)
	}
	if !strings.Contains(stderr, "held-out") || strings.Contains(m.Description, "SYNTHETIC") {
		t.Fatalf("stderr %q, description %q", stderr, m.Description)
	}
	if strings.Contains(m.Training.Command, dir) || !strings.Contains(m.Training.Command, "-target-csv <file>") ||
		m.Training.Target != "CSV trace" || m.Training.Workload != "CSV workload" {
		t.Fatalf("training record %+v", m.Training)
	}
}

func writeTrace(t *testing.T, path string, trace train.Trace, withKind bool) {
	t.Helper()
	var buf bytes.Buffer
	if err := train.WriteCSV(&buf, trace, withKind); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// writePCAP stores a trace as raw IPv4 UDP datagrams between a client port
// and server port 443.
func writePCAP(t *testing.T, path string, trace train.Trace) {
	t.Helper()
	var buf bytes.Buffer
	header := make([]byte, 24)
	binary.LittleEndian.PutUint32(header[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(header[4:6], 2)
	binary.LittleEndian.PutUint16(header[6:8], 4)
	binary.LittleEndian.PutUint32(header[16:20], 128)
	binary.LittleEndian.PutUint32(header[20:24], 101)
	buf.Write(header)
	for _, p := range trace {
		packet := make([]byte, 28)
		packet[0] = 0x45
		binary.BigEndian.PutUint16(packet[2:4], uint16(28+p.Size))
		packet[9] = 17
		src, dst := uint16(51000), uint16(443)
		if p.Dir == train.Down {
			src, dst = dst, src
		}
		binary.BigEndian.PutUint16(packet[20:22], src)
		binary.BigEndian.PutUint16(packet[22:24], dst)
		binary.BigEndian.PutUint16(packet[24:26], uint16(8+p.Size))
		record := make([]byte, 16)
		at := p.Time + 1000*time.Second
		binary.LittleEndian.PutUint32(record[0:4], uint32(at/time.Second))
		binary.LittleEndian.PutUint32(record[4:8], uint32(at%time.Second/time.Microsecond))
		binary.LittleEndian.PutUint32(record[8:12], uint32(len(packet)))
		binary.LittleEndian.PutUint32(record[12:16], uint32(28+p.Size))
		buf.Write(record)
		buf.Write(packet) // A 28-byte snapshot, as a privacy-preserving capture would take.
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPCAPTarget(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "capture.pcap")
	writePCAP(t, path, train.SyntheticQUICTarget(9, 5000))
	out := filepath.Join(dir, "model.json")
	_, stderr := runCLI(t, append([]string{"-target-pcap", path, "-port", "443", "-workload-packets", "5000", "-out", out}, quick...)...)
	if !strings.Contains(stderr, "on port 443") {
		t.Fatalf("stderr %q", stderr)
	}
	m := loadModel(t, out)
	if m.Training.Target != "pcap UDP port 443" || strings.Contains(m.Training.Command, path) {
		t.Fatalf("training record %+v", m.Training)
	}
	var stdout bytes.Buffer
	if err := run([]string{"-target-pcap", path, "-port", "80", "-out", out}, &stdout, io.Discard); err == nil ||
		!strings.Contains(err.Error(), "no UDP datagrams") {
		t.Fatalf("wrong port: %v", err)
	}
	if err := run([]string{"-target-csv", filepath.Join(dir, "missing.csv"), "-out", out}, &stdout, io.Discard); err == nil {
		t.Fatal("missing target accepted")
	}
}

// TestShippedModelIsReproducible regenerates shaping/model/default.json with
// the documented command and compares the bytes. It takes about 15 seconds
// (minutes with -race), so it runs only when CUVEN_SHAPER_REPRODUCE=1.
func TestShippedModelIsReproducible(t *testing.T) {
	if os.Getenv("CUVEN_SHAPER_REPRODUCE") != "1" {
		t.Skip("set CUVEN_SHAPER_REPRODUCE=1 to regenerate the shipped model")
	}
	out := filepath.Join(t.TempDir(), "default.json")
	runCLI(t, "-synthetic-target", "-seed", "1", "-quiet", "-out", out)
	got, _ := os.ReadFile(out)
	want, err := os.ReadFile(filepath.Join("..", "..", "shaping", "model", "default.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("the documented command no longer reproduces shaping/model/default.json")
	}
}
