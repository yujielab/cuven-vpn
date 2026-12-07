package wg

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/pprof"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
)

// TestPerfRelayCost is DESIGN17 A6a's harness: the relay's own CPU per Mbit/s and per packet, per carrier and
// direction, while 1280-byte inner packets flood the tunnel. Everything runs in one process (BENCH7's harness);
// the relay's share comes from a CPU profile whose goroutines are labelled role=relay, so the client, the
// wireguard-go server and the emulated path do not count. The loopback system calls the relay makes are its own
// and do count; softirq and kernel WireGuard do not exist here (the VPS reading, cuvenctl perf, covers them).
//
// This harness does not decide A6b. Its floods have no emulated link, so a relay near one core here says only that
// the in-process relay is what limits a flood on loopback; A6b's triggers are the owner's VPS reading (relay plus
// softirq ≥ 50 % of one core at line rate) and an A7b cell whose relay saturates before its emulated link. Skipped
// unless CUVEN_PERF=1; CUVEN_PERF_CARRIERS selects carriers. It cannot run under go test -cpuprofile.
//
//	cd core && CUVEN_PERF=1 go test ./wg -run '^TestPerfRelayCost$' -count=1 -v
func TestPerfRelayCost(t *testing.T) {
	perfRequire(t)
	measure := perfSeconds(5 * time.Second)
	for _, carrier := range []Carrier{CarrierHTTPS3, CarrierTCP, CarrierUDP} {
		path := perfPath{carrier: carrier, level: cover.Off}
		if !perfSelected("CUVEN_PERF_CARRIERS", path.name()) {
			continue
		}
		t.Run(path.name(), func(t *testing.T) {
			env := perfStart(t, path)
			for _, up := range []bool{true, false} {
				var profile bytes.Buffer
				if err := pprof.StartCPUProfile(&profile); err != nil {
					t.Skipf("CPU profile: %v", err)
				}
				r := perfRunRaw(t, env, perfRaw{up: up, flood: true, size: 1280, warm: time.Second, measure: measure})
				pprof.StopCPUProfile()
				if dir := os.Getenv("CUVEN_PERF_PROFILE_DIR"); dir != "" { // for go tool pprof
					name := fmt.Sprintf("%s-%s.pprof", path.name(), map[bool]string{true: "up", false: "down"}[up])
					_ = os.WriteFile(filepath.Join(dir, name), profile.Bytes(), 0o600)
				}
				roles, err := profileRoleCPU(profile.Bytes())
				if err != nil {
					t.Fatal(err)
				}
				relayCost(r, roles)
				perfRecord(t, r)
			}
		})
	}
}

// relayCost adds the relay's figures to r from the CPU seconds per role over the profiled run. The profile spans
// the warm-up too, so the figures scale its CPU by the share of the run that was measured.
func relayCost(r perfResult, roles map[string]time.Duration) {
	seconds, _ := r["seconds"].(float64)
	mbit, _ := r["mbit"].(float64)
	delivered := toFloat(r["delivered"])
	var total time.Duration
	for _, d := range roles {
		total += d
	}
	if seconds <= 0 || total <= 0 {
		return
	}
	share := seconds / (seconds + 1) // the warm-up is one second
	relay := roles["relay"].Seconds() * share
	r["relay_cpu_cores"] = perfRound(relay/seconds, 3)
	r["relay_cpu_share"] = perfRound(roles["relay"].Seconds()/total.Seconds(), 3)
	if mbit > 0 {
		// CPU seconds of one core per second, per Mbit/s delivered: a whole core at 1000 Mbit/s is 0.001.
		r["relay_cores_per_mbit"] = perfRound(relay/seconds/mbit, 6)
	}
	if delivered > 0 {
		r["relay_us_per_packet"] = perfRound(relay*1e6/delivered, 2)
	}
}

func toFloat(v any) float64 {
	switch v := v.(type) {
	case float64:
		return v
	case int64:
		return float64(v)
	case uint64:
		return float64(v)
	case int:
		return float64(v)
	}
	return 0
}

// profileRoleCPU sums the CPU time of a gzipped pprof CPU profile by the value of the label "role" ("" for
// unlabelled samples). It reads only what it needs of profile.proto: the sample types, the samples' values and
// labels, and the string table.
func profileRoleCPU(gz []byte) (map[string]time.Duration, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(zr)
	if err != nil {
		return nil, err
	}
	type sample struct {
		values []int64
		labels [][2]int64 // key, str
	}
	var (
		strings     []string
		samples     []sample
		sampleTypes [][2]int64 // type, unit
	)
	err = protoFields(data, func(field int, wire int, v uint64, b []byte) error {
		switch {
		case field == 1 && wire == 2: // sample_type
			var vt [2]int64
			err := protoFields(b, func(f, w int, v uint64, _ []byte) error {
				if w == 0 && (f == 1 || f == 2) {
					vt[f-1] = int64(v)
				}
				return nil
			})
			sampleTypes = append(sampleTypes, vt)
			return err
		case field == 2 && wire == 2: // sample
			var s sample
			err := protoFields(b, func(f, w int, v uint64, b []byte) error {
				switch {
				case f == 2 && w == 0:
					s.values = append(s.values, int64(v))
				case f == 2 && w == 2:
					return protoPacked(b, func(v uint64) { s.values = append(s.values, int64(v)) })
				case f == 3 && w == 2:
					var l [2]int64
					err := protoFields(b, func(f, w int, v uint64, _ []byte) error {
						if w == 0 && (f == 1 || f == 2) {
							l[f-1] = int64(v)
						}
						return nil
					})
					s.labels = append(s.labels, l)
					return err
				}
				return nil
			})
			samples = append(samples, s)
			return err
		case field == 6 && wire == 2: // string_table
			strings = append(strings, string(b))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	str := func(i int64) string {
		if i < 0 || int(i) >= len(strings) {
			return ""
		}
		return strings[i]
	}
	column := -1
	for i, vt := range sampleTypes {
		if str(vt[0]) == "cpu" && str(vt[1]) == "nanoseconds" {
			column = i
		}
	}
	if column < 0 {
		return nil, errors.New("not a CPU profile")
	}
	roles := map[string]time.Duration{}
	for _, s := range samples {
		if column >= len(s.values) {
			continue
		}
		role := ""
		for _, l := range s.labels {
			if str(l[0]) == "role" {
				role = str(l[1])
			}
		}
		roles[role] += time.Duration(s.values[column])
	}
	return roles, nil
}

var errProto = errors.New("malformed protobuf")

// protoFields calls f for each field of a protobuf message: varints with v, length-delimited fields with b.
// Fixed-width fields are skipped.
func protoFields(data []byte, f func(field, wire int, v uint64, b []byte) error) error {
	for len(data) > 0 {
		key, n := protoVarint(data)
		if n == 0 {
			return errProto
		}
		data = data[n:]
		field, wire := int(key>>3), int(key&7)
		switch wire {
		case 0:
			v, n := protoVarint(data)
			if n == 0 {
				return errProto
			}
			data = data[n:]
			if err := f(field, wire, v, nil); err != nil {
				return err
			}
		case 1:
			if len(data) < 8 {
				return errProto
			}
			data = data[8:]
		case 2:
			l, n := protoVarint(data)
			if n == 0 || uint64(len(data)-n) < l {
				return errProto
			}
			b := data[n : n+int(l)]
			data = data[n+int(l):]
			if err := f(field, wire, 0, b); err != nil {
				return err
			}
		case 5:
			if len(data) < 4 {
				return errProto
			}
			data = data[4:]
		default:
			return errProto
		}
	}
	return nil
}

func protoPacked(b []byte, f func(uint64)) error {
	for len(b) > 0 {
		v, n := protoVarint(b)
		if n == 0 {
			return errProto
		}
		f(v)
		b = b[n:]
	}
	return nil
}

// protoVarint decodes a varint; n is 0 when b does not hold one.
func protoVarint(b []byte) (v uint64, n int) {
	for i := 0; i < len(b) && i < 10; i++ {
		v |= uint64(b[i]&0x7f) << (7 * i)
		if b[i] < 0x80 {
			return v, i + 1
		}
	}
	return 0, 0
}

// TestProfileRoleCPU: CPU spent on a goroutine labelled role=busy is attributed to it.
func TestProfileRoleCPU(t *testing.T) {
	var profile bytes.Buffer
	if err := pprof.StartCPUProfile(&profile); err != nil {
		t.Skipf("CPU profile: %v", err)
	}
	done := make(chan struct{})
	go perfRole("busy", func() {
		defer close(done)
		x := 0
		for deadline := time.Now().Add(300 * time.Millisecond); time.Now().Before(deadline); {
			for i := range 1000 {
				x += i
			}
		}
		_ = x
	})
	<-done
	pprof.StopCPUProfile()
	roles, err := profileRoleCPU(profile.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if roles["busy"] < 50*time.Millisecond {
		t.Fatalf("roles %v: the busy goroutine's CPU is missing", roles)
	}
	if _, err := profileRoleCPU([]byte("not gzip")); err == nil {
		t.Fatal("garbage parsed")
	}
}

func FuzzProfileRoleCPU(f *testing.F) {
	f.Add([]byte{0x0a, 0x04, 0x08, 0x01, 0x10, 0x02, 0x32, 0x03, 'c', 'p', 'u'})
	f.Fuzz(func(t *testing.T, data []byte) {
		var gz bytes.Buffer
		w := gzip.NewWriter(&gz)
		_, _ = w.Write(data)
		_ = w.Close()
		_, _ = profileRoleCPU(gz.Bytes())
	})
}
