package romecpu

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime/pprof"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// TestModesCarry: every mode carries a small transfer both ways, byte counts exact (the harness itself works).
func TestModesCarry(t *testing.T) {
	r := startRelay(t)
	origin := startOrigin(t, hostAddr(t))
	for _, m := range modes {
		t.Run(m.name, func(t *testing.T) {
			dial := m.setup(t, r)
			run(t, dial, origin, opDownload, 2<<20, 0)
			run(t, dial, origin, opUpload, 2<<20, 0)
		})
	}
}

func cpuTime() time.Duration {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// TestCPUPerGB is the measurement (CUVEN_ROMECPU=1; CUVEN_ROMECPU_MB sets the transfer, default 512; CUVEN_ROMECPU_DIR
// keeps the profiles, default a temporary directory; CUVEN_ROMECPU_MODES limits the modes, comma-separated;
// CUVEN_ROMECPU_MBIT paces the sender at that rate, as the lab's 20 Mbit/s path does). For each
// mode and direction it warms up with a short transfer, then profiles one bulk transfer and prints the process's
// CPU-seconds per GB with the wall time; `go tool pprof -tags` on the profile splits it by side.
func TestCPUPerGB(t *testing.T) {
	if os.Getenv("CUVEN_ROMECPU") == "" {
		t.Skip("set CUVEN_ROMECPU=1 to measure")
	}
	mb := int64(512)
	if v, err := strconv.ParseInt(os.Getenv("CUVEN_ROMECPU_MB"), 10, 64); err == nil && v > 0 {
		mb = v
	}
	dir := os.Getenv("CUVEN_ROMECPU_DIR")
	if dir == "" {
		dir = t.TempDir()
	}
	only := map[string]bool{}
	for _, name := range filepathSplit(os.Getenv("CUVEN_ROMECPU_MODES")) {
		only[name] = true
	}
	rate, _ := strconv.ParseInt(os.Getenv("CUVEN_ROMECPU_MBIT"), 10, 64)
	rate *= 1e6
	r := startRelay(t)
	origin := startOrigin(t, hostAddr(t))
	size := mb << 20
	for _, m := range modes {
		if len(only) > 0 && !only[m.name] {
			continue
		}
		t.Run(m.name, func(t *testing.T) {
			dial := m.setup(t, r)
			for _, op := range []byte{opDownload, opUpload} {
				run(t, dial, origin, op, 16<<20, 0) // warm up: windows open, pools filled
				name := fmt.Sprintf("%s-%c", m.name, op)
				f, err := os.Create(filepath.Join(dir, name+".pprof"))
				if err != nil {
					t.Fatal(err)
				}
				if err := pprof.StartCPUProfile(f); err != nil {
					t.Fatal(err)
				}
				cpu0 := cpuTime()
				wall := run(t, dial, origin, op, size, rate)
				cpu := cpuTime() - cpu0
				pprof.StopCPUProfile()
				f.Close()
				gb := float64(size) / 1e9
				t.Logf("%-10s process %.1f CPU-s/GB, %.0f Mbit/s, profile %s", name, cpu.Seconds()/gb,
					float64(size)*8/wall.Seconds()/1e6, f.Name())
			}
		})
	}
}

func filepathSplit(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	return out
}
