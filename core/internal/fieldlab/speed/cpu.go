//go:build fieldlab && advlab && linux

package speed

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// roleCPU is the CPU time (user + system, all threads) of the processes the harness runs: the tunnel's relay
// (a cuven-wg-relay process, or the Rome rows' cuven-rome-relay) and its client (the "solomon" role, or the Rome
// rows' cuven-romecore-labclient). It reads /proc, so it costs the processes
// nothing. A row without such a process reads zero.
func roleCPU() (relay, client time.Duration) {
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	for _, dir := range dirs {
		cmdline, err := os.ReadFile(filepath.Join(dir, "cmdline"))
		if err != nil {
			continue
		}
		args := bytes.Split(cmdline, []byte{0})
		switch {
		case len(args) > 0 && (filepath.Base(string(args[0])) == "cuven-wg-relay" || filepath.Base(string(args[0])) == "cuven-rome-relay"):
			relay += procStatCPU(dir)
		case len(args) > 0 && filepath.Base(string(args[0])) == "cuven-romecore-labclient": // the Rome row's product client
			client += procStatCPU(dir)
		case len(args) > 1 && filepath.Base(string(args[0])) == "hysteria" && string(args[1]) == "server":
			relay += procStatCPU(dir) // a proxy row's processes count too: zero would mean the flow bypassed them
		case len(args) > 1 && filepath.Base(string(args[0])) == "hysteria" && string(args[1]) == "client":
			client += procStatCPU(dir)
		default:
			environ, err := os.ReadFile(filepath.Join(dir, "environ"))
			if err == nil && bytes.Contains(environ, []byte(roleEnv+"=solomon\x00")) {
				client += procStatCPU(dir)
			}
		}
	}
	return relay, client
}

func procStatCPU(dir string) time.Duration {
	b, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return 0
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 || i+2 > len(s) {
		return 0
	}
	f := strings.Fields(s[i+2:])
	if len(f) < 13 {
		return 0
	}
	utime, _ := strconv.ParseInt(f[11], 10, 64)
	stime, _ := strconv.ParseInt(f[12], 10, 64)
	return time.Duration(utime+stime) * time.Second / 100 // USER_HZ
}

// windowCPU samples roleCPU at warm and at warm+measure after it is called, while a job runs, and returns the
// differences through the returned function (which waits for the second sample).
func windowCPU(warm, measure time.Duration) func() (relay, client time.Duration) {
	done := make(chan [2]time.Duration, 1)
	go func() {
		time.Sleep(warm)
		r0, c0 := roleCPU()
		time.Sleep(measure)
		r1, c1 := roleCPU()
		done <- [2]time.Duration{r1 - r0, c1 - c0}
	}()
	return func() (time.Duration, time.Duration) { d := <-done; return d[0], d[1] }
}
