package mobile

import (
	"runtime"
	"strconv"
	"sync"

	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// Experiment procs=N (rome-cpu, docs/research/rome-cpu.md): while a Rome backend runs, GOMAXPROCS is N. At low rates
// the client's CPU goes mostly to goroutine wakeups (UDP reader, QUIC run loop, the netstack's TCP processor, the
// copy loop, the TUN pump); with a second P each wakeup may wake an idle P's thread too (futex, spinning). On 2 CPUs
// one P cost 28–36 % less CPU per GB at 20 Mbit/s and was as fast or faster unpaced. Off by default; the previous
// value comes back when the last Rome backend that set it closes. Solomon's paths are untouched unless a Rome backend
// with the switch is running (its draining during a protocol switch included). procs=auto is the governor in
// rome_procs_auto.go.
const expProcs = "procs"

var romeProcs struct {
	mu    sync.Mutex
	users int
	prev  int
	auto  *procsRunner // procs=auto's governor (rome_procs_auto.go), nil without one
}

// romeProcsAcquire applies the procs switch for one Rome backend; the returned release undoes it (idempotent).
func romeProcsAcquire() (release func()) {
	v, ok := exp.Value(expProcs)
	if ok && v == procsAutoValue {
		return procsAutoAcquire()
	}
	n, err := strconv.Atoi(v)
	if !ok || err != nil || n < 1 {
		return func() {}
	}
	return procsAcquire(n)
}

// procsAcquire sets GOMAXPROCS to n for one backend (Rome's procs, Solomon's CUVEN_R18_PROCS); the returned release
// undoes it (idempotent), and the value from before the first holder comes back once the last one releases.
func procsAcquire(n int) (release func()) {
	romeProcs.mu.Lock()
	if romeProcs.auto != nil { // a fixed count decides over the governor
		romeProcs.auto.stop()
		romeProcs.auto = nil
	}
	if romeProcs.users == 0 {
		romeProcs.prev = runtime.GOMAXPROCS(n)
	} else {
		runtime.GOMAXPROCS(n)
	}
	romeProcs.users++
	romeProcs.mu.Unlock()
	return procsReleaser()
}
