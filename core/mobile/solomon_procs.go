package mobile

import (
	"io"
	"os"
	"strconv"
)

// Solomon procs (Solomon idle/CPU session; Rome's procs=N lesson, docs/research/rome-cpu.md): while a Solomon backend
// runs, GOMAXPROCS is CUVEN_R18_PROCS (a matrix row's env:CUVEN_R18_PROCS=1). At low rates a client's CPU goes mostly
// to goroutine wakeups, and with a second P each wakeup may also wake an idle P's thread; Rome's engine was 16–30 %
// cheaper per GB on one P. Off (unset) by default; the previous value comes back when the backend closes. iOS runs
// on its performance-core count (gomaxprocs_darwin.go) unless this is set.
var solomonProcsEnv = func() string { return os.Getenv("CUVEN_R18_PROCS") }

// solomonProcsAcquire applies the switch for one Solomon backend: nil when it is off.
func solomonProcsAcquire() io.Closer {
	n, err := strconv.Atoi(solomonProcsEnv())
	if err != nil || n < 1 {
		return nil
	}
	return procsRelease(procsAcquire(n))
}

// procsRelease is a backend transport whose Close releases a procs hold; it reports nothing else.
type procsRelease func()

func (r procsRelease) Close() error { r(); return nil }
