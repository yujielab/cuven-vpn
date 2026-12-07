// Package crash turns a panic in one of the client's own goroutines into a report instead of a dead network
// extension. iOS kills the extension on an unrecovered panic and the app then sees a disconnect with no error; with
// a handler installed (mobile does, at engine start) the panic is recovered at the goroutine's entry point, reported
// with a short sanitized stack, and the handler stops the engine, so the tunnel reconnects with a fresh one and 诊断
// can show what happened. Without a handler (the relay, tests) the panic continues as before.
//
// Panics in goroutines that third-party code starts (quic-go, wireguard-go, gVisor) are not covered: Go cannot
// recover them from outside.
package crash

import (
	"fmt"
	"regexp"
	"runtime/debug"
	"strings"
	"sync/atomic"
)

// Report is one recovered panic: where (the goroutine's entry point), the panic value and the stack, both
// sanitized (no addresses, argument values or paths) and bounded.
type Report struct {
	Where string
	Value string
	Stack string
}

func (r Report) String() string { return r.Where + ": " + r.Value + "\n" + r.Stack }

var handler atomic.Pointer[func(Report)]

// SetHandler installs f as the process's panic handler (nil removes it). f runs on the panicking goroutine after
// recovery; it must not block for long.
func SetHandler(f func(Report)) {
	if f == nil {
		handler.Store(nil)
		return
	}
	handler.Store(&f)
}

// Guard recovers a panic in the goroutine it is deferred in and reports it: defer crash.Guard("where") as the first
// statement of a goroutine's function. Without a handler it panics again with the same value.
func Guard(where string) {
	r := recover()
	if r == nil {
		return
	}
	h := handler.Load()
	if h == nil {
		panic(r)
	}
	(*h)(Report{Where: where, Value: sanitize(fmt.Sprint(r), maxValue), Stack: stack(debug.Stack())})
}

// Go runs f in a new goroutine under Guard(where).
func Go(where string, f func()) {
	go func() {
		defer Guard(where)
		f()
	}()
}

const (
	maxValue  = 200
	maxStack  = 1500
	maxFrames = 12
)

var (
	ipv4    = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b`)
	ipv6    = regexp.MustCompile(`\[?\b[0-9a-fA-F]{0,4}(:[0-9a-fA-F]{0,4}){2,7}\b\]?(:\d+)?`)
	hexAddr = regexp.MustCompile(`0x[0-9a-fA-F]+`)
)

// sanitize masks IP addresses and pointers in s and bounds it.
func sanitize(s string, limit int) string {
	s = ipv4.ReplaceAllString(s, "<addr>")
	s = ipv6.ReplaceAllString(s, "<addr>")
	s = hexAddr.ReplaceAllString(s, "0x…")
	if len(s) > limit {
		s = s[:limit] + "…"
	}
	return s
}

// stack keeps the function names and file:line of the panicking goroutine's frames below the runtime's and this
// package's, without argument values, paths before the module or offsets.
func stack(raw []byte) string {
	lines := strings.Split(string(raw), "\n")
	var frames []string
	for i := 1; i+1 < len(lines) && len(frames) < maxFrames; i += 2 {
		fn := strings.TrimSpace(lines[i])
		if fn == "" {
			break
		}
		if strings.HasPrefix(fn, "runtime/debug.") || strings.HasPrefix(fn, "runtime.") || strings.Contains(fn, "/internal/crash.Guard(") || strings.Contains(fn, "/internal/crash.Go.func") ||
			strings.HasPrefix(fn, "panic(") {
			continue
		}
		if j := strings.LastIndex(fn, "("); j > 0 {
			fn = fn[:j]
		}
		loc := strings.TrimSpace(lines[i+1])
		if j := strings.LastIndex(loc, " +0x"); j > 0 {
			loc = loc[:j]
		}
		if j := strings.Index(loc, "/core/"); j >= 0 {
			loc = loc[j+1:]
		} else if j := strings.LastIndex(loc, "/"); j >= 0 {
			loc = loc[j+1:]
		}
		frames = append(frames, fn+" "+loc)
	}
	out := strings.Join(frames, "\n")
	if len(out) > maxStack {
		out = out[:maxStack] + "…"
	}
	return sanitize(out, maxStack+1)
}
