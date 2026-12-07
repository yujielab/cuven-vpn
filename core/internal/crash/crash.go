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
	"net/netip"
	"regexp"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"unicode/utf8"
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
	(*h)(Report{Where: where, Value: sanitize(fmt.Sprint(r), maxValue, true), Stack: stack(debug.Stack())})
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
	// token is a run of characters an address, a host name or a pointer can be made of; the separators around it
	// (spaces, quotes, parentheses, '=', ',', ';', braces, angle brackets) stay.
	token   = regexp.MustCompile(`[^\s=,;"'(){}<>]+`)
	hexAddr = regexp.MustCompile(`0x[0-9a-fA-F]+`)
	dnsName = regexp.MustCompile(`^(?i)[a-z0-9_-]+(\.[a-z0-9_-]+)*\.[a-z][a-z0-9-]*\.?$`)
)

// sanitize masks addresses, host names (only when hosts is set: a stack's function names look like them) and
// pointers in s and bounds it on a rune boundary, so the report stays valid UTF-8 (gomobile hands Swift nil
// otherwise).
func sanitize(s string, limit int, hosts bool) string {
	s = token.ReplaceAllStringFunc(s, func(t string) string {
		if isAddress(t) {
			return "<addr>"
		}
		if hosts && isHostName(t) {
			return "<host>"
		}
		return t
	})
	s = hexAddr.ReplaceAllString(s, "0x…")
	return truncate(s, limit)
}

// truncate cuts s to at most limit bytes, back to a rune boundary, and marks the cut.
func truncate(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	s = s[:limit]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s + "…"
}

// candidates are t and t without the punctuation that may follow or wrap an address in a message.
func candidates(t string) []string {
	trimmed := strings.TrimRight(t, ".,:;!?")
	return []string{t, trimmed, strings.Trim(trimmed, "[]"), strings.Trim(t, "[]")}
}

// isAddress reports whether t (or t without wrapping punctuation) parses as an IP address, a prefix or an
// address:port, with or without a zone.
func isAddress(t string) bool {
	for _, c := range candidates(t) {
		if c == "" {
			continue
		}
		if _, err := netip.ParseAddr(c); err == nil {
			return true
		}
		if _, err := netip.ParsePrefix(c); err == nil {
			return true
		}
		if _, err := netip.ParseAddrPort(c); err == nil {
			return true
		}
	}
	return false
}

// isHostName reports whether t looks like a DNS name, with or without a port: a dot and a letter, labels of name
// characters, a last label starting with a letter, and not a Go file (x.go, x.go:12) or package path (a '/').
func isHostName(t string) bool {
	for _, c := range candidates(t) {
		if c == "" || strings.Contains(c, "/") || strings.HasSuffix(c, ".go") || strings.Contains(c, ".go:") {
			continue
		}
		if host, port, ok := strings.Cut(c, ":"); ok && port != "" && strings.Trim(port, "0123456789") == "" {
			c = host
		}
		if dnsName.MatchString(c) {
			return true
		}
	}
	return false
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
	return sanitize(strings.Join(frames, "\n"), maxStack, false)
}
