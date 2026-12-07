package cuventransport

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/internal/cc/bbr3"
)

// LOSSY-5 = REL-4 part 2, the simple variant (DESIGN19 §2.1; Solomon push): the relay keeps the last BBRv3 window
// of each client address prefix in memory for a short while. A new downlink controller from the same prefix starts
// from half of it, instead of from the default initial window. BBRv3's startup paces that window from the first
// packet, and the controller's own probing takes over from there.
//
// The rules (DESIGN19 §5 row 13):
//   - The jump is refused on a new prefix (no entry).
//   - It is half a window, used once (taken).
//   - It is forgotten after carefulResumeTTL.
//
// Nothing is stored on disk or sent on the wire.

// CarefulResume is the switch (cuven-wg-relay may turn it off); on by default in the push.
var CarefulResume = true

const (
	carefulResumeTTL     = 60 * time.Second
	carefulResumeEntries = 4096
	carefulResumeMax     = 16 << 20 // the largest window resumed, bytes
)

type resumeEntry struct {
	window int
	at     time.Time
}

var resumeStore = struct {
	mu sync.Mutex
	m  map[netip.Prefix]resumeEntry
}{m: map[netip.Prefix]resumeEntry{}}

// resumePrefix is the key: the client's /24 (IPv4) or /48 (IPv6); invalid for an address it cannot read.
func resumePrefix(addr net.Addr) netip.Prefix {
	u, ok := addr.(*net.UDPAddr)
	if !ok {
		return netip.Prefix{}
	}
	ip, ok := netip.AddrFromSlice(u.IP)
	if !ok {
		return netip.Prefix{}
	}
	ip = ip.Unmap()
	bits := 48
	if ip.Is4() {
		bits = 24
	}
	p, _ := ip.Prefix(bits)
	return p
}

// takeResume removes and returns prefix's recent window (0: none, or too old).
func takeResume(p netip.Prefix, now time.Time) int {
	resumeStore.mu.Lock()
	defer resumeStore.mu.Unlock()
	e, ok := resumeStore.m[p]
	delete(resumeStore.m, p)
	if !ok || now.Sub(e.at) > carefulResumeTTL {
		return 0
	}
	return e.window
}

// putResume records prefix's window, evicting expired entries (and, when still full, an arbitrary one).
func putResume(p netip.Prefix, window int, now time.Time) {
	resumeStore.mu.Lock()
	defer resumeStore.mu.Unlock()
	if len(resumeStore.m) >= carefulResumeEntries {
		for k, e := range resumeStore.m {
			if now.Sub(e.at) > carefulResumeTTL {
				delete(resumeStore.m, k)
			}
		}
		for k := range resumeStore.m {
			if len(resumeStore.m) < carefulResumeEntries {
				break
			}
			delete(resumeStore.m, k)
		}
	}
	resumeStore.m[p] = resumeEntry{window: min(window, carefulResumeMax), at: now}
}

// bbr3Resumed holds the connections whose BBRv3 downlink ResumedBBR3 built: their careful resume is its own, so the
// relay's patch 12 arm (careful_resume_relay.go) skips them and no connection resumes twice (merge glue).
var bbr3Resumed sync.Map

// ResumedBBR3 returns a BBRv3 downlink controller for conn: started from half of the window its client's prefix
// held recently (careful resume), and remembering its own window when conn ends.
func ResumedBBR3(conn *quic.Conn) congestion.Controller {
	if !CarefulResume || conn == nil {
		return bbr3.NewQUIC()
	}
	p := resumePrefix(conn.RemoteAddr())
	if !p.IsValid() {
		return bbr3.NewQUIC()
	}
	q := bbr3.NewQUICResume(takeResume(p, time.Now()) / 2)
	bbr3Resumed.Store(conn, struct{}{}) // r17-resume's relay arm leaves this connection alone (one resume per session)
	context.AfterFunc(conn.Context(), func() {
		bbr3Resumed.Delete(conn)
		if w := q.LastWindow(); w > 0 {
			putResume(p, w, time.Now())
		}
	})
	return q
}
