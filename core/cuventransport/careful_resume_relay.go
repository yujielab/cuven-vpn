package cuventransport

import (
	"crypto/rand"
	"crypto/sha256"
	"github.com/yujielab/cuven-vpn/core/internal/idletick"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// DESIGN19 LOSSY-5 / REL-4 part 2, the relay's half: careful resume of the downlink controller. The relay keeps, per
// client key and in memory only, the last healthy downlink window and smoothed RTT of that client's HTTPS/3 session,
// with a keyed digest of the client's address prefix (/24 for IPv4, /48 for IPv6). When the client reconnects from
// the same prefix within relayResumeTTL, the new connection is armed with it (quic-go Conn.ArmCarefulResume): the
// window jumps to half the remembered one once the new smoothed RTT is within a factor of two, paced, and retreats
// on a loss in the unvalidated flight (draft-ietf-tsvwg-careful-resume). A new prefix never jumps. A QUIC migration
// within the same prefix (a NAT rebind) resumes with the old path's window the same way (ResumeOnMigration). No wire
// change: nothing is sent, the client learns nothing. The relay's -careful-resume switch (default on) sets it.

// relayResumeOff is SetRelayCarefulResume's switch, inverted so the zero value is the default (on).
var relayResumeOff atomic.Bool

// SetRelayCarefulResume turns the relay's downlink careful resume on or off (default on). Off clears the memory.
// Listeners started afterwards read it for migrations; sessions read it as they start.
func SetRelayCarefulResume(on bool) {
	relayResumeOff.Store(!on)
	if !on {
		relayResume.clear()
	}
}

// RelayCarefulResume reports whether the relay's downlink careful resume is on.
func RelayCarefulResume() bool { return !relayResumeOff.Load() }

const (
	relayResumeTTL     = 5 * time.Minute
	relayResumeEntries = 4096
	relayResumeEvery   = time.Second
	// relayResumeIdleEvery bounds the sampler's back-off on a session without traffic, and relayResumeBusyBytes
	// is what a sampling interval must receive to count as traffic (more than a keepalive's acknowledgements).
	relayResumeIdleEvery = 8 * time.Second
	relayResumeBusyBytes = 2048
	relayResumeHold      = 8 * time.Second
	relayResumeMinCwnd   = 32 * 1252 // quic-go's initial window: nothing to gain below it
	relayResumeRearmFor  = 15 * time.Second
)

type relayResumeSample struct {
	cwnd   uint64
	rtt    time.Duration
	prefix [16]byte // keyed digest of the client's address prefix
	at     time.Time
}

type relayResumeMemory struct {
	mu   sync.Mutex
	salt [32]byte
	m    map[[32]byte]relayResumeSample
}

var relayResume = newRelayResumeMemory()

func newRelayResumeMemory() *relayResumeMemory {
	r := &relayResumeMemory{m: make(map[[32]byte]relayResumeSample)}
	_, _ = rand.Read(r.salt[:])
	return r
}

func (r *relayResumeMemory) clear() {
	r.mu.Lock()
	clear(r.m)
	r.mu.Unlock()
}

// id is the memory's key for a client key: a salted digest, so the map holds no key material.
func (r *relayResumeMemory) id(key []byte) [32]byte {
	h := sha256.New()
	h.Write(r.salt[:])
	h.Write([]byte("cuven careful resume id"))
	h.Write(key)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// prefix is a salted digest of addr's /24 (IPv4) or /48 (IPv6); ok is false for an address it cannot read.
func (r *relayResumeMemory) prefix(addr net.Addr) (out [16]byte, ok bool) {
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return out, false
	}
	a := ap.Addr().Unmap()
	bits := 48
	if a.Is4() {
		bits = 24
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return out, false
	}
	h := sha256.New()
	h.Write(r.salt[:])
	h.Write([]byte("cuven careful resume prefix"))
	b, _ := p.MarshalBinary()
	h.Write(b)
	var sum [32]byte
	h.Sum(sum[:0])
	copy(out[:], sum[:16])
	return out, true
}

func (r *relayResumeMemory) put(id [32]byte, s relayResumeSample) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.m[id]; !ok && len(r.m) >= relayResumeEntries {
		now := time.Now()
		for k, v := range r.m { // expired first; else any one (map order)
			if now.Sub(v.at) > relayResumeTTL {
				delete(r.m, k)
			}
		}
		if len(r.m) >= relayResumeEntries {
			for k := range r.m {
				delete(r.m, k)
				break
			}
		}
	}
	r.m[id] = s
}

func (r *relayResumeMemory) get(id [32]byte, prefix [16]byte, now time.Time) (relayResumeSample, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.m[id]
	if !ok || now.Sub(s.at) > relayResumeTTL || now.Before(s.at) || s.prefix != prefix {
		return relayResumeSample{}, false
	}
	return s, true
}

// relayResumeSession is one authorized HTTPS/3 session's careful-resume state.
type relayResumeSession struct {
	id      [32]byte
	conn    *quic.Conn
	started time.Time
}

// startRelayResume arms the session's connection with what was remembered for this client key from the same
// address prefix, and samples the connection while ctx lives. It returns nil when careful resume is off.
func startRelayResume(done <-chan struct{}, conn *quic.Conn, key []byte) *relayResumeSession {
	if conn == nil || !RelayCarefulResume() {
		return nil
	}
	s := &relayResumeSession{id: relayResume.id(key), conn: conn, started: time.Now()}
	s.arm()
	go s.sample(done)
	return s
}

// arm arms careful resume if the memory has a window for this client from its current prefix. Patch 19 restarts
// the controller when one is installed (a downlink grant, TCP-TERM), which drops an armed resume: the hub calls arm
// again then.
func (s *relayResumeSession) arm() {
	if s == nil || time.Since(s.started) > relayResumeRearmFor {
		return
	}
	if _, ok := bbr3Resumed.Load(s.conn); ok {
		return // shield's ResumedBBR3 already resumed this BBRv3 downlink
	}
	prefix, ok := relayResume.prefix(s.conn.RemoteAddr())
	if !ok {
		return
	}
	if v, ok := relayResume.get(s.id, prefix, time.Now()); ok {
		s.conn.ArmCarefulResume(v.cwnd, v.rtt)
	}
}

// relayIdleSamplerOff is the lab's kill-switch for the sampler's back-off: "idle-sampler" in CUVEN_LAB_OFF, read
// once at start (the client's half is wg's built-in of the same name).
var relayIdleSamplerOff = func() bool {
	for _, name := range strings.Split(os.Getenv("CUVEN_LAB_OFF"), "+") {
		if strings.TrimSpace(name) == "idle-sampler" {
			return true
		}
	}
	return false
}()

func (s *relayResumeSession) sample(done <-chan struct{}) {
	var received uint64
	var best relayResumeSample
	// A session that receives nothing but keepalives is sampled ever more rarely, up to relayResumeIdleEvery (R21
	// mobile-10): its samples were never kept, and a relay holds many idle sessions. Traffic restores the period at
	// the next sample.
	o := idletick.Options{Backoff: relayResumeIdleEvery}
	if relayIdleSamplerOff {
		o.Backoff = 0 // the lab's kill-switch: every second, as before R21
	}
	idletick.Run(done, relayResumeEvery, o, func(now time.Time) bool {
		if !RelayCarefulResume() {
			return false
		}
		st := s.conn.ConnectionStats()
		delivering := st.BytesReceived > received // the client's ACKs came back: not an outage's window
		busy := st.BytesReceived >= received+relayResumeBusyBytes
		received = st.BytesReceived
		if !delivering || st.SmoothedRTT <= 0 {
			return busy
		}
		if now.Sub(best.at) > relayResumeHold || st.CongestionWindow >= best.cwnd {
			best = relayResumeSample{cwnd: st.CongestionWindow, rtt: st.SmoothedRTT, at: now}
		}
		if best.cwnd <= relayResumeMinCwnd {
			return busy
		}
		prefix, ok := relayResume.prefix(s.conn.RemoteAddr())
		if !ok {
			return busy
		}
		relayResume.put(s.id, relayResumeSample{cwnd: best.cwnd, rtt: best.rtt, prefix: prefix, at: now})
		return busy
	})
}

// relayResumeOnMigration is the listener's quic.Config.ResumeOnMigration: a client that moved within its address
// prefix (a NAT rebind) keeps the old path's window under careful resume's rules; a new prefix starts afresh.
func relayResumeOnMigration(old, new net.Addr, cwnd uint64, rtt time.Duration) (uint64, time.Duration, bool) {
	if !RelayCarefulResume() || cwnd <= relayResumeMinCwnd {
		return 0, 0, false
	}
	a, ok1 := relayResume.prefix(old)
	b, ok2 := relayResume.prefix(new)
	return cwnd, rtt, ok1 && ok2 && a == b
}
