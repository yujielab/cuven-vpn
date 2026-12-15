package romeclient

import (
	"net/netip"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/internal/idletick"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// cc-resume (rome-goodput; core/rome/exp, off by default): careful resume of carrier Q's uplink, the client's half
// of the relay's LOSSY-5 memory. While a carrier Q connection sends, the client samples it each second and keeps,
// per relay address and in memory only for uplinkResumeTTL, the largest congestion window it saw while sending and
// the smoothed RTT then. The next carrier Q connection to that address arms careful resume with it (quic-go's
// ArmCarefulResume, the fork's BBRv1): once its first RTT sample is within a factor of two of the remembered one, the
// window jumps to half the remembered one, paced over the new RTT; a loss in the unvalidated flight retreats to
// half of what was delivered. A different network shows up as a different RTT (no jump) or as a loss (a retreat),
// so the memory needs no network key. Nothing is sent on the wire.
const expCCResume = "cc-resume"

const (
	uplinkResumeTTL     = 5 * time.Minute
	uplinkResumeEvery   = time.Second
	uplinkResumeHold    = 8 * time.Second // the best window is kept this long before a smaller one replaces it
	uplinkResumeMinCwnd = 32 * 1252       // quic-go's initial window: nothing to gain below it
	uplinkResumeEntries = 64
)

type uplinkSample struct {
	cwnd uint64
	rtt  time.Duration
	at   time.Time
}

var uplinkResume = struct {
	mu sync.Mutex
	m  map[netip.AddrPort]uplinkSample
}{m: map[netip.AddrPort]uplinkSample{}}

func putUplink(addr netip.AddrPort, s uplinkSample) {
	uplinkResume.mu.Lock()
	defer uplinkResume.mu.Unlock()
	if _, ok := uplinkResume.m[addr]; !ok && len(uplinkResume.m) >= uplinkResumeEntries {
		for k, v := range uplinkResume.m {
			if time.Since(v.at) > uplinkResumeTTL || len(uplinkResume.m) >= uplinkResumeEntries {
				delete(uplinkResume.m, k)
			}
		}
	}
	uplinkResume.m[addr] = s
}

func getUplink(addr netip.AddrPort, now time.Time) (uplinkSample, bool) {
	uplinkResume.mu.Lock()
	defer uplinkResume.mu.Unlock()
	s, ok := uplinkResume.m[addr]
	if !ok || now.Sub(s.at) > uplinkResumeTTL {
		return uplinkSample{}, false
	}
	return s, true
}

// startUplinkResume arms conn with what was remembered for addr once settled closes (the uplink sender is
// installed: up-cc), and samples conn while it lives (cc-resume only).
func startUplinkResume(conn *quic.Conn, addr netip.AddrPort, settled <-chan struct{}) {
	if !exp.On(expCCResume) {
		return
	}
	if s, ok := getUplink(addr, time.Now()); ok {
		go func() {
			select {
			case <-settled:
				conn.ArmCarefulResume(s.cwnd, s.rtt) // waits for the handshake's confirmation itself
			case <-conn.Context().Done():
			}
		}()
	}
	go sampleUplink(conn, addr)
}

func sampleUplink(conn *quic.Conn, addr netip.AddrPort) {
	var sent uint64
	var best uplinkSample
	// Quiet timers (quiet.go): the period doubles while nothing is sent, up to quietSampleMax.
	idletick.Run(conn.Context().Done(), uplinkResumeEvery, quietBackoff(quietSampleMax, &sampleFires), func(now time.Time) bool {
		st := conn.ConnectionStats()
		sending := st.BytesSent > sent+uplinkResumeMinCwnd // more than ACKs and control went out
		sent = st.BytesSent
		if !sending || st.SmoothedRTT <= 0 {
			return sending
		}
		if now.Sub(best.at) > uplinkResumeHold || st.CongestionWindow >= best.cwnd {
			best = uplinkSample{cwnd: st.CongestionWindow, rtt: st.SmoothedRTT, at: now}
		}
		if best.cwnd > uplinkResumeMinCwnd {
			putUplink(addr, uplinkSample{cwnd: best.cwnd, rtt: best.rtt, at: now})
		}
		return true
	})
}
