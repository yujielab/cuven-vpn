package chrometls

import (
	"sync/atomic"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/chrometls/persona"
	"github.com/yujielab/cuven-vpn/core/third_party/cuventls"
)

// The process's persona (DESIGN14 P1/P2). The fingerprint module (X10) sets
// it from W4; nil is the built-in. The QUIC half is a separate switch, off by
// default: a QUIC persona ships all or nothing, and only after its oracle
// (DESIGN14 P2) or as 实验性. While it is off, the HTTP/3 carrier, enrollment
// and the speed test handshake exactly as before.
var (
	active  atomic.Pointer[persona.Spec]
	quicOn  atomic.Bool
	quicTLS = newSessionCache()
	// stageB selects cuventls for the QUIC persona (off: uTLS).
	stageB    atomic.Bool
	stageBTLS = cuventls.NewLRUClientSessionCache(32)
)

// SetQUICStageB makes the QUIC persona run on Cuven's own TLS stack
// (cuventls, DESIGN14 P1 stage B) instead of uTLS. Experimental; off by
// default; it only matters while the QUIC persona is on.
func SetQUICStageB(on bool) { stageB.Store(on) }

// UsePersona makes p the persona of every later handshake; nil restores the
// built-in. p must be valid (it is validated again at each handshake).
func UsePersona(p *persona.Spec) {
	if p != nil {
		p = p.Clone()
	}
	active.Store(p)
}

// Persona returns the persona later handshakes use.
func Persona() (*persona.Spec, error) {
	if p := active.Load(); p != nil {
		return p, nil
	}
	return builtinPersona()
}

// SetQUICPersona turns the QUIC persona on or off for later connections.
func SetQUICPersona(on bool) { quicOn.Store(on) }

// QUICPersonaOn reports whether later QUIC connections wear the persona.
func QUICPersonaOn() bool { return quicOn.Load() }

// ActiveQUICConfig returns base with the active persona applied when the
// QUIC persona is on, and base unchanged otherwise; scid is the client
// connection ID length the caller's quic.Transport must use (0: keep the
// caller's). Pin and roots authenticate as in the caller's tls.Config. An error
// means the persona cannot be applied: the caller must not fall back to a
// stock QUIC handshake (DESIGN14 §3), only to the TCP carrier.
//
// o.PinError should be the error the caller's own pin check returns.
func ActiveQUICConfig(base *quic.Config, pin []byte, o QUICOptions) (c *quic.Config, scid int, err error) {
	if !quicOn.Load() {
		return base, 0, nil
	}
	p, err := Persona()
	if err != nil {
		return nil, 0, errQUICPersona
	}
	o.Pin = pin
	o.Persona = p
	if o.SessionCache == nil && o.Resume {
		o.SessionCache = scopedCache{inner: quicTLS, scope: pinScope(pin)}
	}
	if stageB.Load() {
		o.StageB = true
		if o.StageBCache == nil && o.Resume {
			o.StageBCache = scopedStageBCache{inner: stageBTLS, scope: pinScope(pin)}
		}
	}
	c, err = QUICPersonaConfig(base, o)
	if err != nil {
		return nil, 0, err
	}
	return c, p.Initial.SCIDLength, nil
}

// scopedStageBCache is scopedCache for cuventls sessions.
type scopedStageBCache struct {
	inner cuventls.ClientSessionCache
	scope string
}

func (c scopedStageBCache) Get(key string) (*cuventls.ClientSessionState, bool) {
	return c.inner.Get(c.scope + key)
}
func (c scopedStageBCache) Put(key string, s *cuventls.ClientSessionState) {
	c.inner.Put(c.scope+key, s)
}
