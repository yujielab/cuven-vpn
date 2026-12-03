package mobile

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"sync"
	"unsafe"

	"golang.org/x/net/publicsuffix"

	"github.com/yujielab/cuven-vpn/core/shield"
	"github.com/yujielab/cuven-vpn/core/shield/trackerdata"
)

// Shield is a tunnel session's privacy shield (DESIGN13 C3–C6, 追踪器拦截) as the extension drives it. It lives like
// Bypass across engine swaps: the extension creates it at session start when the switch is on, attaches it to each
// engine with Engine.SetShield and to the exemption layer with Bypass.SetShield, reads the packets it hands the device
// with ReadBatch, and closes it at stop. Everything it keeps is in memory; nothing it reports holds a name or an
// address.
type Shield struct {
	s       *shield.Shield
	catalog *trackerdata.Catalog // the catalogue this shield judges with (service ids in its report)
	done    chan struct{}
	closed  sync.Once

	mu     sync.Mutex
	engine *Engine
}

// shieldConfig is NewShield's JSON.
type shieldConfig struct {
	// Mode is "standard", "smart" or "strict" (高安全模式: no pause, 放行 for this connection only).
	Mode string `json:"mode"`
	// DNSInPlace answers port-53 queries for listed names in place (标准 only).
	DNSInPlace bool `json:"dnsInPlace"`
	// CNAME checks answers that pass through the tunnel for aliases into listed or cloaking zones.
	CNAME bool `json:"cname"`
	// SessionHosts are this session's own hosts (relay, DoH, module source, speed test): never blocked.
	SessionHosts []string `json:"sessionHosts"`
	// PersonalLookalike turns on 个人仿冒防护 (实验性, opt-in): the shield remembers hashed skeletons of the
	// registrable domains reached for 24 h and blocks IDN look-alikes of them.
	PersonalLookalike bool `json:"personalLookalike"`
}

// maxControlJSON bounds a control message: room for shield.MaxAllowed remembered pairs and as many session pairs
// at ~60 bytes each (a catalogue name is short), so the pair cap, not the byte cap, is what a long 放行 list meets.
const maxControlJSON = 128 << 10

var (
	errShieldConfig  = errors.New("invalid shield configuration")
	errShieldClosed  = errors.New("the shield is closed")
	errShieldControl = errors.New("invalid shield control")
)

// NewShield starts the shield from configJSON (see shieldConfig) with the tracker catalogue in force: the active
// tracker-core module, else the built-in one.
func NewShield(configJSON string) (*Shield, error) {
	quiet()
	var config shieldConfig
	if len(configJSON) > 16<<10 || json.Unmarshal([]byte(configJSON), &config) != nil {
		return nil, errShieldConfig
	}
	switch config.Mode {
	case "standard", "smart", "strict":
	default:
		return nil, errShieldConfig
	}
	if len(config.SessionHosts) > 64 {
		return nil, errShieldConfig
	}
	strict := config.Mode == "strict"
	catalog, version := shield.CurrentCatalog()
	if catalog == nil {
		catalog, version = trackerdata.Builtin(), trackerdata.BuiltinVersion
	}
	var personal shield.Registrable
	if config.PersonalLookalike {
		personal = registrableStart
	}
	return &Shield{
		s: shield.New(shield.Config{
			Strict:       strict,
			DNSInPlace:   config.DNSInPlace && config.Mode == "standard",
			CNAME:        config.CNAME && !strict,
			SessionHosts: config.SessionHosts,
			Personal:     personal,
			Catalog:      catalog,
			Version:      version,
		}),
		catalog: catalog,
		done:    make(chan struct{}),
	}, nil
}

// ServicesJSON lists the services of the catalogue this shield judges with: the names for the service ids in
// StatsJSON, RecentJSON and control's allowed. The app keeps a remembered 放行 as (id, name) and drops one whose id
// now names another service (ids of the built-in are append-only, an update's are not).
func (s *Shield) ServicesJSON() string {
	quiet()
	return servicesJSON(s.catalog)
}

// TrackerServicesJSON lists the services of the catalogue new shields start with (the active tracker-core module,
// else the built-in): [{"id":17,"name":"…","category":"attribution","verified":true}], by id.
func TrackerServicesJSON() string {
	quiet()
	catalog, _ := shield.CurrentCatalog()
	if catalog == nil {
		catalog = trackerdata.Builtin()
	}
	return servicesJSON(catalog)
}

type serviceJSON struct {
	ID       uint16 `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"`
	Verified bool   `json:"verified"`
}

func servicesJSON(c *trackerdata.Catalog) string {
	out := make([]serviceJSON, 0, len(c.Services))
	for i := range c.Services {
		sv := &c.Services[i]
		out = append(out, serviceJSON{ID: sv.ID, Name: sv.Name, Category: sv.Category.Code(), Verified: sv.Verified()})
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "[]"
	}
	return string(b)
}

// SetShield attaches the shield's gates to the engine's packet path, or detaches them with nil. The shield outlives
// the engine; attach it to each new engine before Start.
//
// The engine holds one composed set of hooks (composerOf, with the in-core resolver's Intercept and Divert): the
// shield is its inner part. When the resolver attached to e steers apps' own encrypted DNS (C8), the shield's gates
// follow its steering, in either order of SetShield and Resolver.Attach. Call SetShield on every new engine, before
// its Start: the steering followed is that of the engine the shield was last set on, so if a resolver moves to a new
// engine before SetShield(newEngine), C8's refusals stop until that call.
func (e *Engine) SetShield(s *Shield) {
	quiet()
	c := composerOf(e)
	if s == nil {
		c.setInner(nil)
		return
	}
	s.mu.Lock()
	s.engine = e
	s.mu.Unlock()
	// C8's steering is read from e's composer on every call, so the order of Engine.SetShield and Resolver.Attach
	// does not matter: a resolver attached (or retired) later is seen by the next flow.
	s.s.SetSteerer(&composerSteerer{c})
	c.setInner(s.s)
}

// composerSteerer is the shield's Steerer for one engine: the steering of the resolver attached to it now, or no
// steering (nothing refused, the valve not fed) when none is attached or its steering is off. Lock-free and
// allocation-free per call.
type composerSteerer struct{ c *composedHooks }

func (l *composerSteerer) adapter() (steerAdapter, bool) {
	if r := l.c.resolver.Load(); r != nil && r.steering != nil {
		return steerAdapter{s: r.steering}, true // as Resolver.steerer builds it, without boxing it per call
	}
	return steerAdapter{}, false
}

func (l *composerSteerer) FlowStarted() {
	if a, ok := l.adapter(); ok {
		a.FlowStarted()
	}
}

func (l *composerSteerer) RefusePort(port uint16) bool {
	a, ok := l.adapter()
	return ok && a.RefusePort(port)
}

func (l *composerSteerer) RefuseListed(name []byte) bool {
	a, ok := l.adapter()
	return ok && a.RefuseListed(name)
}

// SetShield makes the exemption layer ask the shield: a listed name is never exempt, and a query for a blocked name
// gets the blocked answer from the layer's own resolver (DESIGN13 C4 mechanism B, §5.1). nil removes it.
func (b *Bypass) SetShield(s *Shield) {
	quiet()
	if s == nil {
		b.director.SetFilter(nil)
		return
	}
	b.director.SetFilter(shieldFilter{s.s})
}

// registrableStart is the shield's Registrable from the public suffix list (eTLD+1). publicsuffix.PublicSuffix reads
// the name viewed as a string in place and returns a substring of it: no copy of the name (EffectiveTLDPlusOne would
// format it into an error). Its netip pre-check boxes one error that points into the name. An IP literal or a public
// suffix has no registrable domain.
func registrableStart(name []byte) int {
	n := len(name)
	if n == 0 || name[n-1] >= '0' && name[n-1] <= '9' {
		return -1
	}
	suffix, _ := publicsuffix.PublicSuffix(unsafe.String(&name[0], n))
	if len(suffix) >= n {
		return -1
	}
	cut := n - len(suffix) - 1 // the dot before the suffix
	if cut <= 0 || name[cut] != '.' {
		return -1
	}
	return bytes.LastIndexByte(name[:cut], '.') + 1
}

// shieldFilter adapts the shield to the Director's Filter. The Director hands names as strings (it parses DNS with
// x/net); the shield decides on bytes.
type shieldFilter struct{ s *shield.Shield }

func (f shieldFilter) Blocked(name string) bool { return f.s.DecideQuery(name) }

func (f shieldFilter) Listed(name string) bool { return f.s.ListedName(name) }

// ReadBatch blocks for the packets the shield hands the device (resets, ICMP errors, DNS answers) and returns them in
// the engine's batch format. It returns an error once the shield is closed.
func (s *Shield) ReadBatch() ([]byte, error) {
	quiet()
	for {
		if batch := s.s.DevicePackets(); batch != nil {
			s.rewrite(batch)
			return batch, nil
		}
		select {
		case <-s.done:
			return nil, errShieldClosed
		case <-s.s.Ready():
		}
	}
}

// rewrite applies the attached engine's inbound rewrite (the exemption layer's) to each packet: an answer the shield
// replaces must come from the address the device asked, as the reply it replaces would have after the rewrite.
func (s *Shield) rewrite(batch []byte) {
	s.mu.Lock()
	e := s.engine
	s.mu.Unlock()
	if e == nil {
		return
	}
	for len(batch) >= 2 {
		n := int(binary.BigEndian.Uint16(batch))
		if 2+n > len(batch) {
			return
		}
		e.rewriteInbound(batch[2 : 2+n])
		batch = batch[2+n:]
	}
}

// Control applies the app's control JSON {rev, pause, allowed, session, clear} and reports whether it was applied (a
// revision not above the last one is ignored).
func (s *Shield) Control(controlJSON string) (bool, error) {
	quiet()
	var c shield.Control
	if len(controlJSON) > maxControlJSON || json.Unmarshal([]byte(controlJSON), &c) != nil {
		return false, errShieldControl
	}
	return s.s.Apply(c), nil
}

// StatsJSON returns the report: states, the catalogue version, counts per gate, category and catalogue service id.
// It carries no name, address or key, and is what the 统计中转 may forward.
func (s *Shield) StatsJSON() string {
	quiet()
	return s.s.StatsJSON()
}

// RecentJSON returns the recent blocks (≤ 32, ≤ 10 minutes: service, gate, category, age) for the provider message
// only, never for the 统计中转.
func (s *Shield) RecentJSON() string {
	quiet()
	return s.s.RecentJSON()
}

// Close stops the shield: every packet passes, its counters and session sets are wiped, ReadBatch returns an error.
// Detach it from the engine and the exemption layer first.
func (s *Shield) Close() {
	quiet()
	s.closed.Do(func() {
		s.s.Close()
		close(s.done)
	})
	s.mu.Lock()
	s.engine = nil
	s.mu.Unlock()
}
