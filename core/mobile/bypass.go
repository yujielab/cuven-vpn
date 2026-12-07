package mobile

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"sync"

	"github.com/yujielab/cuven-vpn/core/exempt"
	"github.com/yujielab/cuven-vpn/core/exempt/capture"
	"github.com/yujielab/cuven-vpn/core/exempt/names"
)

// Bypass is a tunnel session's 例外网络 layer. It sits in front of the engine for the life of the session (across
// reconnects and transport switches). Every packet the system hands the provider goes to WriteBatch: DNS for the
// synthetic resolver is answered or forwarded, flows to the synthetic addresses of exempt names go out directly,
// and every other packet goes to the attached engine, or is dropped while none is attached. ReadBatch returns the
// packets the layer itself delivers (DNS answers and direct flows); the engine's ReadBatch still delivers the rest.
//
// The extension creates a Bypass only when exemptions are switched on and the profile allows them (never in high
// security mode). Nothing here logs a name or an address.
type Bypass struct {
	director *exempt.Director
	recorder *capture.Recorder

	mu     sync.Mutex
	engine *Engine
	mtu    int
	// out is where ReadBatch reads the layer's packets: the director (a seam for tests).
	out packetSource
}

// packetSource is the director's packet queue for the system, as ReadBatch reads it.
type packetSource interface {
	ReadPacket(ctx context.Context) ([]byte, error)
	TryReadPacket() []byte
}

// bypassConfig is NewBypass's JSON.
type bypassConfig struct {
	// Resolver is the synthetic DNS server address the system is told to use (198.19.255.1–254).
	Resolver string `json:"resolver"`
	// Upstream lists the profile's DNS servers.
	Upstream []string `json:"upstream"`
	// ServerHosts are the VPN servers' host names, which no rule may cover.
	ServerHosts []string `json:"serverHosts"`
	// Session identifies the tunnel session in capture replies, so the app notices an extension restart.
	Session string `json:"session"`
	// IPv4 and IPv6 report which families the tunnel carries.
	IPv4 bool `json:"ipv4"`
	IPv6 bool `json:"ipv6"`
	MTU  int  `json:"mtu"`
	// DialFirst is D17-A2b's dial-first for the direct relay (实验性, off by default), as Engine.SetDialFirst.
	DialFirst bool `json:"dialFirst"`
}

// exemptionSettings is the JSON the app sends: {"v":1,"enabled":true,"revision":N,"rules":[{"domain":"…","exact":false}]}.
type exemptionSettings struct {
	V        int          `json:"v"`
	Enabled  bool         `json:"enabled"`
	Revision int64        `json:"revision"`
	Rules    []names.Rule `json:"rules"`
}

var (
	errBypassConfig   = errors.New("invalid exemption configuration")
	errBypassSettings = errors.New("invalid exemption settings")
	errBypassClosed   = errors.New("exemptions are closed")
)

// NewBypass starts the exemption layer from configJSON (see bypassConfig). It has no rules until SetRules.
func NewBypass(configJSON string) (*Bypass, error) {
	quiet()
	var config bypassConfig
	if len(configJSON) > 16<<10 || json.Unmarshal([]byte(configJSON), &config) != nil {
		return nil, errBypassConfig
	}
	resolver, err := netip.ParseAddr(config.Resolver)
	if err != nil || !exempt.ResolverPrefix.Contains(resolver) {
		return nil, errBypassConfig
	}
	var upstream []netip.Addr
	for _, server := range config.Upstream {
		if addr, err := netip.ParseAddr(server); err == nil {
			upstream = append(upstream, addr.Unmap())
		}
	}
	mtu := config.MTU
	if mtu < minMTU || mtu > maxMTU {
		return nil, errBypassConfig
	}
	director, err := exempt.New(exempt.Config{
		Resolver:    resolver,
		Upstream:    upstream,
		ServerHosts: config.ServerHosts,
		TunnelIPv4:  config.IPv4,
		TunnelIPv6:  config.IPv6,
		MTU:         mtu,
		DialFirst:   config.DialFirst,
	}, currentHint)
	if err != nil {
		return nil, errBypassConfig
	}
	recorder := capture.New(config.Session, director.Matches)
	director.SetTap(recorder)
	return &Bypass{director: director, recorder: recorder, mtu: mtu, out: director}, nil
}

// Capture answers one 例外网络 capture request (DESIGN6-capture §5.1):
// {"v":1,"op":"start"|"status"|"stop"|"result"|"discard","id":"…"}. The reply is always JSON. Captured names
// stay in memory until discard, 10 minutes after stop, or the end of the session.
func (b *Bypass) Capture(requestJSON string) string {
	quiet()
	return b.recorder.Handle(requestJSON)
}

// SetRules applies the app's exemption settings JSON. Settings that are switched off clear the rules. Invalid
// rules are dropped (RuleCount tells how many are in effect); malformed JSON is an error and changes nothing.
func (b *Bypass) SetRules(settingsJSON string) error {
	quiet()
	var settings exemptionSettings
	if len(settingsJSON) > 64<<10 || json.Unmarshal([]byte(settingsJSON), &settings) != nil || settings.V != 1 {
		return errBypassSettings
	}
	rules := settings.Rules
	if !settings.Enabled {
		rules = nil
	}
	b.director.SetRules(rules, settings.Revision)
	return nil
}

// RuleCount returns how many rules are in effect.
func (b *Bypass) RuleCount() int64 {
	quiet()
	return int64(b.director.Stats().Rules)
}

// Revision returns the revision of the settings in effect.
func (b *Bypass) Revision() int64 {
	quiet()
	return b.director.Revision()
}

// HasRules reports whether any rule is in effect.
func (b *Bypass) HasRules() bool {
	quiet()
	return b.director.HasRules()
}

// Attach makes e carry the non-exempt packets. Detach (or Attach with a stopped engine) blocks them instead.
func (b *Bypass) Attach(e *Engine) {
	quiet()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.engine != nil && b.engine != e {
		b.engine.inbound.Store(nil)
		b.engine.attachedTo(nil) // sets nothing: the director is gone from it
	}
	b.engine = e
	if e == nil {
		b.director.Attach(nil)
		return
	}
	// The engine's own servers (Cuven Rome's TLS name and entrances) join the server set; none for the others.
	e.attachedTo(b.director)
	hook := b.director.RewriteInbound
	e.inbound.Store(&hook)
	b.director.Attach(&exempt.Sink{
		Write: func(packets [][]byte) error {
			live := e.current()
			if live == nil {
				return errEngineInactive
			}
			return e.writePackets(live, packets, false)
		},
		WriteForwardedDNS: func(packets [][]byte) error {
			live := e.current()
			if live == nil {
				return errEngineInactive
			}
			return e.writePackets(live, packets, true)
		},
	})
}

// Detach blocks non-exempt packets (reconnecting, fail-closed); exempt names keep working.
func (b *Bypass) Detach() {
	quiet()
	b.Attach(nil)
}

// NetworkChanged records the physical path for the direct flows, with the arguments of Engine.NetworkChanged and
// the identity SetNetworkIdentity set last.
func (b *Bypass) NetworkChanged(available bool, interfaceName string, interfaceIndex, interfaceType, flags int64) {
	quiet()
	recordHint(available, interfaceName, interfaceIndex, interfaceType, flags)
}

// WriteBatch takes the system's packets in the engine's batch format. It returns an error for a malformed batch,
// or when the attached engine fails (the caller then reconnects, as with Engine.WriteBatch).
func (b *Bypass) WriteBatch(batch []byte) error {
	quiet()
	var packets [maxBatchPackets][]byte
	count, err := decodeBatch(batch, b.mtu, &packets)
	if err != nil {
		return err
	}
	return b.director.WritePackets(packets[:count])
}

// ReadBatch blocks for the layer's next packets for the system (DNS answers, direct flows) and returns up to 64 in
// the batch format. It returns an error once the layer is closed. A packet the extension would refuse (empty, or
// longer than the MTU) is dropped here, so both sides agree on the framing (the extension also drops a packet of
// an unknown IP version on its own, ShieldReading).
func (b *Bypass) ReadBatch() ([]byte, error) {
	quiet()
	var batch []byte
	for len(batch) == 0 {
		first, err := b.out.ReadPacket(context.Background())
		if err != nil {
			return nil, errBypassClosed
		}
		batch = b.appendFramed(batch, first)
	}
	for count := 1; count < maxBatchPackets; {
		packet := b.out.TryReadPacket()
		if packet == nil {
			break
		}
		if framed := b.appendFramed(batch, packet); len(framed) > len(batch) {
			batch = framed
			count++
		}
	}
	return batch, nil
}

// appendFramed appends packet with its length to batch, or returns batch unchanged for a packet that is empty or
// longer than the MTU.
func (b *Bypass) appendFramed(batch, packet []byte) []byte {
	if len(packet) == 0 || len(packet) > b.mtu {
		return batch
	}
	batch = binary.BigEndian.AppendUint16(batch, uint16(len(packet)))
	return append(batch, packet...)
}

// StatsJSON returns the layer's counters as JSON; they never contain a name or an address.
func (b *Bypass) StatsJSON() string {
	quiet()
	data, err := json.Marshal(b.director.Stats())
	if err != nil {
		return "{}"
	}
	return string(data)
}

// Close ends every direct flow and stops the layer. ReadBatch then returns an error.
func (b *Bypass) Close() {
	quiet()
	b.Attach(nil)
	b.director.SetTap(nil)
	b.recorder.Close()
	b.director.Close()
}
