// Package mobile exposes the VPN packet tunnel to iOS through gomobile.
package mobile

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"runtime/debug"
	"sync"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/hy2"
	"github.com/yujielab/cuven-vpn/core/shaping"
	"github.com/yujielab/cuven-vpn/core/tunnel"
	"github.com/yujielab/cuven-vpn/core/wg"
)

const (
	maxBatchPackets = 64
	// maxPolledPackets bounds how many queued packets one ReadBatch inspects
	// after the first, so a flood the inbound filter drops cannot hold a
	// batch back indefinitely.
	maxPolledPackets = 4 * maxBatchPackets
	packetHeaderLen  = 2
	minMTU           = 1280
	maxMTU           = 9000
	// memoryLimit is the Go heap target inside the network extension, which
	// iOS terminates at about 50 MiB.
	memoryLimit = 32 << 20
)

// Values of StartWireGuard's shaping parameter.
const (
	shapingBucket int64 = 0 // cuventransport.DefaultSizePolicy
	shapingNeural int64 = 1 // experimental shaping.Neural with the embedded model
)

var (
	errEngineUsed     = errors.New("packet engine has already been used")
	errEngineInactive = errors.New("packet engine is inactive")
	errInvalidBatch   = errors.New("invalid packet batch")
	errInvalidRate    = errors.New("HY2 receive rate must be nonnegative")
	errInvalidMTU     = errors.New("tunnel MTU must be between 1280 and 9000")
	errInvalidPin     = errors.New("certificate pin must be a SHA-256 fingerprint of 64 hexadecimal characters")
	errInvalidShaping = errors.New("unknown traffic shaping mode")
)

// These hooks let tests observe the transport configuration without a server.
var (
	dialHY2       = hy2.Dial
	openWireGuard = func(ctx context.Context, cfg wg.Config, mtu int) (packetTunnel, error) {
		t, err := wg.Open(ctx, cfg, mtu)
		if err != nil {
			return nil, err
		}
		return t, nil
	}
	newNeuralPolicy = func() (cuventransport.SizePolicy, error) {
		n, err := shaping.NewNeural()
		if err != nil {
			return nil, err
		}
		return n, nil
	}
)

var memoryLimitOnce sync.Once

type engineState uint8

const (
	engineIdle engineState = iota
	engineStarting
	engineRunning
	engineStopped
)

// Engine owns one VPN session and its packet pipeline.
// Create a new engine for each connection attempt.
type Engine struct {
	mu     sync.Mutex
	state  engineState
	cancel context.CancelFunc
	live   *session
}

type session struct {
	ctx       context.Context
	transport io.Closer
	tunnel    packetTunnel
	mtu       int
	policy    packetPolicy
	// inbound is nil unless the policy filters inbound packets.
	inbound *inboundFilter
}

type packetPolicy struct {
	blockLAN      bool
	blockPlainDNS bool
	// filterInbound admits inbound packets only for flows the device opened.
	filterInbound bool
}

type packetTunnel interface {
	WritePacket([]byte) error
	ReadPacket(context.Context) ([]byte, error)
	TryReadPacket() []byte
	Close() error
}

// NewEngine constructs an idle packet engine for the native tunnel provider.
func NewEngine() *Engine { return &Engine{} }

// Start establishes the Hysteria 2 transport and initializes the IP stack.
// Stop may be called concurrently to cancel startup. The address includes the
// server port. certificatePin is empty or the SHA-256 fingerprint of the
// server's leaf certificate as 64 hexadecimal characters; colons and spaces
// are ignored. A pin alone authenticates the server: chain and host name are
// then not checked. Without one, the certificate must be trusted and valid
// for serverName.
// highSecurity rejects plaintext DNS. Destinations that tunnel.IsAlwaysBlocked
// reports are dropped in every mode, and blockLAN rejects the rest of the
// local ranges.
func (e *Engine) Start(address, auth, serverName, certificatePin string, receiveBytesPerSecond, mtu int64, requirePostQuantum, blockLAN, highSecurity bool) error {
	if receiveBytesPerSecond < 0 {
		return errInvalidRate
	}
	pin, err := parseCertificatePin(certificatePin)
	if err != nil {
		return err
	}
	policy := packetPolicy{blockPlainDNS: highSecurity}
	return e.start(mtu, policy, func(ctx context.Context) (packetTunnel, io.Closer, error) {
		client, err := dialHY2(ctx, hy2.Config{
			Address:               address,
			Auth:                  auth,
			ServerName:            serverName,
			CertificatePin:        pin,
			ReceiveBytesPerSecond: uint64(receiveBytesPerSecond),
			RequirePostQuantum:    requirePostQuantum,
		})
		if err != nil {
			return nil, nil, err
		}
		if !client.UDPEnabled() {
			_ = client.Close()
			return nil, nil, errors.New("the Hysteria 2 server must allow UDP for tunnel DNS")
		}
		// The IP stack rejects local destinations itself, with a reset or
		// an unreachable error instead of a silent drop.
		stack, err := tunnel.Open(ctx, client, tunnel.Options{MTU: uint32(mtu), BlockLAN: blockLAN})
		if err != nil {
			_ = client.Close()
			return nil, nil, err
		}
		return stack, client, nil
	})
}

// StartWireGuard connects to the Cuven relay with version 3 envelopes and
// awaits the peer handshake. Keys are 32 bytes encoded as padded base64. An
// empty PSK omits it. HTTPS/3 authenticates the relay by its certificate:
// certificatePin (empty, or 64 hexadecimal characters with optional colons
// and spaces) requires HTTPS/3 and alone authenticates the relay's leaf
// certificate, without chain or host name checks, so a self-signed
// certificate works. Without a pin the certificate must be trusted and
// valid for serverName.
// highSecurity rejects plaintext DNS and drops inbound packets that belong to
// no flow the device opened. shaping selects the envelope padding: 0 for the
// default bucket padding, 1 for the experimental neural shaper, which fails
// the start if its model cannot be loaded.
func (e *Engine) StartWireGuard(endpoint, privateKey, peerPublicKey, presharedKey, transportKey string, mtu int64, blockLAN, highSecurity, https3 bool, serverName, certificatePin string, shaping int64) error {
	pin, err := parseCertificatePin(certificatePin)
	if err != nil {
		return err
	}
	sizePolicy, err := selectSizePolicy(shaping)
	if err != nil {
		return err
	}
	policy := packetPolicy{blockLAN: blockLAN, blockPlainDNS: highSecurity, filterInbound: highSecurity}
	return e.start(mtu, policy, func(ctx context.Context) (packetTunnel, io.Closer, error) {
		stack, err := openWireGuard(ctx, wg.Config{
			Endpoint:       endpoint,
			PrivateKey:     privateKey,
			PeerPublicKey:  peerPublicKey,
			PresharedKey:   presharedKey,
			TransportKey:   transportKey,
			HTTPS3:         https3,
			ServerName:     serverName,
			CertificatePin: pin,
			SizePolicy:     sizePolicy,
		}, int(mtu))
		return stack, nil, err
	})
}

// parseCertificatePin decodes an empty pin to nil and otherwise requires a
// SHA-256 digest in hexadecimal, in either case, with ':' and ' ' ignored.
func parseCertificatePin(pin string) ([]byte, error) {
	if pin == "" {
		return nil, nil
	}
	var digits [2 * sha256.Size]byte
	count := 0
	for i := range len(pin) {
		switch c := pin[i]; c {
		case ':', ' ':
		default:
			if count == len(digits) {
				return nil, errInvalidPin
			}
			digits[count] = c
			count++
		}
	}
	if count != len(digits) {
		return nil, errInvalidPin
	}
	digest := make([]byte, sha256.Size)
	if _, err := hex.Decode(digest, digits[:]); err != nil {
		return nil, errInvalidPin
	}
	return digest, nil
}

// selectSizePolicy maps StartWireGuard's shaping mode to a size policy. A nil
// policy selects cuventransport.DefaultSizePolicy. The neural shaper is never
// replaced by the default policy when it cannot be loaded.
func selectSizePolicy(mode int64) (cuventransport.SizePolicy, error) {
	switch mode {
	case shapingBucket:
		return nil, nil
	case shapingNeural:
		policy, err := newNeuralPolicy()
		if err != nil {
			return nil, fmt.Errorf("experimental traffic shaper: %w", err)
		}
		if policy == nil {
			return nil, errors.New("experimental traffic shaper is unavailable")
		}
		return policy, nil
	default:
		return nil, errInvalidShaping
	}
}

func (e *Engine) start(mtu int64, policy packetPolicy, open func(context.Context) (packetTunnel, io.Closer, error)) error {
	if mtu < minMTU || mtu > maxMTU {
		return errInvalidMTU
	}

	e.mu.Lock()
	if e.state != engineIdle {
		e.mu.Unlock()
		return errEngineUsed
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.state = engineStarting
	e.cancel = cancel
	e.mu.Unlock()

	// Set once, so a limit the host app chose later is not overwritten.
	memoryLimitOnce.Do(func() { debug.SetMemoryLimit(memoryLimit) })

	stack, transport, err := open(ctx)
	if err != nil {
		e.Stop()
		return err
	}
	live := &session{ctx: ctx, transport: transport, tunnel: stack, mtu: int(mtu), policy: policy}
	if policy.filterInbound {
		live.inbound = newInboundFilter(maxTrackedFlows)
	}

	e.mu.Lock()
	if e.state == engineStopped {
		e.mu.Unlock()
		live.close()
		return context.Canceled
	}
	e.live = live
	e.state = engineRunning
	e.mu.Unlock()
	return nil
}

// WriteBatch injects up to 64 raw packets encoded as big-endian uint16 length
// followed by the packet bytes. It validates the framing before injecting
// packets, and drops packets the session policy rejects.
func (e *Engine) WriteBatch(batch []byte) error {
	live := e.current()
	if live == nil {
		return errEngineInactive
	}

	var packets [maxBatchPackets][]byte
	count, err := decodeBatch(batch, live.mtu, &packets)
	if err != nil {
		return err
	}
	allowed := packets[:0]
	for _, packet := range packets[:count] {
		if live.policy.allows(packet) {
			allowed = append(allowed, packet)
		}
	}
	// Track flows before sending, so a fast reply cannot precede its flow.
	if live.inbound != nil {
		live.inbound.recordOutbound(allowed)
	}
	for _, packet := range allowed {
		if err := live.tunnel.WritePacket(packet); err != nil && !errors.Is(err, tunnel.ErrInvalidPacket) {
			return err
		}
	}
	return nil
}

// allows reports whether an outbound packet may enter the tunnel.
func (p packetPolicy) allows(packet []byte) bool {
	switch {
	case tunnel.IsAlwaysBlockedPacket(packet):
		return false
	case p.blockLAN && tunnel.IsLANPacket(packet):
		return false
	case p.blockPlainDNS && tunnel.RejectPlainDNS(packet):
		return false
	default:
		return true
	}
}

// ReadBatch blocks for one packet, then drains immediately available packets
// up to the batch limit. A single native reader preserves packet order.
// Packets the inbound filter drops are skipped; the batch is never empty.
func (e *Engine) ReadBatch() ([]byte, error) {
	live := e.current()
	if live == nil {
		return nil, errEngineInactive
	}

	var packets [maxBatchPackets][]byte
	count := 0
	for count == 0 {
		packet, err := live.tunnel.ReadPacket(live.ctx)
		if err != nil {
			return nil, err
		}
		if live.admit(packet) {
			packets[0] = packet
			count = 1
		}
	}
	size := packetHeaderLen + len(packets[0])
	for polled := 0; count < len(packets) && polled < maxPolledPackets; polled++ {
		packet := live.tunnel.TryReadPacket()
		if packet == nil {
			break
		}
		if !live.admit(packet) {
			continue
		}
		packets[count] = packet
		count++
		size += packetHeaderLen + len(packet)
	}
	batch := make([]byte, 0, size)
	for _, packet := range packets[:count] {
		batch = binary.BigEndian.AppendUint16(batch, uint16(len(packet)))
		batch = append(batch, packet...)
	}
	return batch, nil
}

// Stop cancels startup and pending packet reads, then closes the transport and
// packet stack. Once stopped, the engine cannot be restarted.
func (e *Engine) Stop() {
	e.mu.Lock()
	cancel, live := e.cancel, e.live
	e.cancel = nil
	e.live = nil
	e.state = engineStopped
	e.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if live != nil {
		live.close()
	}
}

func (e *Engine) current() *session {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.live
}

// admit reports whether an inbound packet may be delivered to the device.
func (s *session) admit(packet []byte) bool {
	return s.inbound == nil || s.inbound.admit(packet)
}

func (s *session) close() {
	if s.transport != nil {
		_ = s.transport.Close()
	}
	_ = s.tunnel.Close()
}

func decodeBatch(batch []byte, mtu int, packets *[maxBatchPackets][]byte) (int, error) {
	count := 0
	for len(batch) > 0 {
		if count == len(packets) || len(batch) < packetHeaderLen {
			return 0, errInvalidBatch
		}
		size := int(binary.BigEndian.Uint16(batch))
		batch = batch[packetHeaderLen:]
		if size == 0 || size > mtu || size > len(batch) {
			return 0, errInvalidBatch
		}
		packets[count] = batch[:size:size]
		count++
		batch = batch[size:]
	}
	return count, nil
}
