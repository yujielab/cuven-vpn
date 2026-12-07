package chrometls

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
	utls "github.com/refraction-networking/utls"
	"github.com/yujielab/cuven-vpn/core/chrometls/persona"
	"golang.org/x/crypto/cryptobyte"
)

// QUICOptions configures persona QUIC handshakes (DESIGN14 P2, quic-go
// patches 7 and 8). The persona's QUIC hello, transport-parameter program
// and windows ship together: a caller sets ClientTLSDriver,
// TransportParameterProgram and the windows (ApplyQUICWindows) from one
// persona, or none of them.
type QUICOptions struct {
	RootCAs *x509.CertPool // nil: system roots; ignored with Pin
	Pin     []byte         // SHA-256 of the leaf DER; when set it alone authenticates
	// SessionCache resumes uTLS sessions; nil: no resumption. Only the
	// tunnel carrier passes one (its profile's, never persisted), so
	// enrollment and speed test sessions are never linked to it, as on the
	// stock path. ActiveQUICConfig scopes it to the relay's pin.
	SessionCache utls.ClientSessionCache
	Persona      *persona.Spec // nil: the active one (UsePersona)
	// StageB runs the handshake on cuventls instead of uTLS (experimental;
	// only in builds with the cuvenstageb tag, refused elsewhere);
	// StageBCache is its session cache (nil: no resumption).
	StageB      bool
	StageBCache StageBCache
	// ClientRandom chooses client_random (the Mirage token, see
	// ClientRandomFunc), on stage B and on uTLS (uquicConn reaches the
	// UQUICConn's UConn; a uTLS whose layout differs refuses the handshake).
	ClientRandom func(transcript []byte) ([]byte, error)
	// PinError is the error a pin mismatch fails the handshake with (wrapped
	// as a TLS alert), so callers keep telling it apart; nil: chrometls's.
	PinError error
	// OwnSocket says the connection has a socket of its own (quic.Dial's
	// single-use transport, not netpath's shared one), so the persona's client
	// SCID may be empty, as Chromium's is: nothing needs it to demultiplex.
	// The caller dials as the persona says: quic.Dial for an empty SCID (it
	// always sends one), a Transport with an 8-byte ConnectionIDLength for 8.
	OwnSocket bool
}

var errQUICPersona = errors.New("chrometls: QUIC persona handshake failed")

func (o QUICOptions) persona() (*persona.Spec, error) {
	if o.Persona != nil {
		return o.Persona, nil
	}
	return Persona()
}

// QUICDriver returns a quic.Config.ClientTLSDriver that runs the persona's
// QUIC ClientHello with uTLS. It requires TLS 1.3 and ALPN h3, verifies the
// pin (also on resumed sessions, against the stored leaf), keeps sessions in
// o.SessionCache and never offers 0-RTT.
func QUICDriver(o QUICOptions) func(*tls.Config) (quic.ClientTLSDriver, error) {
	if o.StageB {
		return stageBDriver(o)
	}
	return func(conf *tls.Config) (quic.ClientTLSDriver, error) {
		if o.ClientRandom != nil && !uquicConnOK {
			return nil, errQUICPersona // this uTLS hides the QUIC hello
		}
		p, err := o.persona()
		if err != nil {
			return nil, errQUICPersona
		}
		spec, err := specFor(p, true)
		if err != nil {
			return nil, errQUICPersona
		}
		var params *utls.QUICTransportParametersExtension
		for _, e := range spec.Extensions {
			if t, ok := e.(*utls.QUICTransportParametersExtension); ok {
				params = t
			}
		}
		if params == nil {
			return nil, errQUICPersona
		}
		config := &utls.Config{
			ServerName:         conf.ServerName,
			RootCAs:            o.RootCAs,
			MinVersion:         utls.VersionTLS13,
			NextProtos:         []string{"h3"},
			ClientSessionCache: o.SessionCache,
			OmitEmptyPsk:       true,
		}
		if len(o.Pin) != 0 {
			pin := bytes.Clone(o.Pin)
			pinErr := o.PinError
			if pinErr == nil {
				pinErr = errCertificatePin
			}
			config.RootCAs = nil
			config.InsecureSkipVerify = true
			config.VerifyConnection = func(state utls.ConnectionState) error {
				if len(state.PeerCertificates) == 0 {
					return pinErr
				}
				digest := sha256.Sum256(state.PeerCertificates[0].Raw)
				if subtle.ConstantTimeCompare(digest[:], pin) != 1 {
					return pinErr
				}
				return nil
			}
		}
		conn := utls.UQUICClient(&utls.QUICConfig{TLSConfig: config}, utls.HelloCustom)
		if err := conn.ApplyPreset(spec); err != nil {
			return nil, errQUICPersona
		}
		return &uquicDriver{conn: conn, params: params, random: o.ClientRandom}, nil
	}
}

// uquicDriver adapts uTLS's UQUICConn to quic-go's driver interface.
type uquicDriver struct {
	conn   *utls.UQUICConn
	params *utls.QUICTransportParametersExtension
	// initial buffers the server's Initial-level CRYPTO data until the
	// ServerHello is whole; group is the key exchange it selected (uTLS
	// does not report it), 0 until then.
	initial []byte
	group   atomic.Uint32
	// random, when set, chooses client_random (the Mirage token) once the
	// transport parameters are in the hello, before Start sends it.
	random func(transcript []byte) ([]byte, error)
}

// rawParam is one encoded transport parameter.
type rawParam struct {
	id    uint64
	value []byte
}

func (r rawParam) ID() uint64    { return r.id }
func (r rawParam) Value() []byte { return r.value }

// SetTransportParameters puts the (programmed) encoding into the persona's
// quic_transport_parameters extension: uTLS builds the hello from the preset,
// not from UQUICConn.SetTransportParameters.
func (d *uquicDriver) SetTransportParameters(encoded []byte) {
	list, err := parseTransportParameters(encoded)
	if err != nil {
		list = nil // StartHandshake fails: the hello would lack required parameters
	}
	tps := make(utls.TransportParameters, len(list))
	for i, p := range list {
		tps[i] = p
	}
	d.params.TransportParameters = tps
	d.conn.SetTransportParameters(encoded)
}

func (d *uquicDriver) Start(ctx context.Context) error {
	if len(d.params.TransportParameters) == 0 {
		return errQUICPersona
	}
	if d.random != nil {
		uc := uquicConn(d.conn)
		if uc == nil || applyClientRandom(uc, d.random) != nil {
			return errQUICPersona
		}
	}
	return tlsError(d.conn.Start(ctx))
}

// tlsError re-types a uTLS alert as crypto/tls's, which quic-go turns into a
// CRYPTO_ERROR that keeps err in its chain; a uTLS alert would become an
// INTERNAL_ERROR that drops it (and with it, for example, the pin error).
func tlsError(err error) error {
	if a, ok := errors.AsType[utls.AlertError](err); ok {
		return fmt.Errorf("%w%.0w", err, tls.AlertError(a))
	}
	return err
}

func (d *uquicDriver) NextEvent() tls.QUICEvent {
	ev := d.conn.NextEvent()
	out := tls.QUICEvent{Level: tlsLevel(ev.Level), Suite: ev.Suite, Data: bytes.Clone(ev.Data)}
	switch ev.Kind {
	case utls.QUICNoEvent:
		out.Kind = tls.QUICNoEvent
	case utls.QUICSetReadSecret:
		out.Kind = tls.QUICSetReadSecret
	case utls.QUICSetWriteSecret:
		out.Kind = tls.QUICSetWriteSecret
	case utls.QUICWriteData:
		out.Kind = tls.QUICWriteData
	case utls.QUICTransportParameters:
		out.Kind = tls.QUICTransportParameters
	case utls.QUICTransportParametersRequired:
		out.Kind = tls.QUICTransportParametersRequired
	case utls.QUICHandshakeDone:
		out.Kind = tls.QUICHandshakeDone
	default:
		// 0-RTT and session events never occur: no early data is offered
		// and session events are off. Anything else fails the handshake.
		return tls.QUICEvent{Kind: tls.QUICErrorEvent, Err: errQUICPersona}
	}
	return out
}

func tlsLevel(l utls.QUICEncryptionLevel) tls.QUICEncryptionLevel {
	switch l {
	case utls.QUICEncryptionLevelEarly:
		return tls.QUICEncryptionLevelEarly
	case utls.QUICEncryptionLevelHandshake:
		return tls.QUICEncryptionLevelHandshake
	case utls.QUICEncryptionLevelApplication:
		return tls.QUICEncryptionLevelApplication
	}
	return tls.QUICEncryptionLevelInitial
}

func (d *uquicDriver) HandleData(level tls.QUICEncryptionLevel, data []byte) error {
	if level == tls.QUICEncryptionLevelInitial && d.group.Load() == 0 && len(d.initial) < maxServerHello {
		d.initial = append(d.initial, data...)
		for {
			g, n := serverHelloGroup(d.initial)
			if g != 0 {
				d.group.Store(uint32(g))
				d.initial = nil
			}
			if n == 0 {
				break
			}
			// A whole message without a group (a cookie-only
			// HelloRetryRequest): the ServerHello follows it.
			d.initial = d.initial[n:]
		}
	}
	var l utls.QUICEncryptionLevel
	switch level {
	case tls.QUICEncryptionLevelInitial:
		l = utls.QUICEncryptionLevelInitial
	case tls.QUICEncryptionLevelHandshake:
		l = utls.QUICEncryptionLevelHandshake
	case tls.QUICEncryptionLevelApplication:
		l = utls.QUICEncryptionLevelApplication
	default:
		return errQUICPersona
	}
	return tlsError(d.conn.HandleData(l, data))
}

// ConnectionState fills crypto/tls's state from uTLS's, with the group the
// ServerHello selected (uTLS does not report it; 0 before the ServerHello). Its
// ExportKeyingMaterial method panics, as crypto/tls's does without an
// exporter; quic-go's ConnectionState carries the driver's exporter instead
// (patch 7), and cuventransport.TLSSessionFromQUIC uses it.
func (d *uquicDriver) ConnectionState() tls.ConnectionState {
	s := d.conn.ConnectionState()
	return tls.ConnectionState{
		Version: s.Version, HandshakeComplete: s.HandshakeComplete, DidResume: s.DidResume,
		CipherSuite: s.CipherSuite, NegotiatedProtocol: s.NegotiatedProtocol,
		ServerName: s.ServerName, PeerCertificates: s.PeerCertificates, VerifiedChains: s.VerifiedChains,
		CurveID: tls.CurveID(d.group.Load()),
	}
}

// maxServerHello bounds the Initial-level data buffered for the ServerHello.
const maxServerHello = 4096

// serverHelloGroup reads the ServerHello (or HelloRetryRequest) at the start
// of b. It returns the group of its key_share, or 0 while the message is
// incomplete or if it is malformed; skip is the message's length when it is
// whole but carries no group, so the caller can read the next one.
func serverHelloGroup(b []byte) (group uint16, skip int) {
	s := cryptobyte.String(b)
	var typ uint8
	var body cryptobyte.String
	if !s.ReadUint8(&typ) || typ != 2 || !s.ReadUint24LengthPrefixed(&body) {
		return 0, 0
	}
	whole := len(b) - len(s)
	var sessionID, exts cryptobyte.String
	var suite uint16
	var compression uint8
	if !body.Skip(2+32) || !body.ReadUint8LengthPrefixed(&sessionID) || !body.ReadUint16(&suite) ||
		!body.ReadUint8(&compression) || !body.ReadUint16LengthPrefixed(&exts) {
		return 0, 0
	}
	for !exts.Empty() {
		var typ uint16
		var data cryptobyte.String
		if !exts.ReadUint16(&typ) || !exts.ReadUint16LengthPrefixed(&data) {
			return 0, 0
		}
		if typ == 51 && data.ReadUint16(&group) && group != 0 {
			return group, 0
		}
	}
	return 0, whole
}

func (d *uquicDriver) ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error) {
	s := d.conn.ConnectionState()
	if !s.HandshakeComplete {
		return nil, errQUICPersona
	}
	return s.ExportKeyingMaterial(label, context, length)
}

func (d *uquicDriver) Close() error { return d.conn.Close() }

var errTransportProgram = errors.New("chrometls: transport parameters do not fit the persona")

func parseTransportParameters(b []byte) ([]rawParam, error) {
	var out []rawParam
	for len(b) > 0 {
		id, n, err := quicvarint.Parse(b)
		if err != nil {
			return nil, errTransportProgram
		}
		b = b[n:]
		length, n, err := quicvarint.Parse(b)
		if err != nil || uint64(len(b)-n) < length {
			return nil, errTransportProgram
		}
		b = b[n:]
		out = append(out, rawParam{id: id, value: b[:length:length]})
		b = b[length:]
	}
	return out, nil
}

func isGreaseParam(id uint64) bool { return id >= 27 && (id-27)%31 == 0 }

// TransportProgram returns quic-go patch 8's program for a persona: it checks
// that every semantic value the persona names (Windows) is the one the live
// configuration wrote, keeps every parameter quic-go wrote byte for byte, drops quic-go's GREASE
// parameter, and writes the parameters in the persona's order with its own
// GREASE parameter and opaque values. It refuses (and the handshake fails)
// when quic-go wrote a parameter the persona's order does not list, or the
// persona lists a semantic parameter quic-go did not write: the persona must
// match the live configuration exactly, never approximately.
func TransportProgram(t persona.Transport, random func([]byte)) func([]byte) ([]byte, error) {
	for i, id := range t.Order {
		if slices.Contains(t.Order[:i], id) {
			return func([]byte) ([]byte, error) { return nil, errTransportProgram }
		}
	}
	return func(encoded []byte) ([]byte, error) {
		params, err := parseTransportParameters(encoded)
		if err != nil {
			return nil, err
		}
		written := map[uint64][]byte{}
		for _, p := range params {
			if isGreaseParam(p.id) {
				continue
			}
			if _, dup := written[p.id]; dup {
				return nil, errTransportProgram
			}
			written[p.id] = p.value
		}
		// Advertised equals enforced: every semantic value the persona
		// names must be what the live configuration wrote; the two sizes a
		// persona may advertise above quic-go's limits are rewritten.
		w := t.Windows
		advertised := map[uint64][]byte{}
		for id, want := range map[uint64]uint64{
			0x04: w.InitialMaxData, 0x05: w.InitialMaxStreamData, 0x06: w.InitialMaxStreamData, 0x07: w.InitialMaxStreamData,
			0x08: w.InitialMaxStreamsBidi, 0x09: w.InitialMaxStreamsUni, 0x03: w.MaxUDPPayloadSize,
			0x0e: w.ActiveConnectionIDLimit, 0x20: w.MaxDatagramFrameSize,
		} {
			if id == 0x0e && slices.Contains(t.Omit, 0x0e) {
				continue
			}
			got, ok := written[id]
			if !ok {
				return nil, errTransportProgram
			}
			v, n, err := quicvarint.Parse(got)
			if err != nil || n != len(got) {
				return nil, errTransportProgram
			}
			switch {
			case v == want:
			case (id == 0x03 || id == 0x20) && want > v:
				advertised[id] = quicvarint.Append(nil, want)
			default:
				return nil, errTransportProgram
			}
		}
		for _, id := range t.Omit {
			delete(written, id)
		}
		opaque := map[uint64][]byte{}
		for _, o := range t.Opaque {
			v, err := hex.DecodeString(o.Value)
			if err != nil {
				return nil, errTransportProgram
			}
			opaque[o.ID] = v
		}
		order := slices.Clone(t.Order)
		if t.Shuffle {
			for k := len(order) - 1; k > 0; k-- {
				var b [4]byte
				random(b[:])
				j := int(binary.BigEndian.Uint32(b[:]) % uint32(k+1))
				order[k], order[j] = order[j], order[k]
			}
		}
		var out []byte
		used := 0
		for _, id := range order {
			var value []byte
			switch {
			case id == persona.GreaseID:
				// 27 + 31·N with N drawn over the whole varint range, as
				// Chrome's stack draws it (an 8-byte varint almost always).
				var r [10]byte
				random(r[:])
				const maxN = (quicvarint.Max - 27) / 31
				id = 27 + 31*(binary.BigEndian.Uint64(r[:8])%(maxN+1))
				n := t.GreaseLength[0]
				if span := t.GreaseLength[1] - t.GreaseLength[0]; span > 0 {
					n += int(binary.BigEndian.Uint16(r[8:])) % (span + 1)
				}
				value = make([]byte, n)
				random(value)
			case id == 0x11 && t.VersionInformation:
				// Chosen v1; available v1 and a GREASE version (0x?a?a?a?a).
				var r [4]byte
				random(r[:])
				value = []byte{0, 0, 0, 1, 0, 0, 0, 1}
				for _, x := range r {
					value = append(value, x&0xf0|0x0a)
				}
			case opaque[id] != nil:
				value = opaque[id]
			default:
				v, ok := written[id]
				if !ok {
					// quic-go leaves some parameters out at their default
					// value; any other listed parameter must be written.
					if !omittable(id) {
						return nil, errTransportProgram
					}
					continue
				}
				value = v
				if a, ok := advertised[id]; ok {
					value = a
				}
				used++
			}
			out = quicvarint.Append(out, id)
			out = quicvarint.Append(out, uint64(len(value)))
			out = append(out, value...)
		}
		if used != len(written) {
			return nil, errTransportProgram // quic-go wrote a parameter the persona does not place
		}
		return out, nil
	}
}

// omittable are parameters quic-go leaves out when they have their default
// value (max_ack_delay, ack_delay_exponent, active_connection_id_limit) or
// when a feature is off (disable_active_migration, max_datagram_frame_size,
// reset_stream_at).
func omittable(id uint64) bool {
	return slices.Contains([]uint64{0x0a, 0x0b, 0x0c, 0x0e, 0x20, 0x17f7586d2cb571}, id)
}

// ApplyQUICWindows sets the configuration values the persona's transport
// parameters advertise, so they are advertised and enforced alike (patch 8:
// semantic values always come from the live configuration).
func ApplyQUICWindows(c *quic.Config, p *persona.Spec) {
	w := p.Transport.Windows
	c.InitialConnectionReceiveWindow = w.InitialMaxData
	c.InitialStreamReceiveWindow = w.InitialMaxStreamData
	// A maximum of 0 keeps quic-go's (larger) default; a set one grows to
	// the initial window if needed.
	if c.MaxConnectionReceiveWindow != 0 {
		c.MaxConnectionReceiveWindow = max(c.MaxConnectionReceiveWindow, w.InitialMaxData)
	}
	if c.MaxStreamReceiveWindow != 0 {
		c.MaxStreamReceiveWindow = max(c.MaxStreamReceiveWindow, w.InitialMaxStreamData)
	}
	c.MaxIncomingStreams = int64(w.InitialMaxStreamsBidi)
	if c.MaxIncomingStreams == 0 {
		c.MaxIncomingStreams = -1 // quic-go reads 0 as its default of 100
	}
	c.MaxIncomingUniStreams = int64(w.InitialMaxStreamsUni)
}

var errSCID = errors.New("chrometls: the persona's zero-length client connection ID needs a socket per connection (QUICOptions.OwnSocket)")

// QUICPersonaConfig returns a copy of base with the whole QUIC persona
// applied, all or nothing (DESIGN14 P2): the TLS driver (patch 7), the
// transport-parameter program and windows (patch 8), the Initial's DCID
// length, size and CRYPTO layout (patch 9), the first packet number's length
// (patch 30). The client SCID stays the 8 bytes netpath uses unless the
// connection has a socket of its own (OwnSocket): a persona asking for an
// empty SCID is refused otherwise.
func QUICPersonaConfig(base *quic.Config, o QUICOptions) (*quic.Config, error) {
	p, err := o.persona()
	if err != nil {
		return nil, errQUICPersona
	}
	if err := p.Validate(); err != nil {
		return nil, errQUICPersona
	}
	if p.Initial.SCIDLength != 8 && !(o.OwnSocket && p.Initial.SCIDLength == 0) {
		return nil, errSCID
	}
	// version_information names v1 as the chosen version: only a v1-only
	// configuration may send it (no v2, no version negotiation to another).
	if p.Transport.VersionInformation && base.Versions != nil &&
		!slices.Equal(base.Versions, []quic.Version{quic.Version1}) {
		return nil, errQUICPersona
	}
	c := base.Clone()
	if p.Transport.VersionInformation {
		c.Versions = []quic.Version{quic.Version1}
	}
	o.Persona = p
	c.ClientTLSDriver = QUICDriver(o)
	// The persona advertises max_datagram_frame_size (its population does),
	// so every persona connection enables datagrams, used or not.
	c.EnableDatagrams = true
	c.TransportParameterProgram = TransportProgram(p.Transport, randomBytes)
	ApplyQUICWindows(c, p)
	c.InitialDestinationConnectionIDLength = p.Initial.DCIDLength
	c.InitialPacketNumber = p.Initial.FirstPacketNumber
	c.InitialPacketNumberLength = p.Initial.FirstPacketNumberLength
	c.InitialPacketSize = uint16(p.Initial.PacketSize)
	if p.Initial.Chaos != nil {
		// quic-go asks the plan with the first packet's room; the later
		// Initial packets carry 2-byte packet numbers, so a shorter first
		// one leaves them that much less room.
		shrink := 0
		if l := p.Initial.FirstPacketNumberLength; l != 0 {
			shrink = max(0, 2-l)
		}
		c.InitialPlan = initialPlanFor(*p.Initial.Chaos, shrink, randomBytes)
	} else if p.Initial.Fragments[1] > 1 || p.Initial.Pings[1] > 0 {
		c.InitialLayout = InitialLayoutFor(p.Initial, randomBytes)
	} else {
		// One fragment and no PINGs: the ClientHello in offset order, without
		// quic-go's own scrambling (and without a layout's reserved room).
		c.DisableClientHelloScrambling = true
	}
	return c, nil
}

func randomBytes(b []byte) {
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
}

// InitialLayoutFor draws a CRYPTO layout per Initial packet from the
// persona's ranges: a fragment count, cut points and, with Shuffle, an order,
// and PINGs at random positions. QUICPersonaConfig sets no layout at all for
// a persona of one fragment and no PINGs, since any layout keeps room in the
// packet for its frame headers.
func InitialLayoutFor(in persona.Initial, random func([]byte)) func(int) quic.InitialLayout {
	draw := func(lo, hi int) int {
		if hi <= lo {
			return lo
		}
		var b [2]byte
		random(b[:])
		return lo + int(binary.BigEndian.Uint16(b[:]))%(hi-lo+1)
	}
	return func(length int) quic.InitialLayout {
		var l quic.InitialLayout
		n := min(draw(in.Fragments[0], in.Fragments[1]), length)
		// n-1 distinct cut points in (0, length), sorted.
		cuts := map[int]bool{}
		for tries := 0; len(cuts) < n-1 && tries < 64*n; tries++ {
			cuts[draw(1, length-1)] = true
		}
		if len(cuts) < n-1 { // a degenerate random source: fewer fragments
			n = len(cuts) + 1
		}
		for c := range cuts {
			l.Cuts = append(l.Cuts, c)
		}
		slices.Sort(l.Cuts)
		if in.Shuffle && n > 1 {
			l.Order = make([]int, n)
			for i := range l.Order {
				l.Order[i] = i
			}
			for i := n - 1; i > 0; i-- {
				j := draw(0, i)
				l.Order[i], l.Order[j] = l.Order[j], l.Order[i]
			}
		}
		for range draw(in.Pings[0], in.Pings[1]) {
			l.PingsBefore = append(l.PingsBefore, draw(0, n))
		}
		return l
	}
}

// scopedCache keys a shared cache by a scope as well as uTLS's key (the
// server name), so relays that share a name never share tickets.
type scopedCache struct {
	inner utls.ClientSessionCache
	scope string
}

func (c scopedCache) Get(key string) (*utls.ClientSessionState, bool) {
	return c.inner.Get(c.scope + key)
}
func (c scopedCache) Put(key string, s *utls.ClientSessionState) { c.inner.Put(c.scope+key, s) }

func pinScope(pin []byte) string {
	digest := sha256.Sum256(pin)
	return hex.EncodeToString(digest[:8]) + "|"
}

// InitialPlanFor draws a first-flight plan (quic-go patch 9's InitialPlan)
// from the persona's chaos ranges: the ClientHello cut into pieces spread
// over the packets in random order, PINGs and PADDING runs between them, and
// one fill run per packet at a random place. It returns nil (quic-go then
// sends the ClientHello in order) when no drawing fits after a few tries.
func InitialPlanFor(c persona.Chaos, random func([]byte)) func(int, int) [][]quic.InitialItem {
	return initialPlanFor(c, 0, random)
}

// initialPlanFor is InitialPlanFor for a flight whose packets after the first
// have shrink bytes less room than the first (a shorter first packet number).
func initialPlanFor(c persona.Chaos, shrink int, random func([]byte)) func(int, int) [][]quic.InitialItem {
	draw := func(lo, hi int) int {
		if hi <= lo {
			return lo
		}
		var b [2]byte
		random(b[:])
		return lo + int(binary.BigEndian.Uint16(b[:]))%(hi-lo+1)
	}
	const frameHeader = 1 + 4 + 2 // CRYPTO type, offset and length varints at most
	return func(n, room int) [][]quic.InitialItem {
		for try := 0; try < 16; try++ {
			if plan := drawPlan(c, n, room, shrink, frameHeader, draw); plan != nil {
				return plan
			}
		}
		return nil
	}
}

// planSlot is one Initial packet of a plan being drawn.
type planSlot struct {
	items  []quic.InitialItem
	pieces int
	free   int
}

func drawPlan(c persona.Chaos, n, room, shrink, header int, draw func(int, int) int) [][]quic.InitialItem {
	if c.Splits != (persona.Range{}) && c.Head != (persona.Range{}) {
		return chaosProtectorPlan(c, n, room, shrink, draw)
	}
	packets := draw(c.Packets[0], c.Packets[1])
	slots := make([]planSlot, packets)
	total := 0
	for i := range slots {
		s := &slots[i]
		s.pieces = draw(c.Pieces[0], c.Pieces[1])
		total += s.pieces
		s.free = room
		if i > 0 {
			s.free -= shrink
		}
		for range draw(c.Pings[0], c.Pings[1]) {
			s.items = append(s.items, quic.InitialItem{Kind: quic.InitialPing})
			s.free--
		}
	}
	if total > n {
		total = n
	}
	// The PADDING runs share what the ClientHello and its frame headers leave
	// of the flight, equally per packet (less a margin for uneven pieces), so
	// a drawing almost always fits instead of falling back to an in-order
	// ClientHello, which would stand out. A run is cut to its packet's
	// remaining share; one that would be empty ends the packet's runs.
	slack := packets*room - (packets-1)*shrink - n - total*header
	for i := range slots {
		s := &slots[i]
		budget := slack/packets - (room - s.free) - room/8
		for range draw(c.Paddings[0], c.Paddings[1]) {
			l := min(draw(c.PaddingLength[0], c.PaddingLength[1]), budget)
			if l < 1 {
				break
			}
			s.items = append(s.items, quic.InitialItem{Kind: quic.InitialPadding, Length: l})
			s.free -= l
			budget -= l
		}
		s.items = append(s.items, quic.InitialItem{Kind: quic.InitialFill})
	}
	place := func(s *planSlot, off, length int) bool {
		if s.free < length+header {
			return false
		}
		s.items = append(s.items, quic.InitialItem{Kind: quic.InitialCrypto, Offset: off, Length: length})
		s.free -= length + header
		return true
	}
	if c.Head != (persona.Range{}) && packets == 2 {
		// Chromium's layout: the first packet carries the head and the tail, ⌊n/2⌋ − 2 bytes together; the second
		// packet the middle half.
		head := draw(c.Head[0], c.Head[1])
		first := n/2 - 2 // Chromium's first packet: ⌊n/2⌋ − 2 bytes of the hello in all 60 captures
		if head >= first || first >= n {
			return nil
		}
		tail := first - head
		ranges := [2][][2]int{{{0, head}, {n - tail, tail}}, {{head, n - tail - head}}}
		for i := range slots {
			for _, p := range cutRanges(ranges[i], max(slots[i].pieces, len(ranges[i])), draw) {
				if !place(&slots[i], p[0], p[1]) {
					return nil
				}
			}
		}
		return finishPlan(slots, draw)
	}
	// total-1 distinct cut points split the ClientHello into pieces.
	pieces := cutRanges([][2]int{{0, n}}, total, draw)
	// Shuffle the pieces, then place each in a random packet with room.
	for i := len(pieces) - 1; i > 0; i-- {
		j := draw(0, i)
		pieces[i], pieces[j] = pieces[j], pieces[i]
	}
	for _, p := range pieces {
		start := draw(0, packets-1)
		placed := false
		for k := 0; k < packets; k++ {
			if place(&slots[(start+k)%packets], p[0], p[1]) {
				placed = true
				break
			}
		}
		if !placed {
			return nil
		}
	}
	return finishPlan(slots, draw)
}

// chaosProtectorPlan lays a two-packet first flight out as Chromium 158 does
// (persona.Chaos.Splits): the first packet carries the hello's head and tail,
// ⌊n/2⌋ − 2 bytes together, the second the middle. In each packet, as QUICHE's
// QuicChaosProtector does: a random piece is cut at a random point Splits
// times (a 1-byte piece drawn is not cut), PINGs are added, each frame in turn
// takes a PADDING run of a random length up to what is left of the packet
// (possibly none), what is left after the last is one more run (the fill),
// and the packet's frames are shuffled; adjacent runs merge on the wire.
func chaosProtectorPlan(c persona.Chaos, n, room, shrink int, draw func(int, int) int) [][]quic.InitialItem {
	head := draw(c.Head[0], c.Head[1])
	first := n/2 - 2 // ⌊n/2⌋ − 2 bytes of the hello in the first packet, as in all 60 captures
	if head >= first || first >= n {
		return nil
	}
	tail := first - head
	ranges := [2][][2]int{{{0, head}, {n - tail, tail}}, {{head, n - tail - head}}}
	plan := make([][]quic.InitialItem, 0, len(ranges))
	for i, rs := range ranges {
		var frames []quic.InitialItem
		for _, r := range rs {
			frames = append(frames, quic.InitialItem{Kind: quic.InitialCrypto, Offset: r[0], Length: r[1]})
		}
		for range draw(c.Splits[0], c.Splits[1]) {
			k := draw(0, len(frames)-1)
			if frames[k].Length <= 1 {
				continue
			}
			keep := draw(1, frames[k].Length-1)
			frames = append(frames, quic.InitialItem{Kind: quic.InitialCrypto, Offset: frames[k].Offset + keep, Length: frames[k].Length - keep})
			frames[k].Length = keep
		}
		for range draw(c.Pings[0], c.Pings[1]) {
			frames = append(frames, quic.InitialItem{Kind: quic.InitialPing})
		}
		left := room
		if i > 0 {
			left -= shrink
		}
		for _, f := range frames {
			left -= itemLength(f)
		}
		if left < 0 {
			return nil
		}
		items := make([]quic.InitialItem, 0, 2*len(frames)+1)
		for _, f := range frames {
			if l := draw(0, left); l > 0 {
				items = append(items, quic.InitialItem{Kind: quic.InitialPadding, Length: l})
				left -= l
			}
			items = append(items, f)
		}
		items = append(items, quic.InitialItem{Kind: quic.InitialFill}) // what is left, if anything
		for j := len(items) - 1; j > 0; j-- {
			k := draw(0, j)
			items[j], items[k] = items[k], items[j]
		}
		plan = append(plan, items)
	}
	return plan
}

// itemLength is the wire length of a plan's CRYPTO frame (of the first
// flight, whose CRYPTO offsets start at 0) or PING.
func itemLength(it quic.InitialItem) int {
	if it.Kind == quic.InitialPing {
		return 1
	}
	return 1 + quicvarint.Len(uint64(it.Offset)) + quicvarint.Len(uint64(it.Length)) + it.Length
}

// cutRanges cuts the ranges ([offset, length]) into k pieces in all, at distinct random points inside them; a range
// is never merged with another, so there are at least len(ranges) pieces.
func cutRanges(ranges [][2]int, k int, draw func(int, int) int) [][2]int {
	size := 0
	for _, r := range ranges {
		size += r[1]
	}
	// Cut points in the ranges' concatenation, avoiding the boundaries between ranges (already cuts).
	boundary := map[int]bool{}
	acc := 0
	for _, r := range ranges[:len(ranges)-1] {
		acc += r[1]
		boundary[acc] = true
	}
	cuts := map[int]bool{}
	for t := 0; len(cuts) < k-len(ranges) && t < 64*k && size > 1; t++ {
		if x := draw(1, size-1); !boundary[x] {
			cuts[x] = true
		}
	}
	var out [][2]int
	acc = 0
	for _, r := range ranges {
		var at []int
		for x := range cuts {
			if x > acc && x < acc+r[1] {
				at = append(at, x-acc)
			}
		}
		slices.Sort(at)
		prev := 0
		for _, x := range at {
			out = append(out, [2]int{r[0] + prev, x - prev})
			prev = x
		}
		out = append(out, [2]int{r[0] + prev, r[1] - prev})
		acc += r[1]
	}
	return out
}

// finishPlan shuffles each packet's items into the plan, or returns nil when a packet is over its room.
func finishPlan(slots []planSlot, draw func(int, int) int) [][]quic.InitialItem {
	plan := make([][]quic.InitialItem, 0, len(slots))
	for _, s := range slots {
		if s.free < 0 {
			return nil
		}
		items := s.items
		for i := len(items) - 1; i > 0; i-- {
			j := draw(0, i)
			items[i], items[j] = items[j], items[i]
		}
		plan = append(plan, items)
	}
	return plan
}
