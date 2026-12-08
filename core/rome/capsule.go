package rome

import (
	"bufio"
	"fmt"
	"io"
	"slices"

	"github.com/quic-go/quic-go/quicvarint"
)

// Capsule types (spec §5.5).
const (
	CapsuleDatagram   = 0x00 // RFC 9297
	CapsuleSettings   = 0x3a00
	CapsuleTicket     = 0x3a01
	CapsuleFlowAck    = 0x3a02
	CapsuleCC         = 0x3a03
	CapsulePing       = 0x3a04
	CapsulePong       = 0x3a05
	CapsulePadding    = 0x3a06
	CapsuleGoAway     = 0x3a07
	CapsuleEndpoints  = 0x3a08 // Reserved (v1.1)
	CapsuleQuota      = 0x3a09 // Reserved
	CapsuleCover      = 0x3a0a // Reserved
	CapsulePathReport = 0x3a0b // Reserved
	CapsuleUDPOpen    = 0x3a0c
	CapsuleUDPStatus  = 0x3a0d
	CapsuleUDPClose   = 0x3a0e
)

// Settings IDs (spec §5.5).
const (
	SettingMaxFlows      = 0x01
	SettingResumeGraceMS = 0x02
	SettingResumeBuffer  = 0x03
	SettingTurboMaxRate  = 0x04
	SettingIdleTimeoutMS = 0x05
	SettingEarlyData     = 0x06
	SettingPadding       = 0x07
	// SettingUDPFEC is the R18 experiment udpfec (core/rome/exp), not in ROME-v1: from the server, 1 offers loss
	// repair for UDP flows (§9.3); from the client, 1 takes it up. Each side then sends its UDP payloads that fit as
	// FEC envelopes on the reserved flow IDs FECDataFlowID and FECRepairFlowID.
	SettingUDPFEC = 0x08
)

// Defaults of settings absent from the server's ROME_SETTINGS.
const (
	DefaultMaxFlows      = 96
	DefaultIdleTimeoutMS = 30000
)

// CC modes and reasons (spec §5.5, §9).
const (
	ModeDefault = 0
	ModeTurbo   = 1

	CCGranted = 0
	CCNoTurbo = 1
	CCCapped  = 2
	CCBreaker = 3
	CCPolicy  = 4
)

// GOAWAY reasons.
const (
	GoAwayShutdown    = 0
	GoAwayDisabled    = 1
	GoAwayQuota       = 2
	GoAwayReplaced    = 3
	GoAwayMaintenance = 4
)

// UDP open flags.
const (
	UDPResumable = 0x01
	UDPResume    = 0x02
)

// MaxCapsuleLength bounds the capsules this package reads: a control capsule, or a DATAGRAM capsule with the largest
// UDP payload and its flow ID.
const MaxCapsuleLength = 65535 + 8

var errCapsule = fmt.Errorf("%w capsule", ErrInvalid)

// AppendCapsule appends one capsule.
func AppendCapsule(dst []byte, typ uint64, value []byte) []byte {
	dst = quicvarint.Append(dst, typ)
	dst = quicvarint.Append(dst, uint64(len(value)))
	return append(dst, value...)
}

// CapsuleReader reads capsules from a stream.
type CapsuleReader struct {
	r   *bufio.Reader
	buf []byte
}

// NewCapsuleReader reads capsules from r.
func NewCapsuleReader(r io.Reader) *CapsuleReader {
	return &CapsuleReader{r: bufio.NewReaderSize(r, 16<<10)}
}

// Next returns the next capsule's type and value. The value is valid until the next call.
func (c *CapsuleReader) Next() (uint64, []byte, error) {
	typ, err := quicvarint.Read(c.r)
	if err != nil {
		return 0, nil, err
	}
	n, err := quicvarint.Read(c.r)
	if err != nil {
		return 0, nil, unexpected(err)
	}
	if n > MaxCapsuleLength {
		return 0, nil, errCapsule
	}
	c.buf = slices.Grow(c.buf[:0], int(n))[:n]
	if _, err := io.ReadFull(c.r, c.buf); err != nil {
		return 0, nil, unexpected(err)
	}
	return typ, c.buf, nil
}

func unexpected(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

// varints reads a capsule value as a sequence of varints.
type varints struct {
	b   []byte
	err bool
}

func (v *varints) next() uint64 {
	if v.err || len(v.b) == 0 {
		v.err = true
		return 0
	}
	x, n, err := quicvarint.Parse(v.b)
	if err != nil {
		v.err = true
		return 0
	}
	v.b = v.b[n:]
	return x
}

// Settings is a ROME_SETTINGS capsule's content.
type Settings map[uint64]uint64

// AppendSettings appends a ROME_SETTINGS capsule, IDs in ascending order.
func AppendSettings(dst []byte, s Settings) []byte {
	ids := make([]uint64, 0, len(s))
	for id := range s {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	var value []byte
	for _, id := range ids {
		value = quicvarint.Append(quicvarint.Append(value, id), s[id])
	}
	return AppendCapsule(dst, CapsuleSettings, value)
}

// ParseSettings decodes a ROME_SETTINGS value. A repeated ID is invalid.
func ParseSettings(value []byte) (Settings, error) {
	s := Settings{}
	v := varints{b: value}
	for len(v.b) > 0 && !v.err {
		id, val := v.next(), v.next()
		if _, dup := s[id]; dup {
			return nil, errCapsule
		}
		s[id] = val
	}
	if v.err {
		return nil, errCapsule
	}
	return s, nil
}

// Get returns a setting or its default.
func (s Settings) Get(id, def uint64) uint64 {
	if v, ok := s[id]; ok {
		return v
	}
	return def
}

// TicketCapsule is a ROME_TICKET capsule's content.
type TicketCapsule struct {
	Secret   [TicketSecretSize]byte
	Lifetime uint64 // Seconds.
	Ticket   []byte
}

// AppendTicket appends a ROME_TICKET capsule.
func AppendTicket(dst []byte, t *TicketCapsule) []byte {
	value := make([]byte, 0, TicketSecretSize+8+len(t.Ticket))
	value = append(value, t.Secret[:]...)
	value = quicvarint.Append(value, t.Lifetime)
	value = append(value, t.Ticket...)
	defer clear(value)
	return AppendCapsule(dst, CapsuleTicket, value)
}

// ParseTicket decodes a ROME_TICKET value.
func ParseTicket(value []byte) (TicketCapsule, error) {
	var t TicketCapsule
	if len(value) < TicketSecretSize+1 {
		return t, errCapsule
	}
	copy(t.Secret[:], value)
	v := varints{b: value[TicketSecretSize:]}
	t.Lifetime = v.next()
	if v.err || len(v.b) == 0 || len(v.b) > MaxTicketSize {
		clear(t.Secret[:])
		return TicketCapsule{}, errCapsule
	}
	t.Ticket = append([]byte(nil), v.b...)
	return t, nil
}

// FlowAck is one entry of a ROME_FLOW_ACK capsule.
type FlowAck struct {
	FlowID   uint64
	Received uint64
}

// AppendFlowAcks appends a ROME_FLOW_ACK capsule.
func AppendFlowAcks(dst []byte, acks []FlowAck) []byte {
	var value []byte
	for _, a := range acks {
		value = quicvarint.Append(quicvarint.Append(value, a.FlowID), a.Received)
	}
	return AppendCapsule(dst, CapsuleFlowAck, value)
}

// ParseFlowAcks decodes a ROME_FLOW_ACK value.
func ParseFlowAcks(value []byte) ([]FlowAck, error) {
	var acks []FlowAck
	v := varints{b: value}
	for len(v.b) > 0 && !v.err {
		acks = append(acks, FlowAck{FlowID: v.next(), Received: v.next()})
	}
	if v.err || len(acks) == 0 {
		return nil, errCapsule
	}
	return acks, nil
}

// CC is a ROME_CC capsule's content.
type CC struct {
	Mode, Rate, Reason uint64
}

// AppendCC appends a ROME_CC capsule.
func AppendCC(dst []byte, c CC) []byte {
	value := quicvarint.Append(quicvarint.Append(quicvarint.Append(nil, c.Mode), c.Rate), c.Reason)
	return AppendCapsule(dst, CapsuleCC, value)
}

// ParseCC decodes a ROME_CC value.
func ParseCC(value []byte) (CC, error) {
	v := varints{b: value}
	c := CC{Mode: v.next(), Rate: v.next(), Reason: v.next()}
	if v.err || len(v.b) != 0 || c.Mode > ModeTurbo {
		return CC{}, errCapsule
	}
	return c, nil
}

// AppendPing appends a ROME_PING or ROME_PONG capsule (typ) with an id and padding bytes.
func AppendPing(dst []byte, typ, id uint64, padding []byte) []byte {
	return AppendCapsule(dst, typ, append(quicvarint.Append(nil, id), padding...))
}

// ParsePing returns a ROME_PING or ROME_PONG value's id.
func ParsePing(value []byte) (uint64, error) {
	v := varints{b: value}
	id := v.next()
	if v.err {
		return 0, errCapsule
	}
	return id, nil
}

// AppendGoAway appends a ROME_GOAWAY capsule.
func AppendGoAway(dst []byte, reason, retryAfterMS uint64) []byte {
	return AppendCapsule(dst, CapsuleGoAway, quicvarint.Append(quicvarint.Append(nil, reason), retryAfterMS))
}

// ParseGoAway decodes a ROME_GOAWAY value.
func ParseGoAway(value []byte) (reason, retryAfterMS uint64, err error) {
	v := varints{b: value}
	reason, retryAfterMS = v.next(), v.next()
	if v.err || len(v.b) != 0 {
		return 0, 0, errCapsule
	}
	return reason, retryAfterMS, nil
}

// UDPOpen is a ROME_UDP_OPEN capsule's content.
type UDPOpen struct {
	FlowID    uint64
	Flags     uint64
	Authority string
}

// AppendUDPOpen appends a ROME_UDP_OPEN capsule.
func AppendUDPOpen(dst []byte, o UDPOpen) []byte {
	value := quicvarint.Append(quicvarint.Append(nil, o.FlowID), o.Flags)
	return AppendCapsule(dst, CapsuleUDPOpen, append(value, o.Authority...))
}

// ParseUDPOpen decodes a ROME_UDP_OPEN value; it does not validate the authority (ParseAuthority does).
func ParseUDPOpen(value []byte) (UDPOpen, error) {
	v := varints{b: value}
	o := UDPOpen{FlowID: v.next(), Flags: v.next()}
	if v.err || o.FlowID == 0 || o.FlowID > MaxFlowID || o.Flags&^(UDPResumable|UDPResume) != 0 ||
		len(v.b) == 0 || len(v.b) > 300 {
		return UDPOpen{}, errCapsule
	}
	o.Authority = string(v.b)
	return o, nil
}

// UDP status errors (spec §7.1).
const (
	UDPErrNone        = 0
	UDPErrRequest     = 1 // http_request_error
	UDPErrProhibited  = 2 // destination_ip_prohibited
	UDPErrTerminated  = 3 // connection_terminated
	UDPErrLimit       = 4 // connection_limit_reached
	UDPErrDNS         = 5 // dns_error
	UDPErrUnroutable  = 6 // destination_ip_unroutable
	UDPErrUnavailable = 7 // destination_unavailable
	UDPErrDNSTimeout  = 8 // dns_timeout
)

// UDPStatus is a ROME_UDP_STATUS capsule's content.
type UDPStatus struct {
	FlowID, Status, Error uint64
}

// AppendUDPStatus appends a ROME_UDP_STATUS capsule.
func AppendUDPStatus(dst []byte, s UDPStatus) []byte {
	value := quicvarint.Append(quicvarint.Append(quicvarint.Append(nil, s.FlowID), s.Status), s.Error)
	return AppendCapsule(dst, CapsuleUDPStatus, value)
}

// ParseUDPStatus decodes a ROME_UDP_STATUS value.
func ParseUDPStatus(value []byte) (UDPStatus, error) {
	v := varints{b: value}
	s := UDPStatus{FlowID: v.next(), Status: v.next(), Error: v.next()}
	if v.err || len(v.b) != 0 {
		return UDPStatus{}, errCapsule
	}
	return s, nil
}

// AppendUDPClose appends a ROME_UDP_CLOSE capsule.
func AppendUDPClose(dst []byte, flowID uint64) []byte {
	return AppendCapsule(dst, CapsuleUDPClose, quicvarint.Append(nil, flowID))
}

// ParseUDPClose decodes a ROME_UDP_CLOSE value.
func ParseUDPClose(value []byte) (uint64, error) {
	v := varints{b: value}
	id := v.next()
	if v.err || len(v.b) != 0 {
		return 0, errCapsule
	}
	return id, nil
}

// AppendDatagramPayload appends a UDP payload's HTTP Datagram payload: flow ID, then the bytes (spec §7.2).
func AppendDatagramPayload(dst []byte, flowID uint64, payload []byte) []byte {
	return append(quicvarint.Append(dst, flowID), payload...)
}

// ParseDatagramPayload splits an HTTP Datagram payload or DATAGRAM capsule value into flow ID and UDP payload.
func ParseDatagramPayload(b []byte) (uint64, []byte, error) {
	id, n, err := quicvarint.Parse(b)
	if err != nil {
		return 0, nil, errCapsule
	}
	return id, b[n:], nil
}
