// Package h2lite is Cuven's own HTTP/2 (RFC 9113) engine for the TCP carrier (DESIGN15 I1, DESIGN14 P5b, X3).
//
// x/net's client and server cannot control a connection's first flight frame by frame, pad frames, cut TLS records,
// or announce one receive window before authorization and raise it after. h2lite does: every frame a connection
// sends is assembled by the caller's policy and written in explicit flushes, so one flush is one TLS write. It
// implements what the carrier, DNS over HTTPS and the relay's decoy need: SETTINGS, WINDOW_UPDATE, PING, GOAWAY,
// RST_STREAM, HEADERS with CONTINUATION, DATA, PADDED frames, PRIORITY (parsed and ignored) and HPACK. Server push is
// never enabled. Every limit an untrusted peer could exhaust is bounded.
package h2lite

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// ClientPreface starts every client connection (RFC 9113 §3.4).
const ClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// FrameType is a frame's type (RFC 9113 §6).
type FrameType uint8

const (
	FrameData         FrameType = 0x0
	FrameHeaders      FrameType = 0x1
	FramePriority     FrameType = 0x2
	FrameRSTStream    FrameType = 0x3
	FrameSettings     FrameType = 0x4
	FramePushPromise  FrameType = 0x5
	FramePing         FrameType = 0x6
	FrameGoAway       FrameType = 0x7
	FrameWindowUpdate FrameType = 0x8
	FrameContinuation FrameType = 0x9
)

// Frame flags.
const (
	FlagEndStream  uint8 = 0x1
	FlagAck        uint8 = 0x1
	FlagEndHeaders uint8 = 0x4
	FlagPadded     uint8 = 0x8
	FlagPriority   uint8 = 0x20
)

// SettingID identifies a setting (RFC 9113 §6.5.2, RFC 8441, RFC 9218).
type SettingID uint16

const (
	SettingHeaderTableSize      SettingID = 0x1
	SettingEnablePush           SettingID = 0x2
	SettingMaxConcurrentStreams SettingID = 0x3
	SettingInitialWindowSize    SettingID = 0x4
	SettingMaxFrameSize         SettingID = 0x5
	SettingMaxHeaderListSize    SettingID = 0x6
	SettingEnableConnectProto   SettingID = 0x8
	SettingNoRFC7540Priorities  SettingID = 0x9
)

// Setting is one SETTINGS parameter.
type Setting struct {
	ID    SettingID
	Value uint32
}

// ErrCode is an HTTP/2 error code (RFC 9113 §7).
type ErrCode uint32

const (
	ErrCodeNo                 ErrCode = 0x0
	ErrCodeProtocol           ErrCode = 0x1
	ErrCodeInternal           ErrCode = 0x2
	ErrCodeFlowControl        ErrCode = 0x3
	ErrCodeSettingsTimeout    ErrCode = 0x4
	ErrCodeStreamClosed       ErrCode = 0x5
	ErrCodeFrameSize          ErrCode = 0x6
	ErrCodeRefusedStream      ErrCode = 0x7
	ErrCodeCancel             ErrCode = 0x8
	ErrCodeCompression        ErrCode = 0x9
	ErrCodeConnect            ErrCode = 0xa
	ErrCodeEnhanceYourCalm    ErrCode = 0xb
	ErrCodeInadequateSecurity ErrCode = 0xc
	ErrCodeHTTP11Required     ErrCode = 0xd
)

// ConnError is a connection error: the connection ends with GOAWAY carrying Code.
type ConnError struct {
	Code   ErrCode
	Reason string
}

func (e ConnError) Error() string {
	return fmt.Sprintf("h2lite: connection error %d: %s", e.Code, e.Reason)
}

// StreamError ends one stream with RST_STREAM.
type StreamError struct {
	StreamID uint32
	Code     ErrCode
}

func (e StreamError) Error() string {
	return fmt.Sprintf("h2lite: stream %d reset with error %d", e.StreamID, e.Code)
}

const (
	frameHeaderLen = 9
	// DefaultMaxFrameSize is the protocol's initial SETTINGS_MAX_FRAME_SIZE and the smallest allowed.
	DefaultMaxFrameSize = 1 << 14
	maxFrameSizeLimit   = 1<<24 - 1
	maxWindow           = 1<<31 - 1
)

// Frame is one received frame. For DATA and HEADERS, Payload excludes padding and priority fields; it is valid until
// the next ReadFrame.
type Frame struct {
	Type     FrameType
	Flags    uint8
	StreamID uint32
	Payload  []byte
	// Padded is the number of bytes the frame spent on padding (the pad length field included), which counts
	// against flow control for DATA.
	Padded int
	// Length is the whole payload length on the wire.
	Length uint32
}

// Has reports whether flag is set.
func (f *Frame) Has(flag uint8) bool { return f.Flags&flag != 0 }

// FrameReader reads frames and checks the rules that hold whatever the connection's state.
type FrameReader struct {
	r            io.Reader
	header       [frameHeaderLen]byte
	buf          []byte
	maxFrameSize uint32
}

// NewFrameReader returns a reader that accepts frames up to maxFrameSize (our SETTINGS_MAX_FRAME_SIZE).
func NewFrameReader(r io.Reader, maxFrameSize uint32) *FrameReader {
	return &FrameReader{r: r, maxFrameSize: max(maxFrameSize, DefaultMaxFrameSize)}
}

var errShortPayload = errors.New("h2lite: frame payload too short")

func protocolError(reason string) error { return ConnError{Code: ErrCodeProtocol, Reason: reason} }

// ReadFrame reads the next frame.
func (fr *FrameReader) ReadFrame() (Frame, error) {
	if _, err := io.ReadFull(fr.r, fr.header[:]); err != nil {
		return Frame{}, err
	}
	length := uint32(fr.header[0])<<16 | uint32(fr.header[1])<<8 | uint32(fr.header[2])
	f := Frame{
		Type: FrameType(fr.header[3]), Flags: fr.header[4],
		StreamID: binary.BigEndian.Uint32(fr.header[5:9]) & (1<<31 - 1), Length: length,
	}
	if length > fr.maxFrameSize {
		return f, ConnError{Code: ErrCodeFrameSize, Reason: "frame larger than SETTINGS_MAX_FRAME_SIZE"}
	}
	if cap(fr.buf) < int(length) {
		fr.buf = make([]byte, length, max(length, 4096))
	}
	payload := fr.buf[:length]
	if _, err := io.ReadFull(fr.r, payload); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return f, err
	}
	f.Payload = payload
	return f, fr.check(&f)
}

func (fr *FrameReader) check(f *Frame) error {
	streamFrame := func() error {
		if f.StreamID == 0 {
			return protocolError(fmt.Sprintf("frame type %d on stream 0", f.Type))
		}
		return nil
	}
	connFrame := func() error {
		if f.StreamID != 0 {
			return protocolError(fmt.Sprintf("frame type %d on stream %d", f.Type, f.StreamID))
		}
		return nil
	}
	unpad := func() error {
		if !f.Has(FlagPadded) {
			return nil
		}
		if len(f.Payload) < 1 {
			return ConnError{Code: ErrCodeFrameSize, Reason: "padded frame without pad length"}
		}
		pad := int(f.Payload[0])
		if pad >= len(f.Payload) {
			return protocolError("padding longer than the payload")
		}
		f.Padded = pad + 1
		f.Payload = f.Payload[1 : len(f.Payload)-pad]
		return nil
	}
	exact := func(n int) error {
		if len(f.Payload) != n {
			return ConnError{Code: ErrCodeFrameSize, Reason: fmt.Sprintf("frame type %d of length %d", f.Type, len(f.Payload))}
		}
		return nil
	}
	switch f.Type {
	case FrameData:
		if err := streamFrame(); err != nil {
			return err
		}
		return unpad()
	case FrameHeaders:
		if err := streamFrame(); err != nil {
			return err
		}
		if err := unpad(); err != nil {
			return err
		}
		if f.Has(FlagPriority) {
			if len(f.Payload) < 5 {
				return ConnError{Code: ErrCodeFrameSize, Reason: "HEADERS priority fields missing"}
			}
			// Priority is ignored (RFC 9113 §5.3.2), a self-dependency included: the header block must still reach the
			// HPACK decoder, or the dynamic tables would diverge.
			f.Payload = f.Payload[5:]
		}
	case FramePriority:
		if err := streamFrame(); err != nil {
			return err
		}
		if len(f.Payload) != 5 {
			return StreamError{StreamID: f.StreamID, Code: ErrCodeFrameSize}
		}
	case FrameRSTStream:
		if err := streamFrame(); err != nil {
			return err
		}
		return exact(4)
	case FrameSettings:
		if err := connFrame(); err != nil {
			return err
		}
		if f.Has(FlagAck) {
			return exact(0)
		}
		if len(f.Payload)%6 != 0 {
			return ConnError{Code: ErrCodeFrameSize, Reason: "SETTINGS length not a multiple of 6"}
		}
	case FramePing:
		if err := connFrame(); err != nil {
			return err
		}
		return exact(8)
	case FrameGoAway:
		if err := connFrame(); err != nil {
			return err
		}
		if len(f.Payload) < 8 {
			return ConnError{Code: ErrCodeFrameSize, Reason: "GOAWAY too short"}
		}
	case FrameWindowUpdate:
		if err := exact(4); err != nil {
			return err
		}
		if binary.BigEndian.Uint32(f.Payload)&(1<<31-1) == 0 {
			if f.StreamID == 0 {
				return protocolError("WINDOW_UPDATE of 0")
			}
			return StreamError{StreamID: f.StreamID, Code: ErrCodeProtocol}
		}
	case FrameContinuation, FramePushPromise:
		return streamFrame()
	}
	// Unknown types are ignored by the connection (RFC 9113 §5.5).
	return nil
}

// Settings parses a SETTINGS payload and validates every value (RFC 9113 §6.5.2).
func (f *Frame) Settings() ([]Setting, error) {
	settings := make([]Setting, 0, len(f.Payload)/6)
	for p := f.Payload; len(p) >= 6; p = p[6:] {
		s := Setting{ID: SettingID(binary.BigEndian.Uint16(p)), Value: binary.BigEndian.Uint32(p[2:])}
		switch s.ID {
		case SettingEnablePush, SettingEnableConnectProto, SettingNoRFC7540Priorities:
			if s.Value > 1 {
				return nil, protocolError(fmt.Sprintf("setting %d = %d", s.ID, s.Value))
			}
		case SettingInitialWindowSize:
			if s.Value > maxWindow {
				return nil, ConnError{Code: ErrCodeFlowControl, Reason: "SETTINGS_INITIAL_WINDOW_SIZE over 2^31-1"}
			}
		case SettingMaxFrameSize:
			if s.Value < DefaultMaxFrameSize || s.Value > maxFrameSizeLimit {
				return nil, protocolError("SETTINGS_MAX_FRAME_SIZE out of range")
			}
		}
		settings = append(settings, s)
	}
	return settings, nil
}

// WindowIncrement returns a WINDOW_UPDATE's increment.
func (f *Frame) WindowIncrement() uint32 { return binary.BigEndian.Uint32(f.Payload) & (1<<31 - 1) }

// ErrCode returns the error code of RST_STREAM or GOAWAY.
func (f *Frame) ErrCode() ErrCode {
	if f.Type == FrameGoAway {
		return ErrCode(binary.BigEndian.Uint32(f.Payload[4:]))
	}
	return ErrCode(binary.BigEndian.Uint32(f.Payload))
}

// LastStreamID returns GOAWAY's last stream id.
func (f *Frame) LastStreamID() uint32 { return binary.BigEndian.Uint32(f.Payload) & (1<<31 - 1) }

// AppendFrameHeader appends a frame header.
func AppendFrameHeader(dst []byte, length int, t FrameType, flags uint8, stream uint32) []byte {
	return append(dst, byte(length>>16), byte(length>>8), byte(length), byte(t), flags,
		byte(stream>>24)&0x7f, byte(stream>>16), byte(stream>>8), byte(stream))
}

// AppendSettings appends a SETTINGS frame with settings in order.
func AppendSettings(dst []byte, settings []Setting) []byte {
	dst = AppendFrameHeader(dst, 6*len(settings), FrameSettings, 0, 0)
	for _, s := range settings {
		dst = binary.BigEndian.AppendUint16(dst, uint16(s.ID))
		dst = binary.BigEndian.AppendUint32(dst, s.Value)
	}
	return dst
}

// AppendSettingsAck appends a SETTINGS acknowledgement.
func AppendSettingsAck(dst []byte) []byte {
	return AppendFrameHeader(dst, 0, FrameSettings, FlagAck, 0)
}

// AppendWindowUpdate appends a WINDOW_UPDATE frame.
func AppendWindowUpdate(dst []byte, stream, increment uint32) []byte {
	dst = AppendFrameHeader(dst, 4, FrameWindowUpdate, 0, stream)
	return binary.BigEndian.AppendUint32(dst, increment&(1<<31-1))
}

// AppendPing appends a PING frame.
func AppendPing(dst []byte, ack bool, data [8]byte) []byte {
	var flags uint8
	if ack {
		flags = FlagAck
	}
	return append(AppendFrameHeader(dst, 8, FramePing, flags, 0), data[:]...)
}

// AppendGoAway appends a GOAWAY frame.
func AppendGoAway(dst []byte, lastStream uint32, code ErrCode, debug []byte) []byte {
	dst = AppendFrameHeader(dst, 8+len(debug), FrameGoAway, 0, 0)
	dst = binary.BigEndian.AppendUint32(dst, lastStream&(1<<31-1))
	dst = binary.BigEndian.AppendUint32(dst, uint32(code))
	return append(dst, debug...)
}

// AppendRSTStream appends an RST_STREAM frame.
func AppendRSTStream(dst []byte, stream uint32, code ErrCode) []byte {
	return binary.BigEndian.AppendUint32(AppendFrameHeader(dst, 4, FrameRSTStream, 0, stream), uint32(code))
}

// appendPadded appends a DATA or HEADERS frame of payload with pad bytes of padding (0 for none; pad ≤ 255 means
// pad−1 padding bytes after a length byte, so pad = 1 is the one-byte form).
func appendPadded(dst []byte, t FrameType, flags uint8, stream uint32, payload []byte, pad int) []byte {
	if pad <= 0 {
		return append(AppendFrameHeader(dst, len(payload), t, flags, stream), payload...)
	}
	dst = AppendFrameHeader(dst, len(payload)+pad, t, flags|FlagPadded, stream)
	dst = append(dst, byte(pad-1))
	dst = append(dst, payload...)
	for range pad - 1 {
		dst = append(dst, 0)
	}
	return dst
}

// maxPendingControl bounds the control frames queued behind a blocked writer.
const maxPendingControl = 64 << 10

// MaxPad is the most bytes padding can add to one frame (the length byte and 255 bytes).
const MaxPad = 256

// AppendData appends one DATA frame; pad (0 or 1..MaxPad) bytes of padding count against flow control.
func AppendData(dst []byte, stream uint32, data []byte, end bool, pad int) []byte {
	var flags uint8
	if end {
		flags = FlagEndStream
	}
	return appendPadded(dst, FrameData, flags, stream, data, pad)
}

// AppendHeaders appends a header block as HEADERS plus CONTINUATION frames of at most maxFrame bytes each; pad pads
// the HEADERS frame.
func AppendHeaders(dst []byte, stream uint32, block []byte, end bool, pad int, maxFrame int) []byte {
	var flags uint8
	if end {
		flags = FlagEndStream
	}
	first := min(len(block), maxFrame-max(pad, 0))
	if first == len(block) {
		flags |= FlagEndHeaders
	}
	dst = appendPadded(dst, FrameHeaders, flags, stream, block[:first], pad)
	for rest := block[first:]; len(rest) > 0; {
		n := min(len(rest), maxFrame)
		var f uint8
		if n == len(rest) {
			f = FlagEndHeaders
		}
		dst = append(AppendFrameHeader(dst, n, FrameContinuation, f, stream), rest[:n]...)
		rest = rest[n:]
	}
	return dst
}
