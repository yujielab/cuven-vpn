package cover

import (
	"encoding/binary"
	"time"
)

// Cover envelope body (SPEC4 §3.3). Senders send 1 or 9 bytes; receivers read
// at most RequestBodySize bytes and ignore the rest.
const (
	// FlagRequest marks a body that carries a downstream cover request. Only
	// the client sets it.
	FlagRequest byte = 1
	// FlagMachineFragment marks a body that carries a fragment of a cover-machine definition (a seq/total header,
	// at most 4 KiB reassembled; WP-CMR, core/REGISTRY.md). Reserved: no sender sets it yet, and receivers read
	// only FlagRequest, as they always have, so an old relay never answers a fragment.
	FlagMachineFragment byte = 2
	// PlainBodySize is the length of a body without a request.
	PlainBodySize = 1
	// RequestBodySize is the length of a body with a request.
	RequestBodySize = 9

	MinRequestCount  = 1
	MaxRequestCount  = 2000
	MinRequestWindow = 50 * time.Millisecond
	MaxRequestWindow = 20 * time.Second
	MaxRequestDelay  = 10 * time.Second
)

// Mix selects the size classes of requested downstream cover.
type Mix uint8

const (
	// MixLarge is mostly large envelopes (85 % large, 15 % real-sized).
	MixLarge Mix = 0
	// MixMixed is half large, half small.
	MixMixed Mix = 1
	// MixSmall is mostly small envelopes (80 % small, 20 % real-sized).
	MixSmall Mix = 2
)

// Request asks the relay for a downstream FRONT episode: Count envelopes at
// Rayleigh offsets of scale Window, starting Delay after the request arrives.
type Request struct {
	Count  int
	Window time.Duration
	Delay  time.Duration
	Mix    Mix
}

// PlainBody returns the body of a cover envelope without a request.
func PlainBody() []byte { return []byte{0} }

// Body encodes r as a 9-byte body, after clamping every field into the range
// the wire format allows.
func (r Request) Body() []byte {
	body := make([]byte, RequestBodySize)
	body[0] = FlagRequest
	binary.BigEndian.PutUint16(body[1:3], uint16(min(max(r.Count, MinRequestCount), MaxRequestCount)))
	window := min(max(r.Window, MinRequestWindow), MaxRequestWindow)
	binary.BigEndian.PutUint16(body[3:5], uint16(window/time.Millisecond))
	delay := min(max(r.Delay, 0), MaxRequestDelay)
	binary.BigEndian.PutUint16(body[5:7], uint16(delay/time.Millisecond))
	body[7] = byte(min(r.Mix, MixSmall))
	return body
}

// ParseRequest decodes the request in a cover body. It reports false when the
// body carries no request or any field is out of range; such a request is
// ignored as a whole.
func ParseRequest(body []byte) (Request, bool) {
	if len(body) < RequestBodySize || body[0]&FlagRequest == 0 {
		return Request{}, false
	}
	count := int(binary.BigEndian.Uint16(body[1:3]))
	window := time.Duration(binary.BigEndian.Uint16(body[3:5])) * time.Millisecond
	delay := time.Duration(binary.BigEndian.Uint16(body[5:7])) * time.Millisecond
	mix := Mix(body[7])
	if count < MinRequestCount || count > MaxRequestCount ||
		window < MinRequestWindow || window > MaxRequestWindow ||
		delay > MaxRequestDelay || mix > MixSmall {
		return Request{}, false
	}
	return Request{Count: count, Window: window, Delay: delay, Mix: mix}, true
}
