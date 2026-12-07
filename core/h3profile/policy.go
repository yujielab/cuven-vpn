// Package h3profile is a size policy shaped after plain HTTP/3 browsing (the classifier-driven profile of the
// Solomon passive-classification push; tlab's classcell is its design tool). The default bucket policy leaves two
// tells a classifier keys on (privacy/classcell, 2026-12-07): full-size datagrams 50–90 B short of what an HTTP/3
// server sends (1354–1390 B against 1441 B), and every small envelope (the inner TCP's acknowledgements) inflated
// to a 128–256 B bucket where HTTP/3 acknowledgements are tens of bytes. The policy pads an envelope that is already
// most of a datagram to the datagram's full size, sends small envelopes at their minimum, and leaves the rest to the
// default buckets, so exact payload lengths stay hidden in the middle range.
package h3profile

import "github.com/yujielab/cuven-vpn/core/cuventransport"

// Thresholds of the profile, in wire bytes.
const (
	// FullFrom: an envelope at least this long is padded to the largest size the datagram allows (the full-size
	// class of an HTTP/3 server's data packets).
	FullFrom = 1100
	// SmallUpTo: an envelope at most this long is sent at its minimum (acknowledgement-sized, as HTTP/3's own).
	SmallUpTo = 160
)

// Policy is the profile; its zero value is ready.
type Policy struct{}

// TargetSize implements cuventransport.SizePolicy.
func (Policy) TargetSize(dir cuventransport.Direction, kind cuventransport.Kind, minWire, maxWire int) int {
	switch {
	case maxWire <= minWire:
		return minWire
	case minWire >= FullFrom:
		return maxWire
	case minWire <= SmallUpTo:
		return minWire
	}
	return cuventransport.DefaultSizePolicy().TargetSize(dir, kind, minWire, maxWire)
}

// Shaper gives each relay session the profile for its downstream envelopes (cuventransport.SetRelayShaper; the
// client asks with wg.Config.DownstreamShaping).
type Shaper struct{}

// NewSession implements cuventransport.RelayShaper.
func (Shaper) NewSession() cuventransport.SizePolicy { return Policy{} }
