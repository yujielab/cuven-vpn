// Package enrollclient registers a device with a multi-device code at the
// relay (§5.6): an authenticated hello and an enroll request on each
// connection, over HTTP/3 or, as a fallback, over HTTP/2 on TCP with a
// Chrome-like TLS handshake. The app reaches it through package
// mobileenroll; the relay binary does not import it.
package enrollclient

import (
	"context"
	"net/netip"

	"github.com/yujielab/cuven-vpn/core/cuvenenroll"
)

// Transport selects the connections Enroll tries.
type Transport int

const (
	TransportAuto Transport = iota // QUIC, then TCP (§5.1)
	TransportQUIC
	TransportTCP
)

// Params are the inputs of one registration. They hold no private key: the
// device key stays with the app, which derives ProofKey and SealKey itself.
type Params struct {
	Host            netip.Addr
	Port            uint16
	ServerName      string // "" when only Pin authenticates
	Pin             []byte // SHA-256 of the leaf DER, or nil; ServerName or Pin is required
	CodeRelayKey    []byte // 32
	DevicePublicKey []byte // 32, canonical
	ProofKey        []byte // 32
	SealKey         []byte // 32
	Model           string // "" or one of cuvenenroll.Models
	Transport       Transport
}

// Result is a completed registration.
type Result struct {
	New          bool
	Registration cuvenenroll.Registration
}

// Enroll runs §5.6. Every error is a *cuvenenroll.Error.
func Enroll(ctx context.Context, p Params) (Result, error) {
	return Result{}, &cuvenenroll.Error{Code: cuvenenroll.ErrProtocol}
}
