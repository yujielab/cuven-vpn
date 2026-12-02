package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"io"
	"log"
	"net/netip"
	"os"
	"strings"

	"github.com/yujielab/cuven-vpn/core/carrierdial"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// WP-CHAIN's relay flags (DESIGN15 I13, 实验性; the owner has no second relay yet, so this is built and tested in
// process only). With -chain-to, this relay (A) carries every session to the next relay (B) over its own pinned
// carrier instead of its loopback WireGuard: A then needs no WireGuard key, and B's WireGuard serves the devices.
// It grants ch and announces hops=2. Not built yet: routing enrollment and I12b requests from A to B, and the
// same-provider check of D-29 (a bundled prefix-to-AS snapshot): enroll devices on B, and choose B at another
// provider yourself.
func init() {
	registerRelayExtension(relayExtension{
		name: "chain",
		bits: []cuventransport.NegBit{cuventransport.NegCH},
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			to := fs.String("chain-to", "", "with -https3, experimental chain mode: carry every session to the next "+
				"relay at this IP:port instead of the local WireGuard")
			pin := fs.String("chain-pin", "", "with -chain-to, the SHA-256 pin (hex) of the next relay's certificate")
			keyFile := fs.String("chain-key-file", "", "with -chain-to, a file with this relay's own relay key at the next relay")
			return func(n *cuventransport.Negotiation, https bool) error {
				if *to == "" {
					if *pin != "" || *keyFile != "" {
						return errors.New("-chain-pin and -chain-key-file require -chain-to")
					}
					return nil
				}
				if !https {
					return errors.New("-chain-to requires -https3")
				}
				target, err := chainTarget(*to, *pin, *keyFile)
				if err != nil {
					return err
				}
				n.Upstream = func(ctx context.Context) (io.ReadWriteCloser, error) { return carrierdial.Dial(ctx, target) }
				n.Offer = n.Offer.With(cuventransport.NegCH)
				previous := n.Extras
				n.Extras = func(granted cuventransport.NegSet) cuventransport.RelayExtras {
					var e cuventransport.RelayExtras
					if previous != nil {
						e = previous(granted)
					}
					e.Hops = 2
					return e
				}
				log.Printf("warning: chain mode is experimental; this relay carries every session to %s and does not "+
					"check that it is at another provider", target.Addr)
				return nil
			}
		},
	})
}

func chainTarget(to, pinHex, keyFile string) (carrierdial.Target, error) {
	addr, err := netip.ParseAddrPort(to)
	if err != nil || addr.Port() == 0 {
		return carrierdial.Target{}, errors.New("-chain-to must be an IP address and port")
	}
	pin, err := hex.DecodeString(pinHex)
	if err != nil || len(pin) != 32 {
		return carrierdial.Target{}, errors.New("-chain-pin must be 64 hex digits")
	}
	data, err := os.ReadFile(keyFile)
	if err != nil {
		return carrierdial.Target{}, errors.New("-chain-key-file cannot be read")
	}
	defer clear(data)
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(key) != cuventransport.KeySize {
		return carrierdial.Target{}, errors.New("-chain-key-file must hold one standard base64 relay key")
	}
	return carrierdial.Target{Addr: netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()), Pin: pin, RelayKey: key}, nil
}
