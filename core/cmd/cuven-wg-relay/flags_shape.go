package main

import (
	"errors"
	"flag"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/shaping/channel"
)

// shapeOptions are the relay flags of DESIGN12-U6, the downstream size
// channel: -shape (off by default, needs -https3) offers NEG bit shp, and
// -shape-max-mbps caps the per-session wire rate above which a granted
// session gets default padding. They are registered with the relay flag
// registry (flags.go); apply installs the shaper and adds shp to the offer.
func init() {
	registerRelayExtension(relayExtension{
		name: "shape",
		bits: []cuventransport.NegBit{cuventransport.NegShp},
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			var o shapeOptions
			o.register(fs)
			return func(n *cuventransport.Negotiation, https bool) error {
				if o.enabled && !https {
					return errors.New("-shape requires -https3")
				}
				if err := o.install(); err != nil {
					return err
				}
				if o.enabled {
					n.Offer = n.Offer.With(cuventransport.NegShp)
				}
				return nil
			}
		},
	})
}

type shapeOptions struct {
	enabled bool
	maxMbps int
}

func (o *shapeOptions) register(flags *flag.FlagSet) {
	flags.BoolVar(&o.enabled, "shape", false, "with -https3, experimental: shape downstream envelope sizes with the provable channel for clients that negotiate shp")
	flags.IntVar(&o.maxMbps, "shape-max-mbps", 200, "per-session downstream rate above which shaping pauses (0: no cap)")
}

// install compiles the built-in downstream tables and installs them; with
// -shape off it removes any shaper, so the relay grants nothing.
func (o *shapeOptions) install() error {
	if !o.enabled {
		cuventransport.SetRelayShaper(nil, 0)
		return nil
	}
	if o.maxMbps < 0 || o.maxMbps > 100_000 {
		return errors.New("-shape-max-mbps must be between 0 and 100000")
	}
	f, _, err := channel.BuiltinDown()
	if err != nil {
		return err
	}
	t, err := channel.Compile(f)
	if err != nil {
		return err
	}
	cuventransport.SetRelayShaper(relayTables{t}, o.maxMbps)
	return nil
}

// relayTables adapts the shared tables to cuventransport.RelayShaper: each
// granted session gets its own budget (about 64 bytes) over them.
type relayTables struct{ t *channel.Tables }

// The floor map is on downstream too: never below the bucket floor, never
// unpadded with room, and the guarantee holds as upstream.
func (r relayTables) NewSession() cuventransport.SizePolicy {
	p := r.t.NewSession()
	p.SetFloor(true)
	return p
}
