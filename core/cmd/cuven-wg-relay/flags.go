package main

import (
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// The relay flag registry of WP-NEG (ROADMAP16 §1.3, DESIGN15 §7). Every work package that adds relay behaviour
// behind a negotiation position keeps its flags in its own file, flags_<wp>.go, and registers them once from that
// file's init with registerRelayExtension. main.go never names them: parseFlags defines every registered flag and
// run applies them to the relay's cuventransport.Negotiation. A registered flag is a serving flag (flagModes).

// relayExtension is one work package's relay flags.
type relayExtension struct {
	// name identifies the work package, such as "hop" or "pq"; unique.
	name string
	// bits are the positions the extension may add to the relay's offer. Apply may add no other; two
	// extensions never share a position.
	bits []cuventransport.NegBit
	// register defines the extension's flags on fs and returns apply, which run calls once with the parsed
	// values: https is true when the relay serves the HTTPS carriers (-https3). Apply adds its positions to
	// n.Offer when its flags enable them, and may chain n.Extras for its RelayXHeader items. It returns an
	// error for invalid values or for flags that need -https3 without it.
	register func(fs *flag.FlagSet) (apply func(n *cuventransport.Negotiation, https bool) error)
}

var relayExtensions []relayExtension

// registerRelayExtension adds e to the registry. It panics on an empty or repeated name, a position outside
// 1..MaxNegBit or one already registered, so a conflict fails every test of this package.
func registerRelayExtension(e relayExtension) {
	if e.name == "" || e.register == nil {
		panic("cuven-wg-relay: relay extension without name or register")
	}
	for _, other := range relayExtensions {
		if other.name == e.name {
			panic("cuven-wg-relay: relay extension " + e.name + " registered twice")
		}
		for _, b := range e.bits {
			if slices.Contains(other.bits, b) {
				panic(fmt.Sprintf("cuven-wg-relay: position %d of %s already belongs to %s", b, e.name, other.name))
			}
		}
	}
	for _, b := range e.bits {
		if b == 0 || b > cuventransport.MaxNegBit || b.String() == "" {
			panic(fmt.Sprintf("cuven-wg-relay: %s registers unassigned position %d", e.name, b))
		}
	}
	relayExtensions = append(relayExtensions, e)
	slices.SortFunc(relayExtensions, func(a, b relayExtension) int { return strings.Compare(a.name, b.name) })
}

// relayExtensionSet holds the registered extensions' apply functions for one parse of the flags.
type relayExtensionSet []boundExtension

type boundExtension struct {
	ext   relayExtension
	apply func(n *cuventransport.Negotiation, https bool) error
}

// registerExtensionFlags defines every registered extension's flags on fs.
func registerExtensionFlags(fs *flag.FlagSet) relayExtensionSet {
	set := make(relayExtensionSet, 0, len(relayExtensions))
	for _, e := range relayExtensions {
		set = append(set, boundExtension{ext: e, apply: e.register(fs)})
	}
	return set
}

// apply builds the relay's negotiation from the parsed flags. https is false for a raw UDP relay, which can
// negotiate nothing: an extension that offers a position there is an error.
func (s relayExtensionSet) apply(https bool) (cuventransport.Negotiation, error) {
	var n cuventransport.Negotiation
	for _, b := range s {
		before := n.Offer
		if b.apply != nil {
			if err := b.apply(&n, https); err != nil {
				return cuventransport.Negotiation{}, err
			}
		}
		added := n.Offer &^ before
		allowed := cuventransport.NegSetOf(b.ext.bits...)
		if added&^allowed != 0 || n.Offer&before != before {
			return cuventransport.Negotiation{}, fmt.Errorf("relay extension %s changed positions %s it does not own",
				b.ext.name, ((added &^ allowed) | (before &^ n.Offer)).String())
		}
	}
	if !https && !n.IsZero() {
		return cuventransport.Negotiation{}, errors.New("negotiated relay features require -https3")
	}
	return n, nil
}
