//go:build advlab

package fingerprint

import (
	"fmt"
	"slices"

	"github.com/yujielab/cuven-vpn/core/chrometls/persona"
)

// CompileQUIC is the QUIC half of the persona compiler (cuven-fpc, DESIGN14 P1): it sets the persona's measured
// first-flight fields from captured first flights, and lists every deterministic field where the persona and the
// captures differ. It changes only fields a capture measures (Initial packet size and DCID length, the chaos plan's
// ranges, the GREASE transport parameter's length) and never weakens a bound: the result is validated again, and a
// value the grammar refuses (an empty client SCID, until WP-HOP) stays as it was and is listed.
func CompileQUIC(p *persona.Spec, flights []*Flight) (*persona.Spec, []string, error) {
	// Each step below changes one field of a valid persona, so a refusal
	// names the field that caused it.
	if err := p.Validate(); err != nil {
		return nil, nil, err
	}
	if len(flights) == 0 {
		return nil, nil, errFlight
	}
	out := p.Clone()
	var notes []string
	noted := map[string]bool{}
	note := func(format string, args ...any) {
		if n := fmt.Sprintf(format, args...); !noted[n] {
			noted[n] = true
			notes = append(notes, n)
		}
	}

	// Packetization.
	sizes, dcids, scids, firstPNs := map[int]int{}, map[int]int{}, map[int]int{}, map[int]int{}
	var packets, pieces, pings, paddings, padLen, greaseLen []int
	for _, f := range flights {
		for _, n := range f.Datagrams {
			sizes[n]++
		}
		dcids[len(f.Packets[0].DCID)]++
		scids[len(f.Packets[0].SCID)]++
		firstPNs[int(f.Packets[0].Number)]++
		packets = append(packets, len(f.Packets))
		for _, frames := range f.Frames {
			var crypto, ping int
			var runs []int
			for _, fr := range frames {
				switch fr.Kind {
				case FrameCrypto:
					crypto++
				case FramePing:
					ping++
				case FramePadding:
					runs = append(runs, int(fr.Length))
				}
			}
			pieces, pings = append(pieces, crypto), append(pings, ping)
			// The longest run is the packet's fill; the others are PADDING runs.
			if len(runs) > 0 {
				slices.Sort(runs)
				runs = runs[:len(runs)-1]
			}
			paddings = append(paddings, len(runs))
			padLen = append(padLen, runs...)
		}
		for _, tp := range f.Params {
			if IsGreaseParam(tp.ID) {
				greaseLen = append(greaseLen, len(tp.Value))
			}
		}
	}
	if size, ok := only(sizes); ok {
		out.Initial.PacketSize = size
	} else {
		note("Initial datagram sizes vary (%v): packetSize kept at %d", sizes, out.Initial.PacketSize)
	}
	if n, ok := only(dcids); ok {
		out.Initial.DCIDLength = n
	} else {
		note("first DCID lengths vary (%v): dcidLength kept at %d", dcids, out.Initial.DCIDLength)
	}
	if n, ok := only(firstPNs); ok {
		out.Initial.FirstPacketNumber = n
	} else {
		note("first packet numbers vary (%v): firstPacketNumber kept at %d", firstPNs, out.Initial.FirstPacketNumber)
	}
	if n, ok := only(scids); !ok || n != out.Initial.SCIDLength {
		note("client SCID lengths %v, persona %d (residual: an empty SCID waits for WP-HOP)", scids, out.Initial.SCIDLength)
	}
	if out.Initial.Chaos != nil {
		c := out.Initial.Chaos
		set := func(name string, field *persona.Range, v []int) {
			if len(v) == 0 {
				return
			}
			old := *field
			*field = span(v)
			if out.Validate() != nil {
				note("chaos %s: measured %v is outside the grammar's bounds; kept %v", name, span(v), old)
				*field = old
			}
		}
		set("packets", &c.Packets, packets)
		set("pieces", &c.Pieces, pieces)
		set("pings", &c.Pings, pings)
		set("paddings", &c.Paddings, paddings)
		set("paddingLength", &c.PaddingLength, padLen)
	}
	if len(greaseLen) > 0 {
		old := out.Transport.GreaseLength
		out.Transport.GreaseLength = span(greaseLen)
		if out.Validate() != nil {
			note("GREASE transport parameter lengths %v are outside the grammar's bounds; kept %v", span(greaseLen), old)
			out.Transport.GreaseLength = old
		}
	}

	// Deterministic fields: the QUIC ClientHello and the transport parameters.
	// Every captured connection is compared (a note is listed once).
	ours := map[uint16]persona.Extension{}
	for _, e := range out.QUIC.Extensions {
		if t, ok := e.TLSType(); ok {
			ours[t] = e
		}
	}
	ids := map[uint64]TransportParameter{}
	for _, fl := range flights {
		h := fl.Hello
		if a, b := nonGrease(out.QUIC.CipherSuites), nonGrease(h.CipherSuites); !slices.Equal(a, b) {
			note("QUIC cipher suites: persona %#04x, captured %#04x", a, b)
		}
		captured := map[uint16]Extension{}
		for _, e := range h.Extensions {
			if !IsGrease(e.Type) {
				captured[e.Type] = e
			}
		}
		for t := range captured {
			if _, ok := ours[t]; !ok {
				note("QUIC hello: captured extension %#04x is not in the persona", t)
			}
		}
		for t, e := range ours {
			c, ok := captured[t]
			if !ok {
				note("QUIC hello: persona extension %s (%#04x) was not captured", e.Type, t)
				continue
			}
			switch e.Type {
			case persona.ExtSupportedGroups, persona.ExtSignatureAlgs:
				l, _ := u16List(c.Data)
				want := e.Groups
				if e.Type == persona.ExtSignatureAlgs {
					want = e.Algorithms
				}
				if !slices.Equal(nonGrease(want), nonGrease(l)) {
					note("QUIC hello %s: persona %#04x, captured %#04x", e.Type, nonGrease(want), nonGrease(l))
				}
			case persona.ExtKeyShare:
				g, _ := keyShareGroups(c.Data)
				if !slices.Equal(nonGrease(e.Groups), nonGrease(g)) {
					note("QUIC hello key_share: persona %#04x, captured %#04x", nonGrease(e.Groups), nonGrease(g))
				}
			}
		}
		clear(ids)
		for _, tp := range fl.Params {
			if !IsGreaseParam(tp.ID) {
				ids[tp.ID] = tp
			}
		}
		for id := range ids {
			if !slices.Contains(out.Transport.Order, id) && !slices.Contains(out.Transport.Omit, id) {
				note("transport parameter %#x captured but not in the persona's order", id)
			}
		}
		for _, id := range out.Transport.Order {
			if id == persona.GreaseID {
				continue
			}
			if _, ok := ids[id]; !ok {
				note("transport parameter %#x in the persona's order was not captured", id)
			}
		}
		w := out.Transport.Windows
		for id, want := range map[uint64]uint64{
			0x04: w.InitialMaxData, 0x05: w.InitialMaxStreamData, 0x06: w.InitialMaxStreamData, 0x07: w.InitialMaxStreamData,
			0x08: w.InitialMaxStreamsBidi, 0x09: w.InitialMaxStreamsUni, 0x03: w.MaxUDPPayloadSize, 0x20: w.MaxDatagramFrameSize,
		} {
			tp, ok := ids[id]
			if !ok {
				continue
			}
			if v, rest, ok := varint(tp.Value); ok && len(rest) == 0 && v != want {
				note("transport parameter %#x: persona %d, captured %d", id, want, v)
			}
		}
	}
	if err := out.Validate(); err != nil {
		return nil, notes, err
	}
	slices.Sort(notes)
	return out, notes, nil
}

func only(m map[int]int) (int, bool) {
	if len(m) != 1 {
		return 0, false
	}
	for k := range m {
		return k, true
	}
	return 0, false
}

func span(v []int) persona.Range {
	return persona.Range{slices.Min(v), slices.Max(v)}
}

func nonGrease(l []uint16) []uint16 {
	return slices.DeleteFunc(slices.Clone(l), IsGrease)
}
