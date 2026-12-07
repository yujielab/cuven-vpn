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
// ranges, the first packet number's length, the GREASE transport parameter's length) and never weakens a bound: the
// result is validated again, and a value the grammar refuses stays as it was and is listed. The client SCID is only
// listed: an empty one needs a socket per connection (chrometls QUICOptions.OwnSocket, as Rome's client dials).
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
	out.Grammar = persona.GrammarVersion // the compiler writes the newest grammar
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
	firstPNLens, laterPNLens, firstShares := map[int]int{}, map[int]int{}, map[int]int{}
	var packets, pieces, pings, paddings, padLen, greaseLen, heads, splits []int
	chromiumLayout := true // every flight: two packets, the first with the head and the tail, the second the middle
	for _, f := range flights {
		if head, ok := headTailLayout(f); ok {
			heads = append(heads, head)
			firstShares[firstPacketCrypto(f)-len(f.Raw)/2]++
		} else {
			chromiumLayout = false
		}
		for _, n := range f.Datagrams {
			sizes[n]++
		}
		dcids[len(f.Packets[0].DCID)]++
		scids[len(f.Packets[0].SCID)]++
		firstPNs[int(f.Packets[0].Number)]++
		for i, pk := range f.Packets {
			if i == 0 {
				firstPNLens[pk.NumberLen]++
			} else {
				laterPNLens[pk.NumberLen]++
			}
		}
		packets = append(packets, len(f.Packets))
		for i, frames := range f.Frames {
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
			// Chromium's layout starts a packet with its ranges (two in the first, one in the second); the rest of
			// its pieces are cuts.
			if len(f.Frames) == 2 {
				splits = append(splits, crypto-2+i)
			}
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
	if n, ok := only(firstPNLens); ok {
		out.Initial.FirstPacketNumberLength = n
		if n == 2 {
			out.Initial.FirstPacketNumberLength = 0 // quic-go's own
		}
	} else {
		note("first packet number lengths vary (%v): firstPacketNumberLength kept at %d", firstPNLens, out.Initial.FirstPacketNumberLength)
	}
	if n, ok := only(laterPNLens); len(laterPNLens) > 0 && (!ok || n != 2) {
		note("later Initial packet number lengths %v; quic-go sends 2", laterPNLens)
	}
	if n, ok := only(scids); !ok || n != out.Initial.SCIDLength {
		note("client SCID lengths %v, persona %d (residual: an empty SCID needs a socket per connection, chrometls OwnSocket)", scids, out.Initial.SCIDLength)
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
		if chromiumLayout {
			set("head", &c.Head, heads)
			set("splits", &c.Splits, splits)
			// chrometls puts ⌊n/2⌋ − 2 of the hello's n bytes in the first packet, as every Chromium 158 capture does.
			if n, ok := only(firstShares); !ok || n != -2 {
				note("chaos head: the first packet carries ⌊n/2⌋ %+v bytes of the hello; chrometls sends ⌊n/2⌋ − 2", firstShares)
			}
		} else if c.Head != (persona.Range{}) {
			note("chaos head: not every flight has the first packet's head and tail and the second's middle; kept %v", c.Head)
		}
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

// firstPacketCrypto is the number of CRYPTO bytes in a flight's first Initial packet.
func firstPacketCrypto(f *Flight) int {
	n := 0
	if len(f.Frames) > 0 {
		for _, fr := range f.Frames[0] {
			if fr.Kind == FrameCrypto {
				n += int(fr.Length)
			}
		}
	}
	return n
}

// headTailLayout reports whether a flight is laid out as Chromium's are: two Initial packets, the first carrying the
// ClientHello's head and tail, the second one middle range. It returns the head's length.
func headTailLayout(f *Flight) (int, bool) {
	if len(f.Frames) != 2 {
		return 0, false
	}
	n := len(f.Raw)
	spans := func(frames []Frame) [][2]int {
		var rs [][2]int
		for _, fr := range frames {
			if fr.Kind == FrameCrypto {
				rs = append(rs, [2]int{int(fr.Offset), int(fr.Offset + fr.Length)})
			}
		}
		slices.SortFunc(rs, func(a, b [2]int) int { return a[0] - b[0] })
		var merged [][2]int
		for _, r := range rs {
			if len(merged) > 0 && merged[len(merged)-1][1] >= r[0] {
				merged[len(merged)-1][1] = max(merged[len(merged)-1][1], r[1])
			} else {
				merged = append(merged, r)
			}
		}
		return merged
	}
	first, second := spans(f.Frames[0]), spans(f.Frames[1])
	if len(first) != 2 || len(second) != 1 || first[0][0] != 0 || first[1][1] != n ||
		second[0][0] != first[0][1] || second[0][1] != first[1][0] {
		return 0, false
	}
	return first[0][1], true
}
