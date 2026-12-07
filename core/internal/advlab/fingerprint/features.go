//go:build advlab

package fingerprint

import (
	"fmt"
	"math"
	"slices"
	"strings"
)

// Features is a sparse, named feature vector. Absent names are 0.
type Features map[string]float64

// TLS extension types the features read.
const (
	extSupportedGroups = 10
	extSigAlgs         = 13
	extALPN            = 16
	extKeyShare        = 51
)

// HelloFeatures describes a ClientHello by what a passive observer can read with certainty: which cipher suites,
// extensions, groups and signature schemes it offers, the extensions' relative order and the message length. GREASE
// values count as one value; the random, session ID and key-share bytes are left out (they are random in every
// stack).
func HelloFeatures(h *Hello, raw []byte) Features {
	f := Features{"hello.len": float64(len(raw)), "hello.sessionid.len": float64(len(h.SessionID))}
	f["suites.n"] = float64(len(h.CipherSuites))
	for i, s := range h.CipherSuites {
		f["suite."+tlsName(s)] = 1
		f["suite.pos."+tlsName(s)] = float64(i) / float64(len(h.CipherSuites))
	}
	f["ext.n"] = float64(len(h.Extensions))
	for i, e := range h.Extensions {
		name := tlsName(e.Type)
		f["ext."+name] = 1
		f["ext.len."+name] = float64(len(e.Data))
		f["ext.pos."+name] = float64(i) / float64(len(h.Extensions))
	}
	lists := map[uint16]string{extSupportedGroups: "group.", extSigAlgs: "sigalg."}
	for t, prefix := range lists {
		e := h.Extension(t)
		if e == nil {
			continue
		}
		if l, ok := u16List(e.Data); ok {
			f[prefix+"n"] = float64(len(l))
			for i, v := range l {
				f[prefix+tlsName(v)] = 1
				f[prefix+"pos."+tlsName(v)] = float64(i) / float64(len(l))
			}
		}
	}
	if e := h.Extension(extKeyShare); e != nil {
		if g, ok := keyShareGroups(e.Data); ok {
			f["keyshare.n"] = float64(len(g))
			for _, v := range g {
				f["keyshare."+tlsName(v)] = 1
			}
		}
	}
	if e := h.Extension(extALPN); e != nil {
		f["alpn.len"] = float64(len(e.Data))
	}
	return f
}

// FlightFeatures adds what the first flight shows beyond the ClientHello: datagram and packet sizes, connection ID
// and token lengths, how the CRYPTO data is cut and ordered, PINGs and PADDING runs, and the transport parameters
// (which IDs, in which order, their lengths and the values of the semantic ones).
func FlightFeatures(fl *Flight) Features {
	f := HelloFeatures(fl.Hello, fl.Raw)
	f["flight.datagrams"] = float64(len(fl.Datagrams))
	for i, n := range fl.Datagrams {
		if i < 3 {
			f[fmt.Sprintf("flight.datagram%d.size", i)] = float64(n)
		}
	}
	f["flight.packets"] = float64(len(fl.Packets))
	for i, p := range fl.Packets {
		if i < 3 {
			f[fmt.Sprintf("pn.len%d", i)] = float64(p.NumberLen) // readable once header protection is off
		}
	}
	// How much of the hello the first packet carries, against half of it (Chromium: ⌊n/2⌋ − 2).
	f["flight.crypto0.minus.half"] = float64(firstPacketCrypto(fl) - len(fl.Raw)/2)
	if len(fl.Packets) > 0 {
		p := fl.Packets[0]
		f["cid.dcid.len"] = float64(len(p.DCID))
		f["cid.scid.len"] = float64(len(p.SCID))
		f["token.len"] = float64(len(p.Token))
		f["pn.first"] = float64(p.Number)
	}
	var crypto, pings, paddings, padBytes, outOfOrder float64
	var last uint64
	first := true
	for _, frames := range fl.Frames {
		for _, fr := range frames {
			switch fr.Kind {
			case FrameCrypto:
				crypto++
				if !first && fr.Offset < last {
					outOfOrder++
				}
				last, first = fr.Offset, false
			case FramePing:
				pings++
			case FramePadding:
				paddings++
				padBytes += float64(fr.Length)
			}
		}
	}
	f["frames.crypto"] = crypto
	f["frames.ping"] = pings
	f["frames.padding.runs"] = paddings
	f["frames.padding.bytes"] = padBytes
	f["frames.crypto.backwards"] = outOfOrder
	f["tp.n"] = float64(len(fl.Params))
	for i, p := range fl.Params {
		name := fmt.Sprintf("%#x", p.ID)
		if IsGreaseParam(p.ID) {
			name = "grease"
			f["tp.grease.idlen"] = float64(varintLen(p.ID))
		}
		f["tp."+name] = 1
		f["tp.len."+name] = float64(len(p.Value))
		f["tp.pos."+name] = float64(i) / float64(len(fl.Params))
		if semanticParam(p.ID) {
			if v, rest, ok := varint(p.Value); ok && len(rest) == 0 {
				f["tp.val."+name] = math.Log1p(float64(v))
			}
		}
	}
	return f
}

// semanticParam lists the integer-valued transport parameters (RFC 9000 §18.2, RFC 9221).
func semanticParam(id uint64) bool {
	return slices.Contains([]uint64{0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0e, 0x20}, id)
}

func varintLen(v uint64) int {
	switch {
	case v < 1<<6:
		return 1
	case v < 1<<14:
		return 2
	case v < 1<<30:
		return 4
	}
	return 8
}

func tlsName(v uint16) string {
	if IsGrease(v) {
		return "grease"
	}
	return fmt.Sprintf("%#04x", v)
}

// Feature groups of DESIGN14 P0's per-group oracle.
var Groups = map[string][]string{
	"hello":     {"hello.", "suite", "ext.", "group.", "sigalg.", "keyshare.", "alpn."},
	"transport": {"tp."},
	"initial":   {"flight.", "frames.", "cid.", "token.", "pn."},
}

// Group keeps the features whose names start with one of prefixes.
func (f Features) Group(prefixes []string) Features {
	out := Features{}
	for k, v := range f {
		for _, p := range prefixes {
			if strings.HasPrefix(k, p) {
				out[k] = v
				break
			}
		}
	}
	return out
}
