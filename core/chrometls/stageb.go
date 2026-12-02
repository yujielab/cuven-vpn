package chrometls

import (
	"crypto/rand"
	"encoding/binary"
	"errors"

	"github.com/yujielab/cuven-vpn/core/chrometls/persona"
	"github.com/yujielab/cuven-vpn/core/third_party/cuventls"
)

// DESIGN14 P1 stage B: the persona's hello on Cuven's own TLS stack
// (core/third_party/cuventls). Experimental: no carrier uses it yet.

var errStageB = errors.New("chrometls: persona does not compile for cuventls")

// codepoints of the persona's extension types; GREASE and the bodies of the
// extensions crypto/tls does not produce are filled per handshake.
var codepoints = map[string]uint16{
	persona.ExtServerName: 0, persona.ExtExtendedMaster: 23, persona.ExtRenegotiation: 0xff01,
	persona.ExtSupportedGroups: 10, persona.ExtPointFormats: 11, persona.ExtSessionTicket: 35,
	persona.ExtALPN: 16, persona.ExtStatusRequest: 5, persona.ExtSignatureAlgs: 13, persona.ExtSCT: 18,
	persona.ExtKeyShare: 51, persona.ExtPSKModes: 45, persona.ExtSupportedVers: 43, persona.ExtCompressCert: 27,
	persona.ExtECHGrease: 0xfe0d, persona.ExtQUICParams: 57, persona.ExtPadding: 21, persona.ExtPreSharedKey: 41,
}

// greaseValues draws the GREASE values of one hello the way BoringSSL does:
// one per slot, the two GREASE extensions always different.
type greaseValues struct{ suite, ext1, ext2, group, version uint16 }

func drawGREASE(random func([]byte)) greaseValues {
	var b [5]byte
	random(b[:])
	v := func(i int) uint16 { x := uint16(b[i]&0xf0) | 0x0a; return x<<8 | x }
	g := greaseValues{suite: v(0), ext1: v(1), ext2: v(2), group: v(3), version: v(4)}
	if g.ext2 == g.ext1 {
		g.ext2 ^= 0x1010
	}
	return g
}

// TemplateFor returns cuventls's Config.HelloTemplate for a persona hello:
// each call draws GREASE values, the extension order (shuffle "chrome") and
// the GREASE-ECH payload. The persona must be valid.
func TemplateFor(h *persona.Hello, random func([]byte)) func() (*cuventls.HelloTemplate, error) {
	return func() (*cuventls.HelloTemplate, error) {
		g := drawGREASE(random)
		t := &cuventls.HelloTemplate{}
		for _, s := range h.CipherSuites {
			if s == persona.Grease {
				s = g.suite
			}
			t.CipherSuites = append(t.CipherSuites, s)
		}
		greaseSeen := 0
		for _, e := range h.Extensions {
			var x cuventls.TemplateExtension
			switch e.Type {
			case persona.ExtGrease:
				x.Type = g.ext1
				x.Data = []byte{}
				if greaseSeen > 0 {
					x.Type, x.Data = g.ext2, []byte{0}
				}
				greaseSeen++
			case persona.ExtSupportedGroups, persona.ExtKeyShare:
				x.Type = codepoints[e.Type]
				for _, v := range e.Groups {
					if v == persona.Grease {
						v = g.group
					}
					x.Groups = append(x.Groups, cuventls.CurveID(v))
				}
			case persona.ExtSignatureAlgs:
				x.Type = codepoints[e.Type]
				for _, v := range e.Algorithms {
					x.SignatureSchemes = append(x.SignatureSchemes, cuventls.SignatureScheme(v))
				}
			case persona.ExtSupportedVers:
				x.Type = codepoints[e.Type]
				for _, v := range e.Versions {
					if v == persona.Grease {
						v = g.version
					}
					x.Versions = append(x.Versions, v)
				}
			case persona.ExtCompressCert:
				x.Type = 27
				x.Data = []byte{byte(2 * len(e.Algorithms))}
				for _, a := range e.Algorithms {
					x.Data = binary.BigEndian.AppendUint16(x.Data, a)
				}
			case persona.ExtAppSettings:
				x.Type = e.Codepoint
				var list []byte
				for _, p := range e.Protocols {
					list = append(append(list, byte(len(p))), p...)
				}
				x.Data = binary.BigEndian.AppendUint16(nil, uint16(len(list)))
				x.Data = append(x.Data, list...)
			case persona.ExtECHGrease:
				x.Type = 0xfe0d
				x.Data = greaseECH(e.Lengths, random)
			case persona.ExtSessionTicket:
				// Chrome always offers an empty session ticket.
				x.Type, x.Data = 35, []byte{}
			case persona.ExtPSKModes:
				// psk_dhe_ke only (the grammar's bound), sent always.
				x.Type, x.Data = 45, []byte{1, 1}
			default:
				cp, ok := codepoints[e.Type]
				if !ok {
					return nil, errStageB
				}
				x.Type = cp
			}
			t.Extensions = append(t.Extensions, x)
		}
		if h.Shuffle == persona.ShuffleChrome {
			shuffleChrome(t.Extensions, random)
		}
		return t, nil
	}
}

// greaseECH is a GREASE encrypted_client_hello body (draft-ietf-tls-esni):
// outer type, HKDF-SHA256 / AES-128-GCM, a random config id, a random 32-byte
// X25519 enc and a random payload of one of the lengths.
func greaseECH(lengths []uint16, random func([]byte)) []byte {
	var pick [2]byte
	random(pick[:])
	n := int(lengths[int(binary.BigEndian.Uint16(pick[:]))%len(lengths)])
	b := []byte{0, 0x00, 0x01, 0x00, 0x01}
	id := make([]byte, 1)
	random(id)
	b = append(b, id...)
	enc := make([]byte, 32)
	random(enc)
	b = binary.BigEndian.AppendUint16(b, 32)
	b = append(b, enc...)
	payload := make([]byte, n)
	random(payload)
	b = binary.BigEndian.AppendUint16(b, uint16(n))
	return append(b, payload...)
}

// shuffleChrome permutes every extension except GREASE, padding and
// pre_shared_key uniformly, as Chrome does since version 106.
func shuffleChrome(exts []cuventls.TemplateExtension, random func([]byte)) {
	var movable []int
	for i, e := range exts {
		if !cuventls.IsGREASE(e.Type) && e.Type != 21 && e.Type != 41 {
			movable = append(movable, i)
		}
	}
	for k := len(movable) - 1; k > 0; k-- {
		var b [4]byte
		random(b[:])
		j := int(binary.BigEndian.Uint32(b[:]) % uint32(k+1))
		exts[movable[k]], exts[movable[j]] = exts[movable[j]], exts[movable[k]]
	}
}

func cryptoRandom(b []byte) { _, _ = rand.Read(b) }
