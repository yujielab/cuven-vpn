package persona

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestBuiltinIsValid(t *testing.T) {
	s, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if s.Name != "chrome-desktop" {
		t.Fatal(s.Name)
	}
	// A clone is independent.
	s.TCP.Extensions[4].Groups[1] = 29
	again, _ := Builtin()
	if again.TCP.Extensions[4].Groups[1] != x25519MLKEM768 {
		t.Fatal("Builtin returned shared slices")
	}
}

func TestDecodeIsStrict(t *testing.T) {
	good := BuiltinJSON()
	for name, data := range map[string]string{
		"unknown field": strings.Replace(string(good), `"grammar": 1,`, `"grammar": 1, "script": "x",`, 1),
		"trailing":      string(good) + "{}",
		"grammar 3":     strings.Replace(string(good), `"grammar": 1`, `"grammar": 3`, 1),
		"too large":     string(good) + strings.Repeat(" ", MaxSize),
		"not json":      "persona",
		"duplicate key": strings.Replace(string(good), `"grammar": 1,`, `"grammar": 1, "name": "x",`, 1),
		"key case":      strings.Replace(string(good), `"tcp":`, `"TCP":`, 1),
		"escaped key":   strings.Replace(string(good), `"tcp":`, `"\u0074cp":`, 1),
		"short range":   strings.Replace(string(good), `"greaseLength": [0, 16]`, `"greaseLength": [16]`, 1),
		"long range":    strings.Replace(string(good), `"fragments": [1, 1]`, `"fragments": [1, 1, 9]`, 1),
		"null range":    strings.Replace(string(good), `"pings": [0, 0]`, `"pings": null`, 1),
	} {
		if _, err := Parse([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// mutation edits a valid spec into one that must be refused.
type mutation func(*Spec)

func ext(h *Hello, typ string) *Extension {
	for i := range h.Extensions {
		if h.Extensions[i].Type == typ {
			return &h.Extensions[i]
		}
	}
	return nil
}

func remove(h *Hello, typ string) {
	for i := range h.Extensions {
		if h.Extensions[i].Type == typ {
			h.Extensions = append(h.Extensions[:i], h.Extensions[i+1:]...)
			return
		}
	}
}

func TestValidateRefusesWeakerBounds(t *testing.T) {
	for name, m := range map[string]mutation{
		"bad name":                 func(s *Spec) { s.Name = "Chrome Desktop" },
		"source control char":      func(s *Spec) { s.Source = "a\nb" },
		"no TLS 1.3 suite":         func(s *Spec) { s.TCP.CipherSuites = []uint16{0xc02b} },
		"3DES suite not allowed":   func(s *Spec) { s.TCP.CipherSuites = append(s.TCP.CipherSuites, 0x000a) },
		"TLS 1.2 suite on QUIC":    func(s *Spec) { s.QUIC.CipherSuites = append(s.QUIC.CipherSuites, 0xc02b) },
		"TLS 1.2 on QUIC":          func(s *Spec) { ext(&s.QUIC, ExtSupportedVers).Versions = []uint16{tls13, tls12} },
		"ML-KEM without X25519":    func(s *Spec) { ext(&s.TCP, ExtKeyShare).Groups = []uint16{Grease, x25519MLKEM768, 23} },
		"order without max data":   func(s *Spec) { s.Transport.Order = []uint64{GreaseID, 1, 3, 5, 6, 7, 8, 9, 15} },
		"user agent spaces":        func(s *Spec) { s.UserAgent = " Mozilla" },
		"duplicate suite":          func(s *Spec) { s.TCP.CipherSuites = append(s.TCP.CipherSuites, 0x1301) },
		"unknown extension":        func(s *Spec) { s.TCP.Extensions = append([]Extension{{Type: "early_data"}}, s.TCP.Extensions...) },
		"record_size_limit":        func(s *Spec) { s.TCP.Extensions[1].Type = "record_size_limit" },
		"duplicate extension":      func(s *Spec) { s.TCP.Extensions = append([]Extension{{Type: ExtSCT}}, s.TCP.Extensions...) },
		"three grease":             func(s *Spec) { s.TCP.Extensions = append([]Extension{{Type: ExtGrease}}, s.TCP.Extensions...) },
		"param on wrong type":      func(s *Spec) { ext(&s.TCP, ExtServerName).Groups = []uint16{29} },
		"X25519 first":             func(s *Spec) { ext(&s.TCP, ExtSupportedGroups).Groups = []uint16{Grease, 29, x25519MLKEM768} },
		"key share without ML-KEM": func(s *Spec) { ext(&s.QUIC, ExtKeyShare).Groups = []uint16{29} },
		"key share not supported":  func(s *Spec) { ext(&s.QUIC, ExtSupportedGroups).Groups = []uint16{x25519MLKEM768} },
		"four key shares":          func(s *Spec) { ext(&s.TCP, ExtKeyShare).Groups = []uint16{Grease, x25519MLKEM768, 29, 23} },
		"TLS 1.2 first":            func(s *Spec) { ext(&s.TCP, ExtSupportedVers).Versions = []uint16{tls12, tls13} },
		"TLS 1.1":                  func(s *Spec) { ext(&s.TCP, ExtSupportedVers).Versions = []uint16{tls13, 0x0302} },
		"ALPN http/1.1 only":       func(s *Spec) { ext(&s.TCP, ExtALPN).Protocols = []string{"http/1.1"} },
		"ALPN h2 on QUIC":          func(s *Spec) { ext(&s.QUIC, ExtALPN).Protocols = []string{"h2"} },
		"ALPS wrong protocol":      func(s *Spec) { ext(&s.QUIC, ExtAppSettings).Protocols = []string{"h2"} },
		"ALPS bad codepoint":       func(s *Spec) { ext(&s.TCP, ExtAppSettings).Codepoint = 0x1234 },
		"ECH odd length":           func(s *Spec) { ext(&s.TCP, ExtECHGrease).Lengths = []uint16{145} },
		"SHA-1 signatures":         func(s *Spec) { ext(&s.TCP, ExtSignatureAlgs).Algorithms = []uint16{0x0201} },
		"SHA-1 offered on TCP":     func(s *Spec) { ext(&s.TCP, ExtSignatureAlgs).Algorithms = []uint16{0x0403, 0x0201} },
		"psk not last":             func(s *Spec) { s.TCP.Extensions = append(s.TCP.Extensions, Extension{Type: ExtSCT}) },
		"missing psk modes":        func(s *Spec) { remove(&s.TCP, ExtPSKModes) },
		"missing key share":        func(s *Spec) { remove(&s.QUIC, ExtKeyShare) },
		"TCP with QUIC params":     func(s *Spec) { s.TCP.Extensions = append([]Extension{{Type: ExtQUICParams}}, s.TCP.Extensions...) },
		"QUIC without params":      func(s *Spec) { remove(&s.QUIC, ExtQUICParams) },
		"QUIC with padding":        func(s *Spec) { s.QUIC.Extensions = append([]Extension{{Type: ExtPadding}}, s.QUIC.Extensions...) },
		"bad shuffle":              func(s *Spec) { s.TCP.Shuffle = "random" },
		"small connection window":  func(s *Spec) { s.Transport.Windows.InitialMaxData = 1 << 10 },
		"huge stream window":       func(s *Spec) { s.Transport.Windows.InitialMaxStreamData = 64 << 20 },
		"small datagram frame":     func(s *Spec) { s.Transport.Windows.MaxDatagramFrameSize = 1200 },
		"two uni streams":          func(s *Spec) { s.Transport.Windows.InitialMaxStreamsUni = 2 },
		"CID limit 2":              func(s *Spec) { s.Transport.Windows.ActiveConnectionIDLimit = 2 },
		"unknown parameter":        func(s *Spec) { s.Transport.Order = append(s.Transport.Order, 0x99) },
		"duplicate parameter":      func(s *Spec) { s.Transport.Order = append(s.Transport.Order, 4) },
		"opaque not in order":      func(s *Spec) { s.Transport.Opaque = []Opaque{{ID: 0x3128, Value: "00"}} },
		"opaque without value":     func(s *Spec) { s.Transport.Order = append(s.Transport.Order, 0x3128) },
		"opaque semantic id": func(s *Spec) {
			s.Transport.Opaque = []Opaque{{ID: 4, Value: "00"}}
		},
		"opaque too long": func(s *Spec) {
			s.Transport.Order = append(s.Transport.Order, 0x3128)
			s.Transport.Opaque = []Opaque{{ID: 0x3128, Value: strings.Repeat("00", 65)}}
		},
		"grease length 17":    func(s *Spec) { s.Transport.GreaseLength = [2]int{0, 17} },
		"DCID 4":              func(s *Spec) { s.Initial.DCIDLength = 4 },
		"SCID 4":              func(s *Spec) { s.Initial.SCIDLength = 4 },
		"first PN 5 bytes":    func(s *Spec) { s.Grammar = 2; s.Initial.FirstPacketNumberLength = 5 },
		"first PN, grammar 1": func(s *Spec) { s.Initial.FirstPacketNumberLength = 1 },
		"splits without head": func(s *Spec) {
			s.Grammar = 2
			s.Initial.Chaos = &Chaos{Packets: [2]int{2, 2}, Pieces: [2]int{3, 12}, Pings: [2]int{2, 10},
				Paddings: [2]int{1, 7}, PaddingLength: [2]int{1, 162}, Splits: [2]int{2, 10}}
		},
		"splits 17": func(s *Spec) {
			s.Grammar = 2
			s.Initial.Chaos = &Chaos{Packets: [2]int{2, 2}, Pieces: [2]int{3, 12}, Pings: [2]int{2, 10},
				Paddings: [2]int{1, 7}, PaddingLength: [2]int{1, 162}, Head: [2]int{55, 86}, Splits: [2]int{2, 17}}
		},
		"splits, grammar 1": func(s *Spec) {
			s.Initial.Chaos = &Chaos{Packets: [2]int{2, 2}, Pieces: [2]int{3, 12}, Pings: [2]int{2, 10},
				Paddings: [2]int{1, 7}, PaddingLength: [2]int{1, 162}, Head: [2]int{55, 86}, Splits: [2]int{2, 10}}
		},
		"head, grammar 1": func(s *Spec) {
			s.Initial.Chaos = &Chaos{Packets: [2]int{2, 2}, Pieces: [2]int{3, 12}, Pings: [2]int{2, 10},
				Paddings: [2]int{1, 7}, PaddingLength: [2]int{1, 162}, Head: [2]int{55, 86}}
		},
		"initial 1100":          func(s *Spec) { s.Initial.PacketSize = 1100 },
		"zero fragments":        func(s *Spec) { s.Initial.Fragments = [2]int{0, 1} },
		"push enabled":          func(s *Spec) { s.H2.Settings = append(s.H2.Settings[:1:1], Setting{ID: 2, Value: 1}) },
		"unknown setting":       func(s *Spec) { s.H2.Settings = append(s.H2.Settings, Setting{ID: 7, Value: 1}) },
		"small h2 window":       func(s *Spec) { s.H2.Settings = []Setting{{ID: 4, Value: 1000}} },
		"pseudo headers":        func(s *Spec) { s.H2.PseudoHeaderOrder = []string{":method", ":path", ":scheme", ":method"} },
		"user agent newline":    func(s *Spec) { s.UserAgent = "a\r\nX: y" },
		"race delay":            func(s *Spec) { s.Carrier.RaceDelayMs = 10_000 },
		"backoff":               func(s *Spec) { s.Carrier.BrokenBackoffSec = 1 },
		"sizes not sorted":      func(s *Spec) { s.PacketSizes = []int{500, 400} },
		"sizes too many":        func(s *Spec) { s.PacketSizes = []int{100, 200, 300, 400, 500, 600, 700, 800, 900, 1000, 1100, 1200} },
		"size too big":          func(s *Spec) { s.PacketSizes = []int{1500} },
		"omit initial_max_data": func(s *Spec) { s.Transport.Omit = []uint64{4} },
		"omit listed":           func(s *Spec) { s.Transport.Omit = []uint64{14}; s.Transport.Order = append(s.Transport.Order, 14) },
		"version info unlisted": func(s *Spec) { s.Transport.VersionInformation = true },
		"udp payload 1500":      func(s *Spec) { s.Transport.Windows.MaxUDPPayloadSize = 1500 },
		"opaque unknown codepoint": func(s *Spec) {
			s.TCP.Extensions = append([]Extension{{Type: ExtOpaque, Codepoint: 0x1234, Data: ""}}, s.TCP.Extensions...)
		},
		"opaque extension too long": func(s *Spec) {
			s.TCP.Extensions = append([]Extension{{Type: ExtOpaque, Codepoint: 0x12e0, Data: strings.Repeat("00", 17)}}, s.TCP.Extensions...)
		},
		"no ecdsa p256 signature": func(s *Spec) { ext(&s.TCP, ExtSignatureAlgs).Algorithms = []uint16{0x0804} },
	} {
		s, err := Builtin()
		if err != nil {
			t.Fatal(err)
		}
		m(s)
		if err := s.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
		// The same through the encoding, as a module arrives.
		data, _ := json.Marshal(s)
		if _, err := Parse(data); err == nil {
			t.Errorf("%s: accepted after encoding", name)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(BuiltinJSON())
	f.Add([]byte(`{"grammar":1}`))
	f.Add([]byte(strings.Replace(string(BuiltinJSON()), `"fragments": [1, 1]`, `"fragments": [1, 1, 9]`, 1)))
	f.Add([]byte(strings.Replace(string(BuiltinJSON()), `"greaseLength": [0, 16]`, `"greaseLength": [16]`, 1)))
	if chromium, err := os.ReadFile("testdata/chromium-158-loopback.json"); err == nil {
		f.Add(chromium)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := Parse(data)
		if err != nil {
			return
		}
		// Anything accepted re-encodes into something accepted.
		again, _ := json.Marshal(s)
		if _, err := Parse(again); err != nil {
			t.Fatalf("re-encoded spec refused: %v", err)
		}
	})
}
