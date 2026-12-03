//go:build advlab

package fingerprint

import (
	"bytes"
	"encoding/hex"
	"os"
	"testing"

	"github.com/quic-go/quic-go"
)

// RFC 9001 Appendix A.1: the client Initial keys for DCID 0x8394c8f03e515708.
func TestClientInitialKeysRFC9001(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	k, err := ClientInitialKeys(Version1, dcid)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		got  []byte
		want string
	}{
		"secret": {k.Secret, "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"},
		"key":    {k.Key, "1f369613dd76d5467730efcbe3b1a22d"},
		"iv":     {k.IV, "fa044b2f42a3fd3b46fb255c"},
		"hp":     {k.HP, "9f50449e04a0e810283a1e9933adedd2"},
	} {
		if hex.EncodeToString(c.got) != c.want {
			t.Errorf("%s: %x, want %s", name, c.got, c.want)
		}
	}
	if _, err := ClientInitialKeys(0x1a2a3a4a, dcid); err == nil {
		t.Fatal("unknown version accepted")
	}
}

// quic-go's own v1 and v2 Initials open, and the ClientHello reassembles.
func TestOpenQUICGoInitials(t *testing.T) {
	for _, v := range []quic.Version{quic.Version1, quic.Version2} {
		flights := recordQUIC(t, 1, func() (*quic.Config, int) { return &quic.Config{Versions: []quic.Version{v}}, 0 })
		f := flights[0]
		if f.Packets[0].Version != uint32(v) || f.Hello == nil || len(f.Params) == 0 {
			t.Fatalf("%v: %+v", v, f.Packets[0])
		}
		if e := f.Hello.Extension(0); e == nil || !bytes.Contains(e.Data, []byte(CaptureName)) {
			t.Fatalf("%v: no server name", v)
		}
	}
}

func TestReassembleRefusesConflicts(t *testing.T) {
	ok := []Frame{{Kind: FrameCrypto, Offset: 2, Length: 2, Data: []byte("cd")}, {Kind: FrameCrypto, Offset: 0, Length: 3, Data: []byte("abc")}}
	if b, err := Reassemble(ok); err != nil || string(b) != "abcd" {
		t.Fatalf("%q %v", b, err)
	}
	bad := append(ok, Frame{Kind: FrameCrypto, Offset: 1, Length: 1, Data: []byte("x")})
	if _, err := Reassemble(bad); err == nil {
		t.Fatal("conflicting overlap accepted")
	}
	if _, err := Reassemble([]Frame{{Kind: FrameCrypto, Offset: 1 << 40, Length: 1, Data: []byte("x")}}); err == nil {
		t.Fatal("huge offset accepted")
	}
}

func FuzzParseFlight(f *testing.F) {
	if file, err := os.Open(chromiumFlights); err == nil {
		_, flights, _ := ReadCaptures(file)
		file.Close()
		for _, fl := range flights[:min(3, len(flights))] {
			for _, d := range fl {
				f.Add(d)
			}
		}
	}
	f.Add([]byte{})
	f.Add([]byte{0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0x40, 0x20})
	f.Fuzz(func(t *testing.T, d []byte) {
		if fl, err := ParseFlight([][]byte{d}); err == nil {
			FlightFeatures(fl)
		}
		if frames, err := Frames(d); err == nil {
			Reassemble(frames)
		}
		ParseTransportParameters(d)
	})
}
