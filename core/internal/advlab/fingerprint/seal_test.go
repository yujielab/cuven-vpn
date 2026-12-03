//go:build advlab

package fingerprint

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"os"
	"testing"
)

// sealInitial builds a client v1 Initial datagram carrying payload (padded
// to 20 bytes for the header-protection sample), protected with the keys of
// dcid: the inverse of openInitial, for fuzzing what follows decryption.
func sealInitial(t testing.TB, dcid []byte, pn uint32, payload []byte) []byte {
	keys, err := ClientInitialKeys(Version1, dcid)
	if err != nil {
		t.Fatal(err)
	}
	for len(payload) < 20 {
		payload = append(payload, 0) // PADDING
	}
	hdr := []byte{0xc3} // long header, Initial, 4-byte packet number
	hdr = binary.BigEndian.AppendUint32(hdr, Version1)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0, 0) // empty SCID, empty token
	length := 4 + len(payload) + 16
	hdr = append(hdr, 0x40|byte(length>>8), byte(length))
	pnOffset := len(hdr)
	hdr = binary.BigEndian.AppendUint32(hdr, pn)
	block, _ := aes.NewCipher(keys.Key)
	aead, _ := cipher.NewGCM(block)
	nonce := append([]byte(nil), keys.IV...)
	for i := 0; i < 8; i++ {
		nonce[len(nonce)-1-i] ^= byte(uint64(pn) >> (8 * i))
	}
	packet := aead.Seal(hdr, nonce, payload, hdr)
	hp, _ := aes.NewCipher(keys.HP)
	var mask [16]byte
	hp.Encrypt(mask[:], packet[pnOffset+4:pnOffset+20])
	packet[0] ^= mask[0] & 0x0f
	for i := 0; i < 4; i++ {
		packet[pnOffset+i] ^= mask[1+i]
	}
	return packet
}

func TestSealOpenRoundTrip(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	payload := append([]byte{FramePing}, make([]byte, 30)...)
	p, err := OpenDatagram(sealInitial(t, dcid, 7, payload), nil)
	if err != nil || len(p) != 1 || p[0].Number != 7 || string(p[0].Payload) != string(payload) {
		t.Fatalf("%+v %v", p, err)
	}
}

// FuzzParseFlightSealed reaches what follows decryption: the fuzzer's bytes
// are the plaintext of one or two Initial packets (split at the first byte's
// value), sealed properly, then parsed as a flight.
func FuzzParseFlightSealed(f *testing.F) {
	if file, err := os.Open(chromiumFlights); err == nil {
		_, flights, _ := ReadCaptures(file)
		file.Close()
		for _, fl := range flights[:min(4, len(flights))] {
			var plain []byte
			for _, d := range fl {
				ps, err := OpenDatagram(d, nil)
				if err != nil {
					continue
				}
				for _, p := range ps {
					plain = append(plain, p.Payload...)
				}
			}
			f.Add(byte(0), plain)
		}
	}
	f.Add(byte(3), []byte{FrameCrypto, 0, 4, 1, 0, 0, 0})
	dcid := []byte{8, 7, 6, 5, 4, 3, 2, 1}
	f.Fuzz(func(t *testing.T, split byte, plain []byte) {
		if len(plain) > 4000 {
			return
		}
		var datagrams [][]byte
		cut := min(int(split)*16, len(plain))
		if cut > 0 && cut < len(plain) {
			datagrams = append(datagrams, sealInitial(t, dcid, 0, plain[:cut]), sealInitial(t, dcid, 1, plain[cut:]))
		} else {
			datagrams = append(datagrams, sealInitial(t, dcid, 0, plain))
		}
		fl, err := ParseFlight(datagrams)
		if err != nil {
			return
		}
		if fl.Hello == nil || len(fl.Raw) < 4 || len(fl.Raw) != 4+(int(fl.Raw[1])<<16|int(fl.Raw[2])<<8|int(fl.Raw[3])) {
			t.Fatalf("flight without a whole hello: %d bytes", len(fl.Raw))
		}
		FlightFeatures(fl)
	})
}
