package cuvenenroll

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func vectorRegistration() Registration {
	return Registration{
		Name:         "home.1",
		Addresses:    []netip.Prefix{netip.MustParsePrefix("10.66.66.3/32"), netip.MustParsePrefix("fd66:66::3/128")},
		PresharedKey: sequence(0x61, 32),
		RelayKey:     sequence(0x81, 32),
	}
}

// sequence returns n bytes counting up from first.
func sequence(first byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = first + byte(i)
	}
	return out
}

// sealInputs returns the seal key, kid, x and dk of the vector.
func sealInputs(t *testing.T, v vectors) ([]byte, [8]byte, []byte, []byte) {
	return v.bytes(t, "sealKey"), v.kid(t), v.bytes(t, "ekmProof"), v.bytes(t, "devicePublicKey")
}

func TestSealVector(t *testing.T) {
	v := loadVectors(t)
	sealKey, kid, x, dk := sealInputs(t, v)
	responseKey, err := hkdf.Key(sha256.New, sealKey, x, infoResponse, 32)
	if err != nil || !bytes.Equal(responseKey, v.bytes(t, "responseKey")) {
		t.Fatalf("response key: %v", err)
	}
	nonce := v.bytes(t, "nonce")
	sealed, err := Seal(sealKey, kid, x, dk, vectorRegistration(), bytes.NewReader(nonce))
	if err != nil {
		t.Fatal(err)
	}
	if sealed != v["sealed"] {
		t.Fatalf("Seal does not reproduce the vector:\n got %s\nwant %s", sealed, v["sealed"])
	}
	// The plaintext under the vector's response key is the vector's.
	aead, aad, err := responseAEAD(sealKey, kid, x, dk)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := base64.RawURLEncoding.DecodeString(sealed)
	plaintext, err := aead.Open(nil, data[:nonceSize], data[nonceSize:], aad)
	if err != nil || string(plaintext) != v["plaintext"] {
		t.Fatalf("plaintext %s, %v", plaintext, err)
	}
	opened, err := Open(sealKey, kid, x, dk, sealed)
	if err != nil || !reflect.DeepEqual(opened, vectorRegistration()) {
		t.Fatalf("Open: %+v, %v", opened.Name, err)
	}

	// A random nonce gives a different sealed text that opens the same.
	again, err := Seal(sealKey, kid, x, dk, vectorRegistration(), rand.Reader)
	if err != nil || again == sealed {
		t.Fatalf("random nonce: %v", err)
	}
	if opened, err := Open(sealKey, kid, x, dk, again); err != nil || !reflect.DeepEqual(opened, vectorRegistration()) {
		t.Fatalf("Open with a random nonce: %v", err)
	}
	if _, err := Seal(sealKey, kid, x, dk, vectorRegistration(), bytes.NewReader(nonce[:11])); err == nil {
		t.Fatal("sealed without a full nonce")
	}
}

func TestOpenRefusesChangedInputs(t *testing.T) {
	v := loadVectors(t)
	sealKey, kid, x, dk := sealInputs(t, v)
	sealed := v["sealed"]
	changed := func(b []byte) []byte {
		c := bytes.Clone(b)
		c[31] ^= 1
		return c
	}
	otherKID := kid
	otherKID[7] ^= 1
	data, _ := base64.RawURLEncoding.DecodeString(sealed)
	for i := range data {
		flipped := bytes.Clone(data)
		flipped[i] ^= 0x40
		if _, err := Open(sealKey, kid, x, dk, base64.RawURLEncoding.EncodeToString(flipped)); err == nil {
			t.Fatalf("opened with byte %d changed", i)
		}
	}
	for name, open := range map[string]func() (Registration, error){
		"seal key":  func() (Registration, error) { return Open(changed(sealKey), kid, x, dk, sealed) },
		"kid":       func() (Registration, error) { return Open(sealKey, otherKID, x, dk, sealed) },
		"x":         func() (Registration, error) { return Open(sealKey, kid, changed(x), dk, sealed) },
		"dk":        func() (Registration, error) { return Open(sealKey, kid, x, changed(dk), sealed) },
		"truncated": func() (Registration, error) { return Open(sealKey, kid, x, dk, sealed[:len(sealed)-1]) },
		"padded":    func() (Registration, error) { return Open(sealKey, kid, x, dk, sealed+"=") },
		"standard": func() (Registration, error) {
			return Open(sealKey, kid, x, dk, base64.StdEncoding.EncodeToString(data))
		},
		"line break": func() (Registration, error) {
			return Open(sealKey, kid, x, dk, sealed[:40]+"\n"+sealed[40:])
		},
		"empty":     func() (Registration, error) { return Open(sealKey, kid, x, dk, "") },
		"short key": func() (Registration, error) { return Open(sealKey[:31], kid, x, dk, sealed) },
	} {
		if r, err := open(); err == nil || !reflect.DeepEqual(r, Registration{}) {
			t.Errorf("%s: opened", name)
		}
	}
}

// sealRaw seals any plaintext under the vector's keys.
func sealRaw(t *testing.T, v vectors, plaintext string) string {
	t.Helper()
	sealKey, kid, x, dk := sealInputs(t, v)
	aead, aad, err := responseAEAD(sealKey, kid, x, dk)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, nonceSize)
	return base64.RawURLEncoding.EncodeToString(aead.Seal(nonce, nonce, []byte(plaintext), aad))
}

func TestOpenParsesStrictly(t *testing.T) {
	v := loadVectors(t)
	sealKey, kid, x, dk := sealInputs(t, v)
	plaintext := v["plaintext"]
	if _, err := Open(sealKey, kid, x, dk, sealRaw(t, v, plaintext)); err != nil {
		t.Fatalf("the vector plaintext: %v", err)
	}
	psk, rk := base64.StdEncoding.EncodeToString(sequence(0x61, 32)), base64.StdEncoding.EncodeToString(sequence(0x81, 32))
	for name, text := range map[string]string{
		"unknown key":      strings.Replace(plaintext, `{"v":1,`, `{"v":1,"x":1,`, 1),
		"duplicate key":    strings.Replace(plaintext, `{"v":1,`, `{"v":1,"name":"home.2",`, 1),
		"missing key":      strings.Replace(plaintext, `,"rk":"`+rk+`"`, "", 1),
		"version 2":        strings.Replace(plaintext, `"v":1`, `"v":2`, 1),
		"version string":   strings.Replace(plaintext, `"v":1`, `"v":"1"`, 1),
		"name number":      strings.Replace(plaintext, `"home.1"`, `1`, 1),
		"name invalid":     strings.Replace(plaintext, `"home.1"`, `"home 1"`, 1),
		"name empty":       strings.Replace(plaintext, `"home.1"`, `""`, 1),
		"address /24":      strings.Replace(plaintext, `10.66.66.3/32`, `10.66.66.0/24`, 1),
		"address no bits":  strings.Replace(plaintext, `10.66.66.3/32`, `10.66.66.3`, 1),
		"address 4in6":     strings.Replace(plaintext, `10.66.66.3/32`, `::ffff:10.66.66.3/128`, 1),
		"address not text": strings.Replace(plaintext, `"10.66.66.3/32"`, `3`, 1),
		"two IPv6":         strings.Replace(plaintext, `10.66.66.3/32`, `fd66:66::4/128`, 1),
		"noncanonical v6":  strings.Replace(plaintext, `fd66:66::3/128`, `fd66:66:0::3/128`, 1),
		"no address":       strings.Replace(plaintext, `["10.66.66.3/32","fd66:66::3/128"]`, `[]`, 1),
		"psk zero":         strings.Replace(plaintext, psk, base64.StdEncoding.EncodeToString(make([]byte, 32)), 1),
		"rk short":         strings.Replace(plaintext, rk, base64.StdEncoding.EncodeToString(make([]byte, 31)), 1),
		"non-ASCII":        strings.Replace(plaintext, `"home.1"`, `"hôme.1"`, 1),
		"trailing data":    plaintext + "{}",
		"too long":         strings.Replace(plaintext, `{"v":1,`, `{"v":1,`+strings.Repeat(" ", 513-len(plaintext)), 1),
	} {
		if text == plaintext {
			t.Fatalf("%s: the replacement did not apply", name)
		}
		if _, err := Open(sealKey, kid, x, dk, sealRaw(t, v, text)); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
}

func TestSealRefusesInvalidRegistrations(t *testing.T) {
	v := loadVectors(t)
	sealKey, kid, x, dk := sealInputs(t, v)
	for name, mutate := range map[string]func(*Registration){
		"no name":         func(r *Registration) { r.Name = "" },
		"long name":       func(r *Registration) { r.Name = strings.Repeat("a", 33) },
		"no address":      func(r *Registration) { r.Addresses = nil },
		"three addresses": func(r *Registration) { r.Addresses = append(r.Addresses, netip.MustParsePrefix("10.66.67.3/32")) },
		"two IPv4":        func(r *Registration) { r.Addresses[1] = netip.MustParsePrefix("10.66.67.3/32") },
		"network":         func(r *Registration) { r.Addresses[0] = netip.MustParsePrefix("10.66.66.0/24") },
		"invalid":         func(r *Registration) { r.Addresses[0] = netip.Prefix{} },
		"zero preshared":  func(r *Registration) { r.PresharedKey = make([]byte, 32) },
		"no preshared":    func(r *Registration) { r.PresharedKey = nil },
		"short relay key": func(r *Registration) { r.RelayKey = r.RelayKey[:31] },
		"IPv4 in IPv6":    func(r *Registration) { r.Addresses[0] = netip.MustParsePrefix("::ffff:10.66.66.3/128") },
	} {
		r := vectorRegistration()
		mutate(&r)
		if _, err := Seal(sealKey, kid, x, dk, r, rand.Reader); err == nil {
			t.Errorf("%s: sealed", name)
		}
	}
	single := vectorRegistration()
	single.Addresses = single.Addresses[1:]
	sealed, err := Seal(sealKey, kid, x, dk, single, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if opened, err := Open(sealKey, kid, x, dk, sealed); err != nil || !reflect.DeepEqual(opened, single) {
		t.Fatalf("one address: %v", err)
	}
}
