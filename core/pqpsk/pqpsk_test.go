package pqpsk

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"testing"
)

// TestKAT pins the combiner and the proof. The values were computed independently with this Python 3 script:
//
//	import hmac, hashlib
//	def hkdf(ikm, salt, info):
//	    prk = hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()
//	    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
//	ss, static, dh, ek, ct = b"\x01"*32, b"\x02"*32, b"\x03"*32, b"\x04"*1184, b"\x05"*1088
//	psk = hkdf(ss + static + dh, hashlib.sha256(ek + ct).digest(), b"cuven/pq-psk")
//	psk_none = hkdf(ss + bytes(32) + dh, hashlib.sha256(ek + ct).digest(), b"cuven/pq-psk")
//	K = hkdf(dh, b"\x06"*32, b"cuven/pq-psk/proof")
//	proof = hmac.new(K, bytes([1]) + b"\x07"*32 + ek, hashlib.sha256).digest()
func TestKAT(t *testing.T) {
	ss, static, dh := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	ek, ct := bytes.Repeat([]byte{4}, EKSize), bytes.Repeat([]byte{5}, CTSize)
	for _, c := range []struct {
		static []byte
		want   string
	}{{static, katPSK}, {nil, katPSKNone}} {
		psk, err := DerivePSK(ss, c.static, dh, ek, ct)
		if err != nil || hex.EncodeToString(psk) != c.want {
			t.Fatalf("PSK' %x, %v; want %s", psk, err, c.want)
		}
	}
	req := Request{Op: OpRotate, Device: [KeySize]byte(bytes.Repeat([]byte{7}, 32)), EK: ek}
	if err := req.Sign(dh, bytes.Repeat([]byte{6}, 32)); err != nil || hex.EncodeToString(req.Proof[:]) != katProof {
		t.Fatalf("proof %x, %v", req.Proof, err)
	}
}

// TestRoundTrip: both halves derive one key; the helper's checks refuse other devices and exporters.
func TestRoundTrip(t *testing.T) {
	device, _ := ecdh.X25519().GenerateKey(rand.Reader)
	server, _ := ecdh.X25519().GenerateKey(rand.Reader)
	clientDH, err := DH(device.Bytes(), server.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	serverDH, _ := DH(server.Bytes(), device.PublicKey().Bytes())
	ekm := bytes.Repeat([]byte{9}, EKMSize)
	static := bytes.Repeat([]byte{2}, KeySize)
	rotation, err := NewRotation([KeySize]byte(device.PublicKey().Bytes()), clientDH, ekm)
	if err != nil {
		t.Fatal(err)
	}
	body := rotation.Body()
	if len(body) != RotateSize {
		t.Fatalf("body %d bytes", len(body))
	}
	req, err := ParseRequest(body)
	if err != nil || !req.Verify(serverDH, ekm) {
		t.Fatalf("helper refused: %v", err)
	}
	if req.Verify(serverDH, bytes.Repeat([]byte{8}, EKMSize)) {
		t.Fatal("proof accepted on another connection")
	}
	ct, serverPSK, err := Encapsulate(req, static, serverDH)
	if err != nil {
		t.Fatal(err)
	}
	clientPSK, err := rotation.Finish(ct, static, clientDH)
	if err != nil || !bytes.Equal(clientPSK, serverPSK) || bytes.Equal(clientPSK, static) {
		t.Fatalf("keys differ: %v", err)
	}
	if _, err := rotation.Finish(ct, static, clientDH); err == nil {
		t.Fatal("Finish ran twice")
	}
	if Epoch(clientPSK) == 0 || Epoch(nil) != 0 || Epoch(clientPSK) != Epoch(serverPSK) {
		t.Fatal("epochs")
	}
	// A tampered request fails the proof.
	tampered := bytes.Clone(body)
	tampered[100] ^= 1
	if req, err := ParseRequest(tampered); err != nil || req.Verify(serverDH, ekm) {
		t.Fatal("tampered request verified")
	}
	revert, _ := RevertRequest([KeySize]byte(device.PublicKey().Bytes()), clientDH, ekm)
	if req, err := ParseRequest(revert); err != nil || req.Op != OpRevert || len(revert) != RevertSize ||
		!req.Verify(serverDH, ekm) {
		t.Fatalf("revert: %v", err)
	}
	// A revert proof is not a rotation proof.
	forged := append([]byte{OpRotate}, revert[1:]...)
	if _, err := ParseRequest(forged); err == nil {
		t.Fatal("a revert body parsed as a rotation")
	}
}

func TestHelperFrames(t *testing.T) {
	device, _ := ecdh.X25519().GenerateKey(rand.Reader)
	dh := bytes.Repeat([]byte{3}, 32)
	ekm := bytes.Repeat([]byte{9}, 32)
	rotation, _ := NewRotation([KeySize]byte(device.PublicKey().Bytes()), dh, ekm)
	line, err := EncodeHelperRequest(rotation.Body(), ekm)
	if err != nil || len(line) > maxFrame || !bytes.HasPrefix(line, []byte(HelperFramePrefix)) {
		t.Fatalf("line of %d bytes, %v", len(line), err)
	}
	req, gotEKM, err := DecodeHelperRequest(line)
	if err != nil || !bytes.Equal(gotEKM, ekm) || !req.Verify(dh, ekm) {
		t.Fatalf("decoded: %v", err)
	}
	ct := bytes.Repeat([]byte{5}, CTSize)
	if got, err := ParseHelperResponse(EncodeHelperResponse(ct, "")); err != nil || !bytes.Equal(got, ct) {
		t.Fatalf("ok answer: %v", err)
	}
	if _, err := ParseHelperResponse(EncodeHelperResponse(nil, "rate")); err != Refusal("rate") {
		t.Fatalf("refusal: %v", err)
	}
	// An older helper's enrollment refusal is "unavailable".
	if _, err := ParseHelperResponse([]byte(`{"ok":false,"error":"bad_request","retryAfter":0}` + "\n")); err != ErrUnavailable {
		t.Fatalf("old helper: %v", err)
	}
}

func FuzzParseRequest(f *testing.F) {
	f.Add(append([]byte{OpRotate}, make([]byte, RotateSize-1)...))
	f.Add(append([]byte{OpRevert}, make([]byte, RevertSize-1)...))
	f.Fuzz(func(t *testing.T, body []byte) {
		req, err := ParseRequest(body)
		if err != nil {
			return
		}
		if !bytes.Equal(req.Encode(), body) {
			t.Fatal("request does not round-trip")
		}
	})
}

func FuzzHelperFrames(f *testing.F) {
	line, _ := EncodeHelperRequest(append([]byte{OpRevert}, make([]byte, RevertSize-1)...), make([]byte, 32))
	f.Add(line)
	f.Add(EncodeHelperResponse(make([]byte, CTSize), ""))
	f.Fuzz(func(t *testing.T, line []byte) {
		if req, ekm, err := DecodeHelperRequest(line); err == nil && (len(ekm) != EKMSize || req.Op == 0) {
			t.Fatal("accepted an invalid request")
		}
		if ct, err := ParseHelperResponse(line); err == nil && ct != nil && len(ct) != CTSize {
			t.Fatal("accepted an invalid ciphertext")
		}
	})
}

const (
	katPSK     = "aad6381e07b01120e5256e98b3092c6fb6012c53702f0a16be23dc9638d93315"
	katPSKNone = "2f7c27851b6f9fa3b1f75402ed37f2e326d8ad07e66697c0e3911790f6935ff2"
	katProof   = "2ab0c4fd486dbd273974401ac418ae94866cae8142815f318efae4abcc9bb492"
)
