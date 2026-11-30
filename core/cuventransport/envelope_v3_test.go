package cuventransport

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

func TestNewCodecDefaultsToVersion3(t *testing.T) {
	codec, err := NewCodec(bytes.Repeat([]byte{7}, KeySize))
	if err != nil {
		t.Fatal(err)
	}
	if codec.version != Version3 {
		t.Fatalf("NewCodec selected version %d", codec.version)
	}
	if MaxPayloadSize != 1405 || v3Overhead != 47 {
		t.Fatalf("MaxPayloadSize = %d, v3 overhead = %d", MaxPayloadSize, v3Overhead)
	}
}

func TestVersion3RoundTripAndTamper(t *testing.T) {
	sender := testVersionCodec(t, 7, Version3)
	receiver := testVersionCodec(t, 7, Version3)
	otherKey := testVersionCodec(t, 8, Version3)
	v2 := testVersionCodec(t, 7, Version2)
	token := bytes.Repeat([]byte{0x4b}, TokenSize)
	for _, test := range []struct {
		direction Direction
		kind      Kind
		payload   []byte
	}{
		{ClientToServer, Data, bytes.Repeat([]byte{0x42}, 32)},
		{ServerToClient, Data, bytes.Repeat([]byte{0x43}, MaxPayloadSize)},
		{ClientToServer, Probe, token},
		{ServerToClient, ProbeAck, token},
	} {
		for range 10 {
			packet, err := sender.Seal(test.direction, test.kind, test.payload)
			if err != nil {
				t.Fatal(err)
			}
			if len(packet) < len(test.payload)+v3Overhead || len(packet) > MaxDatagramSize {
				t.Fatalf("envelope length %d outside bounds", len(packet))
			}
			buf := make([]byte, 1, 1+len(packet))
			buf[0] = 0x21
			kind, cleartext, err := receiver.OpenTo(test.direction, buf, packet)
			if err != nil || kind != test.kind || cleartext[0] != 0x21 || &cleartext[0] != &buf[0] ||
				!bytes.Equal(cleartext[1:], test.payload) {
				t.Fatalf("OpenTo did not append exact payload; kind %v, error %v", kind, err)
			}
			// A buffer with room for the payload but not the padding is still used.
			small := make([]byte, 0, len(test.payload))
			_, cleartext, err = receiver.OpenTo(test.direction, small, packet)
			if err != nil || &cleartext[0] != &small[:1][0] || !bytes.Equal(cleartext, test.payload) {
				t.Fatalf("OpenTo reallocated a buffer that fits the payload: %v", err)
			}
			if _, _, err := receiver.Open(1-test.direction, packet); err == nil {
				t.Fatal("accepted v3 envelope in the wrong direction")
			}
			if _, _, err := otherKey.Open(test.direction, packet); err == nil {
				t.Fatal("accepted v3 envelope encrypted with a different key")
			}
			if _, _, err := v2.Open(test.direction, packet); err == nil {
				t.Fatal("accepted a v3 envelope in v2 mode")
			}
			for _, offset := range []int{0, v3NonceSize - 1, v3NonceSize, v3NonceSize + 4, len(packet) - 1} {
				changed := bytes.Clone(packet)
				changed[offset] ^= 1
				if _, _, err := receiver.Open(test.direction, changed); err == nil {
					t.Fatalf("accepted a changed byte at v3 envelope offset %d", offset)
				}
			}
			if _, _, err := receiver.Open(test.direction, packet[:len(packet)-1]); err == nil {
				t.Fatal("accepted a truncated v3 envelope")
			}
		}
	}
	for _, other := range []Version{Version1, Version2} {
		packet := encode(t, testVersionCodec(t, 7, other), Data, wireGuardData(1))
		if _, _, err := receiver.Open(ClientToServer, packet); err == nil {
			t.Fatalf("accepted a v%d envelope in v3 mode", other)
		}
	}
	if _, err := sender.Seal(ClientToServer, Data, make([]byte, MaxPayloadSize+1)); err == nil {
		t.Fatal("sealed an oversized payload")
	}
}

// TestVersion3WireFormat decrypts an envelope with an independently derived
// key and checks the layout from the specification.
func TestVersion3WireFormat(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	now := time.Unix(1_800_000_000, 0)
	codec := testVersionCodec(t, 7, Version3)
	codec.now = func() time.Time { return now }
	payload := []byte("wireguard payload")
	for direction, label := range []string{"client-to-server", "server-to-client"} {
		packet, err := codec.Seal(Direction(direction), Data, payload)
		if err != nil {
			t.Fatal(err)
		}
		derived, err := hkdf.Key(sha256.New, key, nil, "cuven/wireguard-envelope/v3/"+label, KeySize)
		if err != nil {
			t.Fatal(err)
		}
		aead, err := chacha20poly1305.NewX(derived)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := aead.Open(nil, packet[:24], packet[24:], nil)
		if err != nil {
			t.Fatalf("independent key schedule could not open the envelope: %v", err)
		}
		if Kind(plain[0]) != Data || binary.BigEndian.Uint32(plain[1:5]) != uint32(now.Unix()) ||
			int(binary.BigEndian.Uint16(plain[5:7])) != len(payload) || !bytes.Equal(plain[7:7+len(payload)], payload) {
			t.Fatalf("unexpected v3 plaintext layout %x", plain[:7+len(payload)])
		}
		if len(packet) != len(plain)+24+16 || !slices.Contains(wireBuckets[:], len(packet)) {
			t.Fatalf("default policy produced %d bytes, not a bucket", len(packet))
		}
	}
}

func TestVersion3RejectsStaleAndFutureTimestamps(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	receiver := testVersionCodec(t, 7, Version3)
	receiver.now = func() time.Time { return now }
	sender := testVersionCodec(t, 7, Version3)
	for _, test := range []struct {
		offset time.Duration
		ok     bool
	}{
		{0, true},
		{-MaxClockSkew, true},
		{MaxClockSkew, true},
		{-MaxClockSkew - time.Second, false},
		{MaxClockSkew + time.Second, false},
		{-time.Hour, false},
		{24 * time.Hour, false},
	} {
		sent := now.Add(test.offset)
		sender.now = func() time.Time { return sent }
		packet := encode(t, sender, Data, wireGuardData(1))
		if _, _, err := receiver.Open(ClientToServer, packet); (err == nil) != test.ok {
			t.Fatalf("timestamp offset %v: accepted = %v, want %v", test.offset, err == nil, test.ok)
		}
	}
	// The signed 32-bit difference keeps working across the 2106 wrap.
	wrap := time.Unix(1<<32-10, 0)
	receiver.now = func() time.Time { return wrap }
	after := wrap.Add(20 * time.Second)
	sender.now = func() time.Time { return after }
	if _, _, err := receiver.Open(ClientToServer, encode(t, sender, Data, wireGuardData(1))); err != nil {
		t.Fatal("rejected a fresh timestamp across the 32-bit wrap")
	}
}

func TestVersion3RejectsInvalidEncryptedMetadata(t *testing.T) {
	codec := testVersionCodec(t, 7, Version3)
	timestamp := uint32(time.Now().Unix())
	for i, test := range []struct {
		direction Direction
		kind      Kind
		declared  uint16
		bytes     int
	}{
		{ClientToServer, Data, 16, 15},
		{ClientToServer, Data, 0, 16},
		{ClientToServer, Data, MaxPayloadSize + 1, MaxPayloadSize + 1},
		{ClientToServer, Probe, TokenSize + 1, TokenSize + 1},
		{ClientToServer, Probe, TokenSize - 1, TokenSize},
		{ClientToServer, ProbeAck, TokenSize, TokenSize},
		{ServerToClient, Probe, TokenSize, TokenSize},
		{ClientToServer, 0, 16, 16},
		{ClientToServer, 0xff, 16, 16},
	} {
		plain := make([]byte, v3MetadataSize+test.bytes)
		plain[0] = byte(test.kind)
		binary.BigEndian.PutUint32(plain[1:5], timestamp)
		binary.BigEndian.PutUint16(plain[5:v3MetadataSize], test.declared)
		nonce := make([]byte, v3NonceSize)
		nonce[0] = byte(i)
		packet := codec.keys[test.direction].Seal(bytes.Clone(nonce), nonce, plain, nil)
		if len(packet) > MaxDatagramSize {
			continue // Oversized envelopes are rejected before decryption.
		}
		if _, _, err := codec.Open(test.direction, packet); err == nil {
			t.Fatalf("accepted invalid encrypted metadata %+v", test)
		}
	}
}

type fixedPolicy struct {
	size  int
	calls *[]int // minWire, maxWire pairs.
}

func (p fixedPolicy) TargetSize(_ Direction, _ Kind, minWire, maxWire int) int {
	if p.calls != nil {
		*p.calls = append(*p.calls, minWire, maxWire)
	}
	return p.size
}

func TestVersion3SizePolicyAndLimit(t *testing.T) {
	base := testVersionCodec(t, 7, Version3)
	payload := make([]byte, 100)
	minWire := len(payload) + v3Overhead
	var calls []int
	shaped := base.WithSizePolicy(fixedPolicy{size: 700, calls: &calls})
	if shaped == base || base.policy != nil {
		t.Fatal("WithSizePolicy changed the original codec")
	}
	packet, err := shaped.Seal(ClientToServer, Data, payload)
	if err != nil || len(packet) != 700 {
		t.Fatalf("policy size ignored: %d, %v", len(packet), err)
	}
	if !slices.Equal(calls, []int{minWire, MaxDatagramSize}) {
		t.Fatalf("policy received range %v", calls)
	}
	if _, plain, err := base.Open(ClientToServer, packet); err != nil || !bytes.Equal(plain, payload) {
		t.Fatal("receiver with a different policy could not open a shaped envelope")
	}
	calls = nil
	if packet, err = shaped.SealLimit(ClientToServer, Data, payload, 300); err != nil || len(packet) != 300 {
		t.Fatalf("SealLimit exceeded its limit: %d, %v", len(packet), err)
	}
	if !slices.Equal(calls, []int{minWire, 300}) {
		t.Fatalf("policy received range %v", calls)
	}
	if packet, _ = shaped.SealLimit(ClientToServer, Data, payload, 10); len(packet) != minWire {
		t.Fatalf("a limit below the unpadded length gave %d bytes", len(packet))
	}
	if packet, _ = shaped.SealLimit(ClientToServer, Data, payload, 1<<20); len(packet) != 700 {
		t.Fatalf("a limit above MaxDatagramSize gave %d bytes", len(packet))
	}
	for _, faulty := range []int{-5, 0, minWire - 1, MaxDatagramSize + 1, 1 << 30} {
		packet, err := base.WithSizePolicy(fixedPolicy{size: faulty}).Seal(ClientToServer, Data, payload)
		if err != nil || len(packet) < minWire || len(packet) > MaxDatagramSize {
			t.Fatalf("faulty policy result %d was not clamped: %d, %v", faulty, len(packet), err)
		}
		if _, _, err := base.Open(ClientToServer, packet); err != nil {
			t.Fatal(err)
		}
	}
	if packet, _ = base.WithSizePolicy(nil).Seal(ClientToServer, Data, payload); !slices.Contains(wireBuckets[:], len(packet)) {
		t.Fatalf("nil policy did not select the default buckets: %d", len(packet))
	}
	// Legacy codecs ignore the policy.
	v1 := testVersionCodec(t, 7, Version1).WithSizePolicy(fixedPolicy{size: 900})
	if packet := encode(t, v1, Data, payload); len(packet) != len(payload)+Overhead {
		t.Fatalf("v1 envelope used the policy: %d", len(packet))
	}
	v2 := testVersionCodec(t, 7, Version2).WithSizePolicy(fixedPolicy{size: 900})
	for range 20 {
		packet := encode(t, v2, Data, payload)
		if len(packet) > len(payload)+v2Overhead+v2PaddingMax {
			t.Fatalf("v2 envelope used the policy: %d", len(packet))
		}
		if packet, _ = v2.SealLimit(ClientToServer, Data, payload, len(payload)+v2Overhead+3); len(packet) > len(payload)+v2Overhead+3 {
			t.Fatalf("v2 envelope exceeded its limit: %d", len(packet))
		}
	}
}

func TestDefaultSizePolicyBuckets(t *testing.T) {
	policy := DefaultSizePolicy()
	for _, test := range []struct {
		minWire, maxWire int
		allowed          []int
	}{
		{63, MaxDatagramSize, []int{96, 128}},
		{96, MaxDatagramSize, []int{96, 128}},
		{97, MaxDatagramSize, []int{128, 192}},
		{1361, MaxDatagramSize, []int{1452}},
		{63, 100, []int{96}}, // The next bucket does not fit.
		{1300, 1350, nil},    // No bucket in range: minWire plus up to 32 bytes.
		{1330, 1340, nil},    // No bucket in range and less than 32 bytes of room.
		{200, 200, []int{200}},
		{300, 250, []int{300}}, // An empty range returns minWire.
	} {
		seen := make(map[int]int)
		for range 2000 {
			size := policy.TargetSize(ClientToServer, Data, test.minWire, test.maxWire)
			seen[size]++
			if test.allowed != nil {
				if !slices.Contains(test.allowed, size) {
					t.Fatalf("range [%d,%d]: size %d not in %v", test.minWire, test.maxWire, size, test.allowed)
				}
				continue
			}
			if size < test.minWire || size > min(test.maxWire, test.minWire+maxUnbucketedPadding) {
				t.Fatalf("range [%d,%d]: unbucketed size %d out of range", test.minWire, test.maxWire, size)
			}
		}
		if len(test.allowed) == 2 {
			larger := seen[test.allowed[1]]
			if larger < 300 || larger > 700 {
				t.Fatalf("range [%d,%d]: next bucket chosen %d of 2000 times, want about 500", test.minWire, test.maxWire, larger)
			}
		}
		if test.allowed == nil && len(seen) < 5 {
			t.Fatalf("range [%d,%d]: unbucketed sizes barely vary: %v", test.minWire, test.maxWire, seen)
		}
	}
}

func BenchmarkVersion3Seal(b *testing.B) {
	codec, err := NewCodec(bytes.Repeat([]byte{7}, KeySize))
	if err != nil {
		b.Fatal(err)
	}
	payload := make([]byte, 1200)
	for b.Loop() {
		if _, err := codec.Seal(ClientToServer, Data, payload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVersion3Open(b *testing.B) {
	codec, err := NewCodec(bytes.Repeat([]byte{7}, KeySize))
	if err != nil {
		b.Fatal(err)
	}
	packet, err := codec.Seal(ClientToServer, Data, make([]byte, 1200))
	if err != nil {
		b.Fatal(err)
	}
	buf := make([]byte, 0, MaxDatagramSize)
	for b.Loop() {
		if _, _, err := codec.OpenTo(ClientToServer, buf, packet); err != nil {
			b.Fatal(err)
		}
	}
}
