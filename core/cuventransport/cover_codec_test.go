package cuventransport

import (
	"bytes"
	"crypto/rand"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// coverRecordingPolicy records the kinds a size policy is asked about.
type coverRecordingPolicy struct {
	mu    sync.Mutex
	kinds map[Kind]int
}

func (p *coverRecordingPolicy) TargetSize(_ Direction, kind Kind, minWire, maxWire int) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.kinds == nil {
		p.kinds = map[Kind]int{}
	}
	p.kinds[kind]++
	return bucketPolicy{}.TargetSize(ClientToServer, kind, minWire, maxWire)
}

func TestCoverEnvelopeBothDirectionsInVersion3(t *testing.T) {
	codec := coverCodec(t, 3, Version3)
	for _, direction := range []Direction{ClientToServer, ServerToClient} {
		for _, body := range [][]byte{{0}, {1, 0, 30, 1, 244, 0, 0, 0, 0}} {
			packet, err := codec.SealLimit(direction, Cover, body, MaxDatagramSize)
			if err != nil {
				t.Fatal(err)
			}
			kind, payload, err := codec.Open(direction, packet)
			if err != nil || kind != Cover || !bytes.Equal(payload, body) {
				t.Fatalf("direction %d: kind %d payload %x err %v", direction, kind, payload, err)
			}
			sealed, err := codec.SealCover(direction, body, 600, MaxDatagramSize)
			if err != nil {
				t.Fatal(err)
			}
			kind, payload, err = codec.Open(direction, sealed)
			if err != nil || kind != Cover || !bytes.Equal(payload, body) {
				t.Fatalf("SealCover direction %d: kind %d payload %x err %v", direction, kind, payload, err)
			}
		}
	}
	// Receivers accept any body length up to MaxPayloadSize and reject 0 and
	// longer ones.
	if packet, err := codec.Seal(ClientToServer, Cover, make([]byte, MaxPayloadSize)); err != nil {
		t.Fatal(err)
	} else if kind, _, err := codec.Open(ClientToServer, packet); err != nil || kind != Cover {
		t.Fatal("full-size cover rejected")
	}
	for _, size := range []int{0, MaxPayloadSize + 1} {
		if _, err := codec.Seal(ClientToServer, Cover, make([]byte, size)); err == nil {
			t.Fatalf("cover body of %d bytes sealed", size)
		}
		if packet := coverSealRaw(t, codec, ClientToServer, Cover, size); packet != nil {
			if _, _, err := codec.Open(ClientToServer, packet); err == nil {
				t.Fatalf("cover body of %d bytes opened", size)
			}
		}
	}
	// SealCover produces bodies of 1 to MaxCoverBody bytes only.
	for _, body := range [][]byte{nil, make([]byte, MaxCoverBody+1)} {
		if _, err := codec.SealCover(ClientToServer, body, 100, MaxDatagramSize); err == nil {
			t.Fatalf("SealCover accepted a body of %d bytes", len(body))
		}
	}
	if _, err := codec.SealCover(Direction(2), []byte{0}, 100, MaxDatagramSize); err == nil {
		t.Fatal("SealCover accepted an invalid direction")
	}
}

// coverSealRaw seals a version 3 envelope whose metadata claims a payload of
// size bytes, bypassing the sender's checks, or returns nil when it does not
// fit.
func coverSealRaw(t *testing.T, c *Codec, direction Direction, kind Kind, size int) []byte {
	t.Helper()
	total := v3Overhead + max(size, 1)
	if total > MaxDatagramSize {
		return nil
	}
	packet := make([]byte, total)
	nonce := packet[:v3NonceSize]
	cleartext := packet[v3NonceSize : total-chacha20poly1305.Overhead]
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	cleartext[0] = byte(kind)
	ts := uint32(time.Now().Unix())
	cleartext[1], cleartext[2], cleartext[3], cleartext[4] = byte(ts>>24), byte(ts>>16), byte(ts>>8), byte(ts)
	cleartext[5], cleartext[6] = byte(size>>8), byte(size)
	c.keys[direction].Seal(cleartext[:0], nonce, cleartext, nil)
	return packet
}

func TestCoverRejectedByVersion1And2(t *testing.T) {
	for _, version := range []Version{Version1, Version2} {
		codec := coverCodec(t, 4, version)
		if _, err := codec.Seal(ClientToServer, Cover, []byte{0}); err == nil {
			t.Fatalf("version %d sealed Cover", version)
		}
		if _, err := codec.SealCover(ClientToServer, []byte{0}, 100, MaxDatagramSize); err == nil {
			t.Fatalf("version %d SealCover succeeded", version)
		}
		var packet []byte
		if version == Version2 {
			var err error
			if packet, err = codec.sealV2(ClientToServer, Cover, []byte{0}, 0); err != nil {
				t.Fatal(err)
			}
		} else {
			packet = make([]byte, headerSize, headerSize+1+chacha20poly1305.Overhead)
			copy(packet, magic)
			packet[kindOffset] = byte(Cover)
			if _, err := rand.Read(packet[nonceStart:headerSize]); err != nil {
				t.Fatal(err)
			}
			packet = codec.keys[ClientToServer].Seal(packet, packet[nonceStart:headerSize], []byte{0}, packet)
		}
		if _, _, err := codec.Open(ClientToServer, packet); err == nil {
			t.Fatalf("version %d opened Cover", version)
		}
	}
}

func TestSealCoverLengthAndPolicyKinds(t *testing.T) {
	policy := &coverRecordingPolicy{}
	codec := coverCodec(t, 5, Version3).WithSizePolicy(policy)
	for _, body := range [][]byte{{0}, make([]byte, 9), make([]byte, MaxCoverBody)} {
		for _, dataLen := range []int{0, 1, 60, 500, 1312, 5000} {
			for _, maxWire := range []int{len(body) + v3Overhead, 200, 600, 1300, MaxDatagramSize, 4000} {
				packet, err := codec.SealCover(ServerToClient, body, dataLen, maxWire)
				if err != nil {
					t.Fatal(err)
				}
				limit := min(maxWire, MaxDatagramSize)
				if len(packet) < len(body)+v3Overhead || len(packet) > limit {
					t.Fatalf("body %d dataLen %d maxWire %d: %d bytes", len(body), dataLen, maxWire, len(packet))
				}
				// Sized as Data of max(dataLen, len(body)) bytes where it fits.
				if asData := max(dataLen, len(body)) + v3Overhead; asData <= limit && len(packet) < asData {
					t.Fatalf("dataLen %d maxWire %d: %d bytes, shorter than Data", dataLen, maxWire, len(packet))
				}
			}
		}
		if _, err := codec.SealCover(ServerToClient, body, 100, len(body)+v3Overhead-1); err == nil {
			t.Fatal("SealCover exceeded maxWire")
		}
	}
	for range 50 {
		if _, err := codec.Seal(ClientToServer, Cover, []byte{0}); err != nil {
			t.Fatal(err)
		}
		if _, err := codec.Seal(ClientToServer, Data, wireGuardData(1)); err != nil {
			t.Fatal(err)
		}
		if _, err := codec.Seal(ClientToServer, Probe, make([]byte, TokenSize)); err != nil {
			t.Fatal(err)
		}
	}
	policy.mu.Lock()
	defer policy.mu.Unlock()
	for kind := range policy.kinds {
		if kind < Data || kind > ProbeAck {
			t.Fatalf("size policy saw kind %d", kind)
		}
	}
	if policy.kinds[Data] == 0 || policy.kinds[Probe] == 0 {
		t.Fatalf("policy calls %v", policy.kinds)
	}
}

// An older receiver handles only the kinds it knows and drops the rest after
// authentication; the client's receive loop and the relay's forward loop work
// that way, so a Cover envelope never reaches WireGuard.
func TestCoverDroppedByKindSwitch(t *testing.T) {
	codec := coverCodec(t, 6, Version3)
	packet, err := codec.SealCover(ServerToClient, []byte{0}, 1312, MaxDatagramSize)
	if err != nil {
		t.Fatal(err)
	}
	kind, payload, err := codec.Open(ServerToClient, packet)
	if err != nil {
		t.Fatal(err)
	}
	delivered := false
	switch kind {
	case Data, Probe, ProbeAck:
		delivered = true
	}
	if delivered || isWireGuardFrame(payload) {
		t.Fatal("cover would reach WireGuard")
	}
}

func TestRawRelayIgnoresCover(t *testing.T) {
	r, upstream := newTestRelay(t, RelayConfig{Key: bytes.Repeat([]byte{7}, KeySize)})
	codec := coverCodec(t, 7, Version3)
	now := time.Now()
	source := netip.MustParseAddrPort("10.0.0.1:40000")
	// From an address without a session: no session, no nonce.
	for _, body := range [][]byte{{0}, wireGuardData(1), transportData(1, 0)} {
		r.deliver(now, source, encode(t, codec, Cover, body))
	}
	if len(r.peers) != 0 || r.fresh.size() != 0 || r.sessionProbes.size() != 0 {
		t.Fatalf("cover created state: %d peers, %d nonces", len(r.peers), r.fresh.size())
	}
	// From a session: nothing forwarded, no nonce, no activity.
	client := localSocket(t)
	confirmSession(t, r, upstream, client, codec, now)
	peer := r.peers[socketAddr(client)]
	active, nonces := peer.lastActive, r.fresh.size()
	r.deliver(now.Add(time.Second), socketAddr(client), encode(t, codec, Cover, transportData(1, 5)))
	expectSilence(t, upstream, "relay forwarded cover to WireGuard")
	if peer.lastActive != active || r.fresh.size() != nonces {
		t.Fatal("cover touched session state")
	}
}

func coverCodec(t *testing.T, value byte, version Version) *Codec {
	t.Helper()
	codec, err := NewCodecVersion(bytes.Repeat([]byte{value}, KeySize), version)
	if err != nil {
		t.Fatal(err)
	}
	return codec
}
