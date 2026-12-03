package cuventransport

import (
	"bytes"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

// ringKey returns a distinct valid key for each n.
func ringKey(n int) []byte {
	key := bytes.Repeat([]byte{0x5a}, KeySize)
	key[0], key[1] = byte(n), byte(n>>8)
	return key
}

func ringKeys(ns ...int) [][]byte {
	keys := make([][]byte, len(ns))
	for i, n := range ns {
		keys[i] = ringKey(n)
	}
	return keys
}

func TestNewKeyRingLimits(t *testing.T) {
	empty, err := NewKeyRing(nil)
	if err != nil || empty.Len() != 0 {
		t.Fatalf("empty ring: %v", err)
	}
	if (&KeyRing{}).Len() != 0 || (&KeyRing{}).lookupH3("/") != nil {
		t.Fatal("zero ring accepts a key")
	}
	many := make([][]byte, MaxHTTPS3RelayKeys+1)
	for i := range many {
		many[i] = ringKey(i)
	}
	ring, err := NewKeyRing(many[:MaxHTTPS3RelayKeys])
	if err != nil || ring.Len() != MaxHTTPS3RelayKeys {
		t.Fatalf("256 keys: %v", err)
	}
	for name, keys := range map[string][][]byte{
		"257 keys":  many,
		"short key": {ringKey(1)[:31]},
		"zero key":  {make([]byte, KeySize)},
		"duplicate": ringKeys(1, 2, 1),
	} {
		if _, err := NewKeyRing(keys); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

func TestNewKeyRingCopiesKeys(t *testing.T) {
	keys := ringKeys(1)
	ring, err := NewKeyRing(keys)
	if err != nil {
		t.Fatal(err)
	}
	clear(keys[0])
	entry := ring.lookupH3(ConnectUDPPathForKey(ringKey(1)))
	if entry == nil || ring.lookupH2(StreamPathForKey(ringKey(1))) != entry {
		t.Fatal("key has no routes")
	}
	if key, ok := entry.copyKey(); !ok || !bytes.Equal(key, ringKey(1)) {
		t.Fatal("ring shares the caller's key bytes")
	}
}

func TestKeyRingReplace(t *testing.T) {
	ring, err := NewKeyRing(ringKeys(1, 2))
	if err != nil {
		t.Fatal(err)
	}
	removedEntry := ring.lookupH3(ConnectUDPPathForKey(ringKey(1)))
	keptEntry := ring.lookupH3(ConnectUDPPathForKey(ringKey(2)))
	var ended, keptEnded atomic.Int32
	if _, ok := removedEntry.join(0, func() { ended.Add(1) }); !ok {
		t.Fatal("join refused")
	}
	if _, ok := keptEntry.join(0, func() { keptEnded.Add(1) }); !ok {
		t.Fatal("join refused")
	}

	added, removed, err := ring.Replace(ringKeys(2, 3))
	if err != nil || added != 1 || removed != 1 || ring.Len() != 2 || ring.generation != 1 {
		t.Fatalf("Replace: added %d, removed %d, %v", added, removed, err)
	}
	if ring.lookupH3(ConnectUDPPathForKey(ringKey(2))) != keptEntry || keptEntry.ctx.Err() != nil || keptEnded.Load() != 0 {
		t.Fatal("kept key lost its entry or its session")
	}
	if ring.lookupH3(ConnectUDPPathForKey(ringKey(1))) != nil || ring.lookupH2(StreamPathForKey(ringKey(1))) != nil {
		t.Fatal("removed key still routes")
	}
	if removedEntry.ctx.Err() == nil || ended.Load() != 1 {
		t.Fatal("removed key's session continues")
	}
	if _, ok := removedEntry.copyKey(); ok {
		t.Fatal("removed key not cleared")
	}
	if _, ok := removedEntry.join(0, func() {}); ok {
		t.Fatal("joined a removed key")
	}
	if ring.lookupH3(ConnectUDPPathForKey(ringKey(3))) == nil {
		t.Fatal("added key has no route")
	}

	// A failed Replace changes nothing.
	for _, keys := range [][][]byte{ringKeys(4, 4), {ringKey(5), make([]byte, KeySize)}} {
		if _, _, err := ring.Replace(keys); err == nil {
			t.Fatal("accepted invalid keys")
		}
	}
	if ring.Len() != 2 || ring.lookupH3(ConnectUDPPathForKey(ringKey(2))) != keptEntry || keptEntry.ctx.Err() != nil || ring.generation != 1 {
		t.Fatal("failed Replace changed the ring")
	}

	// Replacing with no keys ends every session.
	if _, removed, err := ring.Replace(nil); err != nil || removed != 2 || ring.Len() != 0 || keptEnded.Load() != 1 {
		t.Fatalf("emptying the ring: removed %d, %v", removed, err)
	}
}

func TestKeyEntrySessionLimit(t *testing.T) {
	ring, err := NewKeyRing(ringKeys(1))
	if err != nil {
		t.Fatal(err)
	}
	entry := ring.lookupH3(ConnectUDPPathForKey(ringKey(1)))
	var ends [4]atomic.Int32
	leave0, _ := entry.join(2, func() { ends[0].Add(1) })
	entry.join(2, func() { ends[1].Add(1) })
	entry.join(2, func() { ends[2].Add(1) })
	if ends[0].Load() != 1 || ends[1].Load() != 0 || ends[2].Load() != 0 {
		t.Fatal("the third session did not end the oldest")
	}
	leave0() // The evicted session leaves after it ended.
	entry.join(2, func() { ends[3].Add(1) })
	if ends[1].Load() != 1 || ends[2].Load() != 0 || ends[3].Load() != 0 {
		t.Fatal("the fourth session did not end the oldest remaining one")
	}

	unlimited, err := NewKeyRing(ringKeys(2))
	if err != nil {
		t.Fatal(err)
	}
	entry = unlimited.lookupH2(StreamPathForKey(ringKey(2)))
	var endedAny atomic.Int32
	for range 100 {
		leave, ok := entry.join(0, func() { endedAny.Add(1) })
		if !ok {
			t.Fatal("join refused")
		}
		defer leave()
	}
	if endedAny.Load() != 0 {
		t.Fatal("limit 0 ended a session")
	}
}

// A relay's ring can be replaced while it serves: sessions of kept keys
// continue, sessions of removed keys end within a second, and new keys are
// accepted at once.
func TestKeyRingReplaceWhileServing(t *testing.T) {
	ring, err := NewKeyRing(ringKeys(1, 2))
	if err != nil {
		t.Fatal(err)
	}
	f := startHTTPS3Relay(t, RelayConfig{KeyRing: ring}, HTTPS3Options{})
	removed := newH3Client(t, f.mustDial(t))
	removedStream, removedCodec := authorize(t, removed, ringKey(1))
	exchangeProbe(t, removedStream, removedCodec)
	kept := newH3Client(t, f.mustDial(t))
	keptStream, keptCodec := authorize(t, kept, ringKey(2))
	exchangeProbe(t, keptStream, keptCodec)

	if _, _, err := ring.Replace(ringKeys(2, 3)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-removed.conn.Context().Done():
	case <-time.After(time.Second):
		t.Fatal("the removed key's session continues")
	}
	exchangeProbe(t, keptStream, keptCodec)
	added := newH3Client(t, f.mustDial(t))
	addedStream, addedCodec := authorize(t, added, ringKey(3))
	exchangeProbe(t, addedStream, addedCodec)
	again := newH3Client(t, f.mustDial(t))
	authorization, err := HTTPS3Authorization(ringKey(1), again.conn.ConnectionState().TLS)
	if err != nil {
		t.Fatal(err)
	}
	if _, status := connectUDP(t, again, ConnectUDPPathForKey(ringKey(1)), authorization); status != http.StatusNotFound {
		t.Fatalf("removed key got HTTP %d", status)
	}
}

// MaxSessionsPerKey 2: a third session of a key ends its oldest; zero is
// unlimited.
func TestMaxSessionsPerKey(t *testing.T) {
	for _, limit := range []int{2, 0} {
		f := startHTTPS3Relay(t, RelayConfig{Key: ringKey(1), MaxSessionsPerKey: limit}, HTTPS3Options{})
		var clients []*h3Client
		var streams []*http3.RequestStream
		var codecs []*Codec
		for range 3 {
			client := newH3Client(t, f.mustDial(t))
			stream, codec := authorize(t, client, ringKey(1))
			exchangeProbe(t, stream, codec)
			clients, streams, codecs = append(clients, client), append(streams, stream), append(codecs, codec)
		}
		select {
		case <-clients[0].conn.Context().Done():
			if limit == 0 {
				t.Fatal("limit 0 ended a session")
			}
		case <-time.After(time.Second):
			if limit != 0 {
				t.Fatal("the oldest session continues beyond the limit")
			}
		}
		for i := 1; i < 3; i++ {
			exchangeProbe(t, streams[i], codecs[i])
		}
	}
	if err := ServeHTTPS3Relay(t.Context(), localSocket(t), newTestCertificate(t).server,
		RelayConfig{Key: ringKey(1), Upstream: socketAddr(localSocket(t)), MaxSessionsPerKey: -1}, HTTPS3Options{}); err == nil {
		t.Fatal("negative MaxSessionsPerKey accepted")
	}
}

// An HTTPS relay accepts 256 keys, from Key and Keys or from a ring, while a
// raw UDP relay refuses 33 and any ring.
func TestHTTPSRelayKeyLimits(t *testing.T) {
	keys := make([][]byte, MaxHTTPS3RelayKeys)
	for i := range keys {
		keys[i] = ringKey(i)
	}
	f := startHTTPS3Relay(t, RelayConfig{Key: keys[0], Keys: keys[1:]}, HTTPS3Options{})
	client := newH3Client(t, f.mustDial(t))
	stream, codec := authorize(t, client, keys[255])
	exchangeProbe(t, stream, codec)
	cert := newTestCertificate(t)
	upstream := socketAddr(localSocket(t))
	if err := ServeHTTPS3Relay(t.Context(), localSocket(t), cert.server,
		RelayConfig{Keys: append(keys, ringKey(256)), Upstream: upstream}, HTTPS3Options{}); err == nil {
		t.Fatal("257 keys accepted")
	}
	ring, err := NewKeyRing(keys[:1])
	if err != nil {
		t.Fatal(err)
	}
	if err := ServeHTTPS3Relay(t.Context(), localSocket(t), cert.server,
		RelayConfig{Key: keys[1], KeyRing: ring, Upstream: upstream}, HTTPS3Options{}); err == nil {
		t.Fatal("a ring and other keys accepted")
	}
	if err := ServeRelay(t.Context(), localSocket(t), RelayConfig{Keys: keys[:33], Upstream: upstream}); err == nil {
		t.Fatal("raw UDP accepted 33 keys")
	}
	if err := ServeRelay(t.Context(), localSocket(t), RelayConfig{KeyRing: ring, Upstream: upstream}); err == nil {
		t.Fatal("raw UDP accepted a ring")
	}
}
