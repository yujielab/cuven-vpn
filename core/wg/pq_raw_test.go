package wg

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestRawUDPPostQuantum runs a WireGuard tunnel over raw UDP with 后量子前向安全 on (DESIGN15 I12a): the carrier
// runs on a session key from the exchange, never on the static key.
func TestRawUDPPostQuantum(t *testing.T) {
	env := newTestEnv(t, false, 0)
	cfg := env.cfg
	cfg.RawUDPPostQuantum = true
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	client, err := Open(ctx, cfg, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	assertPacketRoundTrip(t, ctx, client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	ac := client.mgr.current.Load()
	if ac == nil || !ac.codec.PQSession() {
		t.Fatal("the raw UDP carrier does not run on a post-quantum session key")
	}
	// The relay knows the session key only at this address, so the carrier is replaced, never moved.
	if err := ac.conn.migrate(ctx, client.mgr.currentHint()); !errors.Is(err, errPQNoMigration) {
		t.Fatalf("migrate: %v", err)
	}
}

// TestRawUDPPostQuantumFailsClosed: a relay that never answers PQInit (as every relay before WP-PQ does, since
// they refuse kind 5) gets no other packet from the client, and Open fails with ErrPostQuantumUnavailable.
func TestRawUDPPostQuantumFailsClosed(t *testing.T) {
	env := newTestEnv(t, false, 0)
	// A front that drops every envelope large enough to be a PQInit and counts what it passes on.
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer front.Close()
	relay := net.UDPAddrFromAddrPort(env.relayAddr)
	var passed, dropped atomic.Int64
	go func() {
		var buf [2048]byte
		for {
			n, _, err := front.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				return
			}
			if n >= cuventransport.PQInitSize {
				dropped.Add(1)
				continue
			}
			passed.Add(1)
			_, _ = front.WriteToUDP(buf[:n], relay)
		}
	}()
	cfg := env.cfg
	cfg.Endpoint = front.LocalAddr().String()
	cfg.RawUDPPostQuantum = true
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	client, err := Open(ctx, cfg, 1280)
	if err == nil {
		client.Close()
		t.Fatal("tunnel opened without a post-quantum exchange")
	}
	if !errors.Is(err, ErrPostQuantumUnavailable) {
		t.Fatalf("Open: %v, want ErrPostQuantumUnavailable", err)
	}
	if dropped.Load() == 0 {
		t.Fatal("the client sent no PQInit")
	}
	if n := passed.Load(); n != 0 {
		t.Fatalf("the client sent %d other packets before a post-quantum key existed", n)
	}
}

// TestRawUDPPostQuantumLostAck: the relay's first PQAck is lost; the client retransmits the same PQInit, the relay
// answers with the same PQAck, and the tunnel opens on the agreed key.
func TestRawUDPPostQuantumLostAck(t *testing.T) {
	env := newTestEnv(t, false, 0)
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer front.Close()
	back, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer back.Close()
	relay := net.UDPAddrFromAddrPort(env.relayAddr)
	var client atomic.Pointer[net.UDPAddr]
	go func() { // client → relay
		var buf [2048]byte
		for {
			n, from, err := front.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			client.Store(from)
			_, _ = back.WriteToUDP(buf[:n], relay)
		}
	}()
	var acks atomic.Int64
	go func() { // relay → client, dropping the first PQAck-sized envelope
		var buf [2048]byte
		for {
			n, _, err := back.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			if n >= cuventransport.PQAckSize && acks.Add(1) == 1 {
				continue
			}
			if to := client.Load(); to != nil {
				_, _ = front.WriteToUDP(buf[:n], to)
			}
		}
	}()
	cfg := env.cfg
	cfg.Endpoint = front.LocalAddr().String()
	cfg.RawUDPPostQuantum = true
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	tunnel, err := Open(ctx, cfg, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	assertPacketRoundTrip(t, ctx, tunnel, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	if acks.Load() < 2 {
		t.Fatalf("%d PQAcks; the first was dropped, so the exchange needs two", acks.Load())
	}
}
