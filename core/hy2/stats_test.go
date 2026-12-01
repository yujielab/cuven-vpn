package hy2

import (
	"crypto/tls"
	"testing"
)

func TestWireStats(t *testing.T) {
	server, roots := startAuthServer(t, tls.X25519MLKEM768, "secret")
	client, err := Dial(t.Context(), Config{Address: server.String(), Auth: "secret", RootCAs: roots})
	if err != nil {
		t.Fatal(err)
	}
	sent, received, smoothedRTT, minRTT, ok := client.WireStats()
	if !ok || sent == 0 || received == 0 || smoothedRTT <= 0 || minRTT <= 0 {
		t.Fatalf("WireStats() = %d, %d, %v, %v, %v", sent, received, smoothedRTT, minRTT, ok)
	}
	if got := client.KeyExchange(); got != tls.X25519MLKEM768 {
		t.Fatalf("KeyExchange() = %v, want %v", got, tls.X25519MLKEM768)
	}

	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if afterSent, afterReceived, _, _, ok := client.WireStats(); !ok || afterSent < sent || afterReceived < received {
		t.Fatalf("WireStats() after Close = %d, %d, %v", afterSent, afterReceived, ok)
	}
	if got := client.KeyExchange(); got != tls.X25519MLKEM768 {
		t.Fatalf("KeyExchange() after Close = %v", got)
	}
}
