package wg

import (
	"context"
	"testing"
	"time"
)

func TestWireStats(t *testing.T) {
	for _, https3 := range []bool{true, false} {
		name := "UDP"
		if https3 {
			name = "HTTPS3"
		}
		t.Run(name, func(t *testing.T) {
			env := newTestEnv(t, https3, 0)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			client, err := Open(ctx, env.cfg, 1280)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()

			sent, received, smoothedRTT, minRTT, ok := client.WireStats()
			curve := client.KeyExchange()
			if !https3 {
				if ok || sent != 0 || received != 0 || smoothedRTT != 0 || minRTT != 0 || curve != 0 {
					t.Fatalf("plain UDP: WireStats() = %d, %d, %v, %v, %v; KeyExchange() = %v",
						sent, received, smoothedRTT, minRTT, ok, curve)
				}
				return
			}
			if !ok || sent == 0 || received == 0 || curve == 0 {
				t.Fatalf("HTTPS/3: WireStats() = %d, %d, %v, %v, %v; KeyExchange() = %v",
					sent, received, smoothedRTT, minRTT, ok, curve)
			}
		})
	}
}

func TestWireStatsWithoutRelay(t *testing.T) {
	var tunnel Tunnel
	if _, _, _, _, ok := tunnel.WireStats(); ok {
		t.Fatal("WireStats() measured a tunnel without a relay")
	}
	if curve := tunnel.KeyExchange(); curve != 0 {
		t.Fatalf("KeyExchange() = %v without a relay", curve)
	}
}

func TestDataReportAtOff(t *testing.T) {
	var tun Tunnel
	if r := tun.DataReport(); r != (DataReport{}) {
		t.Fatalf("report without obfuscation: %+v", r)
	}
}
