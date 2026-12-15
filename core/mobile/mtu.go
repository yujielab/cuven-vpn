package mobile

import (
	"strconv"

	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// romeExpTunMTU (tun-mtu=N, rome-mtu, off by default) is the TUN MTU TunnelMTU gives Rome, 1280 to 9000. Rome
// terminates TCP in core/tunnel's netstack, so a larger MTU only makes the device's segments larger (fewer packets
// for the netstack: about −14 to −27 % CPU-s/GB at 1280 → 9000, docs/research/rome-goodput.md §9.4); UDP payloads
// over carrier Q's datagram room still arrive, in DATAGRAM capsules, and exp:fit keeps the device's QUIC probes
// within the room.
const romeExpTunMTU = "tun-mtu"

// TunnelMTU is the MTU the app gives the packet tunnel interface for protocol (ProtocolRome or ProtocolSolomon)
// and passes to StartRome or StartWireGuard. The app reads it before it applies the tunnel's network settings,
// after SetRomeExperiments. It is 1280 unless an experiment for that protocol sets another value.
func TunnelMTU(protocol string) int64 {
	quiet()
	if protocol == ProtocolRome {
		if v, ok := exp.Value(romeExpTunMTU); ok {
			if n, err := strconv.Atoi(v); err == nil && n >= minMTU && n <= maxMTU {
				return int64(n)
			}
		}
	}
	return minMTU
}
