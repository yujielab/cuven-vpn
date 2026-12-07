package main

import (
	"errors"
	"flag"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// DESIGN19 §2.2 COST, relay side: the relay's socket batching (cuventransport.RelaySocketBatch, udpbatch.go). The
// raw UDP listener, each session's WireGuard socket and the client-bound writes move many datagrams per system call
// (recvmmsg, sendmmsg), send runs of equal-size datagrams as one UDP GSO write and receive with UDP GRO, wherever
// the kernel supports them; elsewhere they fall back to one datagram per call. No position is negotiated: the wire
// bytes are the same. All on by default.
func init() {
	registerRelayExtension(relayExtension{
		name: "batch",
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			batch := fs.Bool("udp-batch", true, "read and write many UDP datagrams per system call (recvmmsg, "+
				"sendmmsg) on the raw UDP listener and the WireGuard sockets; Linux only, else one per call")
			gso := fs.Bool("udp-gso", true, "with -udp-batch, send runs of equal-size datagrams as one UDP GSO "+
				"write where the kernel supports it (Linux 4.18+), falling back per socket")
			gro := fs.Bool("udp-gro", true, "with -udp-batch, receive coalesced datagrams with UDP GRO on the raw "+
				"UDP listener where the kernel supports it (Linux 5.0+)")
			size := fs.Int("udp-batch-size", 32, "with -udp-batch, datagrams per batch on the listener, 1 to 256 "+
				"(each session's WireGuard socket uses a quarter, at least 4)")
			return func(_ *cuventransport.Negotiation, _ bool) error {
				if *size < 1 || *size > 256 {
					return errors.New("-udp-batch-size must be 1 to 256")
				}
				cuventransport.RelaySocketBatch = cuventransport.SocketBatchConfig{
					Batch: *batch, GSO: *batch && *gso, GRO: *batch && *gro, Size: *size,
				}
				return nil
			}
		},
	})
}
