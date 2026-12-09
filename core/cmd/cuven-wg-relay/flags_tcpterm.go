package main

import (
	"flag"
	"fmt"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

func init() {
	registerRelayExtension(relayExtension{
		name: "tcp-termination",
		bits: []cuventransport.NegBit{cuventransport.NegTrm},
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("tcp-termination", false, "with -https3 (实验性): terminate the TCP connections of "+
				"标准模式 clients that ask for it (NEG trm) on CONNECT streams, dialing their destinations from "+
				"this host; offered only when -upstream is a loopback address, so the WireGuard server's host "+
				"sees nothing new (docs/roadmap/TCP-TERM.md)")
			cc := fs.String("tcp-termination-cc", cuventransport.TCPTermDestinationCC, "with -tcp-termination: the "+
				"congestion control of the relay's TCP connections to destinations (\"\" keeps the system default)")
			buffer := fs.Int("tcp-termination-buffer", int(cuventransport.TCPTermCopyBuffer.Load()), "with -tcp-termination: "+
				"each direction's copy buffer in bytes (4096 to 1048576)")
			readAhead := fs.Bool("tcp-termination-readahead", false, "with -tcp-termination (实验性, Solomon CPU): "+
				"read each stream's upload through quic-go patch 44's read-ahead, so one read takes every DATA frame "+
				"that has arrived and the destination gets one write per batch; the bytes on the wire do not change")
			return func(n *cuventransport.Negotiation, https bool) error {
				if *buffer < 4<<10 || *buffer > 1<<20 {
					return fmt.Errorf("-tcp-termination-buffer %d: want 4096 to 1048576", *buffer)
				}
				cuventransport.TCPTermDestinationCC = *cc
				cuventransport.TCPTermCopyBuffer.Store(int64(*buffer))
				cuventransport.TCPTermReadAhead.Store(*readAhead)
				if *on && https {
					n.Offer = n.Offer.With(cuventransport.NegTrm)
				}
				return nil
			}
		},
	})
}
