package quic

import "github.com/quic-go/quic-go/internal/udp"

// Cuven: patch 41. SetMaxReceivePacketSize sets how many bytes of each received datagram every socket of this
// process reads: 0 is upstream's 1452, at most 1472 (a 1500-byte IPv4 path). Packets above 1452 arrive only from a
// peer that was told it may send them (Config.MaxPacketSize), and only once this is raised; without it a longer
// datagram is truncated and dropped, as upstream. It takes effect for reads that start after the call.
func SetMaxReceivePacketSize(n int) { udp.SetReadSize(n) }
