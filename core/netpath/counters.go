package netpath

// Counters are a transport's cumulative counters for the app's monitor; -1
// means not counted.
type Counters struct {
	PaddingBytesSent, PaddingBytesReceived int64
	CoverBytesSent, CoverBytesReceived     int64
	CarrierReconnects                      int64 // carriers replaced after a failure, in the core
	PathMigrations                         int64 // successful QUIC migrations or HY2 socket swaps
	CarrierFallbacks                       int64 // swaps from HTTPS/3 to TCP
	// CapsulesSent counts envelopes the HTTPS/3 carrier sent as DATAGRAM
	// capsules (too large for a QUIC datagram now), and CapsuleDrops those
	// dropped (no room in the relay's receive window, or over the sender's unsent
	// backlog bound).
	CapsulesSent, CapsuleDrops int64
	// DatagramsSent counts the HTTPS/3 carrier's data envelopes sent as QUIC
	// DATAGRAMs: CapsulesSent/(CapsulesSent+DatagramsSent) is the capsule share.
	DatagramsSent int64
	// SplitPiecesSent and SplitPiecesReceived count Split envelope pieces (DESIGN19 option C: a message too large for
	// a QUIC datagram sent as two datagrams), and SplitIncomplete the pairs given up on receipt (a half missing).
	SplitPiecesSent, SplitPiecesReceived, SplitIncomplete int64
	// LOSSY-1 (NEG fec): repair envelopes and their bytes sent, ARQ retransmissions sent, messages the repairs
	// recovered, repairs the decoder's budget refused, and the current upstream repair level (0: off).
	FECRepairsSent, FECRepairBytes, FECRetransmits, FECRecovered, FECOverBudget, FECLevel int64
}
