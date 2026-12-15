package rome

// Early flow data (ROME-v1 §8.3; R18 experiments early-flows and early-gate).
//
// A 0-RTT flight can be recorded and sent again by anyone on the path. The relay accepts a ticket once (UsedTickets),
// so of the original and its copies at most one is served; but the copy can be the one served, while the client,
// refused, logs in again and asks for its flows again. What a flow sends before the handshake completes may
// therefore reach its destination twice, on two connections. That is harmless for exactly two things: nothing at
// all (the CONNECT alone: the destination sees one more TCP connection open and close, which a retransmitted SYN or
// TCP Fast Open, RFC 7413 §2.1 and §6.3, already do to it), and a TLS ClientHello, which changes nothing at the
// destination: a second handshake starts that only the holder of the hello's key share can finish (the reason RFC
// 7413 names TLS as a use that tolerates duplicated SYN data). Everything else waits for the handshake: an HTTP
// request, a TLS 1.3 client's own early data (the records after the hello), any other protocol's first bytes.

// MaxEarlyFlowData is the most optimistic data a flow may carry in a 0-RTT flight (§8.3).
const MaxEarlyFlowData = 16 << 10

// ClientHelloLen returns how many of b's leading bytes, the first bytes of a TCP flow's uplink, are a TLS record
// holding a ClientHello and nothing after it; 0 when b does not start with one, when fewer than nine bytes are there
// to tell, or when the record is larger than MaxEarlyFlowData. The record need not be complete in b. A ClientHello
// split over several records counts up to the end of its first record.
func ClientHelloLen(b []byte) int {
	const (
		recordHandshake = 0x16
		typeClientHello = 0x01
	)
	if len(b) < 9 || b[0] != recordHandshake || b[1] != 0x03 || b[2] > 0x04 || b[5] != typeClientHello {
		return 0
	}
	record := int(b[3])<<8 | int(b[4])
	message := int(b[6])<<16 | int(b[7])<<8 | int(b[8])
	// A hello has at least a version, a random and three length fields; the record holds the hello or its first
	// part, never another message behind it.
	if message < 38 || record < 4 || record > 4+message || 5+record > MaxEarlyFlowData {
		return 0
	}
	return 5 + record
}
