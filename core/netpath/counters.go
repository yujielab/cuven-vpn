package netpath

// Counters are a transport's cumulative counters for the app's monitor; -1
// means not counted.
type Counters struct {
	PaddingBytesSent, PaddingBytesReceived int64
	CoverBytesSent, CoverBytesReceived     int64
	CarrierReconnects                      int64 // carriers replaced after a failure, in the core
	PathMigrations                         int64 // successful QUIC migrations or HY2 socket swaps
	CarrierFallbacks                       int64 // swaps from HTTPS/3 to TCP
}
