package enrollclient

import "time"

// The time limits of §5.6.
const (
	// overallTimeout bounds one Enroll call, retries included.
	overallTimeout = 30 * time.Second
	// dialTimeout bounds each connection attempt, QUIC and TCP alike.
	dialTimeout = 6 * time.Second
	// helloTimeout bounds the hello request.
	helloTimeout = 5 * time.Second
	// enrollTimeout bounds the enroll request.
	enrollTimeout = 15 * time.Second
)
