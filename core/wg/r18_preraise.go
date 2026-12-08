package wg

import "os"

// r18PreRaise is CUVEN_R18_PRERAISE=1 (lab only, R18 throughput research): a TCP-TERM request stream's receive window
// is raised when the request is sent, not when its 200 arrives. The transport parameters (what a prober sees) do not
// change: the grant is a MAX_STREAM_DATA frame inside the authorized connection. Without it an object larger than
// the advertised 64 KiB stream window waits one more round trip for the rest (the relay holds 200 + 64 KiB until
// the client's raise crosses the path).
var r18PreRaise = os.Getenv("CUVEN_R18_PRERAISE") == "1"
