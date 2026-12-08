package cuventransport

import "github.com/yujielab/cuven-vpn/core/rome/exp"

// expEgressCC is the relay's switch for the TCP congestion control of its sockets toward destinations (rome-page,
// off by default): egress-cc=<name> (bbr, cubic, ...), or egress-cc alone for bbr, as Solomon's TCP-TERM sets
// TCPTermDestinationCC. It matters when the destination is far or lossy: the response's leg into the relay then
// starts and recovers as BBR does. Go already sets TCP_NODELAY on every TCP socket, so a flow's first request
// bytes leave at once. Best effort, on Linux only: a kernel without the module keeps its default.
const expEgressCC = "egress-cc"

// romeEgressCC is the congestion control the switch names, or "" when it is off.
func romeEgressCC() string {
	v, ok := exp.Value(expEgressCC)
	if !ok {
		return ""
	}
	if v == "" {
		return "bbr"
	}
	return v
}
