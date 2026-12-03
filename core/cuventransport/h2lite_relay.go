package cuventransport

import (
	"context"
	"crypto/tls"
	"net/http"

	"github.com/yujielab/cuven-vpn/core/h2lite"
)

// h2liteRelayConfig is the relay's HTTP/2 opening on h2lite: the reference server's SETTINGS in its order
// (persona.go), except the stream limit, which stays 16 for the unauthenticated bound, and its connection
// WINDOW_UPDATE. Every peer sees these; an authorized carrier's windows are raised afterwards (h2_relay.go).
var h2liteRelayConfig = h2lite.ServerConfig{
	Settings: []h2lite.Setting{
		{ID: h2lite.SettingMaxFrameSize, Value: 1 << 20},
		{ID: h2lite.SettingMaxConcurrentStreams, Value: decoyMaxStreams},
		{ID: h2lite.SettingMaxHeaderListSize, Value: 16704},
		{ID: h2lite.SettingHeaderTableSize, Value: 4096},
		{ID: h2lite.SettingInitialWindowSize, Value: 1 << 20},
		{ID: h2lite.SettingNoRFC7540Priorities, Value: 1},
	},
	ConnWindowUpdate: 1<<20 - 65535,
	// The limit announced above, enforced as announced (a list past it gets 431, as from x/net).
	MaxHeaderListSize: 16704,
	IdleTimeout:       decoyIdleTimeout,
}

// useH2lite makes server serve HTTP/2 with h2lite: net/http still accepts, admits and runs the TLS handshake, then
// hands each h2 connection over, with the same handler and connection context values.
func useH2lite(server *http.Server) {
	server.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){
		"h2": func(_ *http.Server, conn *tls.Conn, handler http.Handler) {
			cfg := h2liteRelayConfig
			cfg.IdleTimeout = decoyIdleTimeout
			cfg.PrefaceTimeout = decoyReadHeaderTimeout
			// net/http's request timeouts; an authorized carrier clears them (h2_relay.go).
			cfg.ReadTimeout, cfg.WriteTimeout = decoyReadTimeout, decoyWriteTimeout
			cfg.BaseContext = context.WithValue(context.Background(), h2ConnKey{},
				&h2ConnState{conn: conn, slot: tcpSlotOf(conn)})
			_ = h2lite.ServeConn(conn, cfg, handler)
		},
	}
}
