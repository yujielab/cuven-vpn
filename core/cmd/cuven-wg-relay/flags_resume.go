package main

import (
	"flag"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// DESIGN19 LOSSY-5 / REL-4 part 2's relay flag (default on): -careful-resume remembers each client key's last healthy
// downlink window in memory and resumes it, carefully, when that client reconnects from the same address prefix or
// migrates within it (cuventransport/careful_resume_relay.go). No wire change. HTTPS/3 sessions only.
func init() {
	registerRelayExtension(relayExtension{
		name: "careful-resume",
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("careful-resume", true, "with -https3: after a reconnect or migration from the same address "+
				"prefix, resume the client's last downlink window (half of it, paced, validated, retreating on loss) "+
				"instead of slow start; in memory only, 5 minutes")
			return func(*cuventransport.Negotiation, bool) error {
				cuventransport.SetRelayCarefulResume(*on)
				return nil
			}
		},
	})
}
