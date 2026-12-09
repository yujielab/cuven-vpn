package main

import (
	"flag"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// -browser-answer (实验性, off by default) answers a CONNECT-UDP request in one flight of 2 datagrams, sized like the
// decoy's answer to a browser's GET for its front page (cuventransport/browser_answer.go), instead of 5 or 6. The
// client's half is the browser flight (CUVEN_BROWSER_FLIGHT=1). It offers no NEG position: an older client gets the
// same answer in fewer datagrams.
func init() {
	registerRelayExtension(relayExtension{
		name: "browser-answer",
		register: func(fs *flag.FlagSet) func(*cuventransport.Negotiation, bool) error {
			on := fs.Bool("browser-answer", false, "(实验性) answer a CONNECT-UDP request with 2 datagrams sized like "+
				"the decoy's answer to a browser (the stealth cell's browser flight)")
			return func(_ *cuventransport.Negotiation, _ bool) error {
				cuventransport.BrowserAnswerAll.Store(*on)
				return nil
			}
		},
	})
}
