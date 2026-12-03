//go:build !cuvenstageb

package chrometls

import (
	"crypto/tls"

	"github.com/quic-go/quic-go"
)

// StageBBuilt reports whether this build contains stage B (the cuvenstageb
// tag).
const StageBBuilt = false

// NewStageBCache returns nil: this build has no stage B.
func NewStageBCache(size int) StageBCache { return nil }

func scopeStageBCache(c StageBCache, scope string) StageBCache { return nil }

// stageBDriver refuses: this build has no stage B. A QUIC persona asked to
// run on it fails rather than falling back to uTLS or a stock handshake.
func stageBDriver(QUICOptions) func(*tls.Config) (quic.ClientTLSDriver, error) {
	return func(*tls.Config) (quic.ClientTLSDriver, error) { return nil, errQUICPersona }
}
