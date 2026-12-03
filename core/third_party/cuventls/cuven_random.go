package cuventls

import "errors"

// Cuven: applyClientRandom sets client_random from Config.ClientRandom
// (DESIGN14 P3's Mirage token) and recomputes the PSK binders over the final
// hello.
func applyClientRandom(hello *clientHelloMsg, session *SessionState, binderKey []byte, hook func([]byte) ([]byte, error)) error {
	hello.random = make([]byte, 32)
	// The whole message as built, random zeroed; its PSK binders (if any) are
	// stale and recomputed below, so the hook must ignore everything from the
	// binders on (mirage.Digest does).
	transcript, err := hello.marshal()
	if err != nil {
		return err
	}
	random, err := hook(append([]byte(nil), transcript...))
	if err != nil || len(random) != 32 {
		return errors.New("tls: ClientRandom failed")
	}
	copy(hello.random, random)
	if len(hello.pskIdentities) == 0 {
		return nil
	}
	suite := cipherSuiteTLS13ByID(session.cipherSuite)
	if suite == nil {
		return errors.New("tls: internal error: no cipher suite for the session")
	}
	return computeAndUpdatePSK(hello, binderKey, suite.hash.New(), suite.finishedHash)
}
