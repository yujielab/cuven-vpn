package cuventransport

// P6 for LOSSY-1 (docs/research/solomon-security-review.md, M2): a session that numbers its Data messages (fec, and
// ord's ordered release) resends a lost one when the peer NACKs it and covers it with repairs, while cover went as a
// plain Cover envelope that nobody resends. An observer who drops a few packets saw a size-matched resend about one
// RTT later after some drops of data and never after a drop of cover. With cover messages on, a cover envelope that
// Send would number (it fits a SeqData envelope and, under ord, is longer than ReliableMin) goes as a numbered
// SeqData of the same length instead: repaired, NACKed, resent and, under ord, released in order like data. Its
// message is asData zero bytes; the leading zero is no WireGuard message type, and the receiving session drops it
// before delivery (an older peer delivers it, and WireGuard drops it as an unknown type). Only the carrier sessions
// turn it on: UDP-TERM's flows carry arbitrary datagrams, which may start with a zero.

// fecCoverMax bounds a cover message (the largest Data message a SeqData envelope carries).
const fecCoverMax = MaxPayloadSize

// SetCoverMessages turns cover messages on for this session (before any traffic; carrier sessions only).
func (s *FECSession) SetCoverMessages(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.coverMsgs = on
}

// SendCover sends a cover message sized as a Data message of asData bytes as Send would send that message. It
// reports false, sending nothing, when cover messages are off or Send would not number such a message: the caller
// then sends a Cover envelope as usual, the path such a Data message takes too.
func (s *FECSession) SendCover(asData int) bool {
	s.mu.Lock()
	on := s.coverMsgs
	s.mu.Unlock()
	if !on || !coverFollowsData.Load() || asData <= 0 || asData > fecCoverMax {
		return false
	}
	msg := make([]byte, asData) // all zero: a leading 0 marks cover (isCoverMessage)
	return s.Send(msg)
}

// isCoverMessage reports whether msg is a cover message of a session with cover messages on.
func (s *FECSession) isCoverMessage(msg []byte) bool {
	return s.coverMsgs && len(msg) > 0 && msg[0] == 0
}

// withoutCover wraps deliver so that cover messages are dropped (cover messages on), or returns it as it is.
func (s *FECSession) withoutCover(deliver func([]byte)) func([]byte) {
	if !s.coverMsgs {
		return deliver
	}
	return func(m []byte) {
		if !s.isCoverMessage(m) {
			deliver(m)
		}
	}
}
