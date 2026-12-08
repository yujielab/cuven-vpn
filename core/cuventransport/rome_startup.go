package cuventransport

import (
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// Rome's startup switch on the relay (rome-goodput; core/rome/exp, off by default):
//
//   - cc-resume: careful resume of a carrier Q session's downlink (DESIGN19 LOSSY-5, careful_resume_relay.go, as
//     Solomon's sessions get it): the relay remembers, per user and keyed digest of the client's address prefix, in
//     memory for relayResumeTTL, the largest downlink window it sampled while delivering and the smoothed RTT. A
//     new connection of the same user from the same prefix jumps to half that window, paced over the new smoothed
//     RTT, once its first RTT sample is within a factor of two of the remembered one, and retreats to half of what
//     was delivered on a loss in the unvalidated flight (draft-ietf-tsvwg-careful-resume; the fork's BBRv1 takes it).
//     A new prefix, a longer or much shorter RTT, or a loss before the jump starts cold. No wire change.
const romeExpCCResume = "cc-resume"

// romeResumeKey is the memory's key for a Rome user, apart from Solomon's client keys.
func romeResumeKey(u *romeUser) []byte { return append([]byte("rome-user:"), u.id[:]...) }

// armRomeResume starts careful resume for an admitted carrier Q connection, after its sender is installed (patch
// 19's install restarts the controller, which would drop an armed resume).
func (s *RomeServer) armRomeResume(rc *romeConn) {
	if !exp.On(romeExpCCResume) || rc.quic == nil || rc.session == nil || rc.session.user == nil {
		return
	}
	startRelayResume(rc.quic.Context().Done(), rc.quic, romeResumeKey(rc.session.user))
}
