package wg

import (
	"context"
	"time"

	"golang.zx2c4.com/wireguard/device"
)

// Startup rescue (owner plan #16, case (c)): the supervisor starts only after the first WireGuard handshake, so a
// first carrier that dies between its authorization and that handshake (UDP that lets QUIC's handshake through and
// then drops the flow) was watched by nothing: Open waited out startupTimeout (16 s) and failed. The rescue probes
// the carrier once the handshake is overdue; a carrier that does not answer is replaced at once (its network is
// marked impaired, so TCP is dialed first) and a fresh initiation goes on the new one at once (the first may have
// reached the server, so resending it would be a replay; wireguard-go's own retransmission waits 5 s).
const (
	rescueMinWait  = time.Second // Before the first check: the handshake normally completes within one round trip.
	rescueMinProbe = time.Second // How long a probe may go unanswered.
)

// afterFirstInstall, when set (tests), runs right after Open installs its first carrier.
var afterFirstInstall func()

// rescueStartup runs until the first handshake, ctx's end, or a rescue that found no carrier.
func (m *carrierManager) rescueStartup(ctx context.Context, dev *device.Device, initiate func()) {
	srtt := time.Duration(m.lastSRTT.Load())
	wait := max(rescueMinWait, 4*srtt)
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if last, err := lastHandshake(dev); err != nil || last != 0 {
			return
		}
		ac := m.current.Load()
		probeCtx, cancel := context.WithTimeout(ctx, max(rescueMinProbe, 3*srtt))
		err := m.probeOn(probeCtx, ac)
		cancel()
		if err == nil || ctx.Err() != nil {
			continue // The relay answers: wireguard-go retransmits the initiation itself.
		}
		hint := m.currentHint()
		m.caches.memory.setImpaired(hint.Key(), true)
		m.notePrimaryFailure() // the relay did not answer the probe (alternates.go altGate)
		next, err := m.connectAny(ctx, hint, false)
		if err != nil {
			continue
		}
		m.rescues.Add(1)
		m.install(next, swapReconnect)
		initiate()
	}
}
