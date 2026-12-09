package wg

import (
	"context"
	"time"

	"golang.zx2c4.com/wireguard/device"
)

// pqRehandshakeGap keeps the re-handshake on the rotated key clear of the server's flood limit: a WireGuard server
// drops a second initiation from the same peer within device.HandshakeInitationRate (20 ms) of the last one it
// consumed, and the first handshake's initiation left just before the rotation did. Without the gap the
// re-handshake was dropped in about half the in-process runs, and the session waited out WireGuard's 5 s retry.
const pqRehandshakeGap = 3 * device.HandshakeInitationRate

// 后量子前向安全 without the connect cost (Config.PQRotateAlongside; docs/research/solomon-builtin.md). The early
// rotation (PQPresharedKeyRotation) waits one round trip before the first handshake. Alongside, the rotation request
// leaves on the carrier together with the first handshake:
//   - The relay usually completes the handshake on the static key first (the helper's `wg set` takes longer than a
//     handshake through the kernel); the answer then arrives, the device takes the rotated key and re-handshakes on
//     it at once. Traffic before that is protected as today (X25519 and the static pre-shared key, inside the
//     carrier's hybrid TLS); traffic after it also against a later leak of the static key.
//   - If the rotation reaches the helper first, or the relay still holds a key rotated in an earlier session, the
//     static-key handshake gets no usable answer; the rotation's answer then installs a key the relay holds, and the
//     re-handshake succeeds about one round trip later instead of after WireGuard's 5 s retry.
//   - A failed first rotation leaves the session on the static key and, when no handshake has completed by
//     pqRevertAfter, asks the relay to restore it (a relay holding an earlier session's rotated key). It never fails
//     the tunnel: the mode chose speed over the post-quantum guarantee, and Stats says which key is in use.
//   - After a successful first rotation the periodic one runs as with PQPresharedKeyRotation: from then on the relay
//     may hold a key this device never received, so a periodic rotation that keeps failing does close the tunnel.

// rotateAlongside runs the first rotation for peer, then the periodic ones.
func (t *Tunnel) rotateAlongside(ctx context.Context, r *pqRotator, peer [32]byte) {
	started := time.Now()
	psk, err := r.rotate(ctx)
	if err != nil {
		defer r.clear()
		if wait := pqRevertAfter - time.Since(started); wait > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
		if last, err := lastHandshake(t.device); err == nil && last == 0 {
			_ = r.revert(ctx)
		}
		return
	}
	err = setPresharedKey(t.device, peer, psk)
	clear(psk)
	if err != nil {
		// The relay holds the rotated key and this device could not take it: close rather than run on a key the
		// relay no longer accepts (mgr.fail may not be set yet while Open waits for the first handshake).
		r.clear()
		t.failure.Store(&err)
		t.device.Close()
		return
	}
	t.pqRotated.Store(true)
	if wait := pqRehandshakeGap - time.Since(started); wait > 0 {
		select {
		case <-ctx.Done():
			r.clear()
			return
		case <-time.After(wait):
		}
	}
	if p := t.device.LookupPeer(peer); p != nil {
		// Drop the static-key session (or the pending static-key handshake) and handshake on the rotated key now.
		p.ExpireCurrentKeypairs()
		p.SendKeepalive()
	}
	t.rotatePeriodically(ctx, r, peer)
}

// PostQuantumRotated reports whether the session's WireGuard pre-shared key has been rotated with ML-KEM-768.
func (t *Tunnel) PostQuantumRotated() bool { return t.pqRotated.Load() }
