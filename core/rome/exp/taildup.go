package exp

import "strconv"

// TailDup is the rome-page switch tail-dup (quic-go patch 40, Conn.SetTailDuplication), read by the relay for each
// Rome connection and by romeclient's carrier Q: when a connection runs out of data, its outstanding stream data
// is sent once more, so a loss in a short flow's last flight costs no loss-detection round
// trip. tail-dup alone budgets the copies at 10 % of the bytes sent with a 256 KiB burst; tail-dup=<percent>
// (1–100) sets the share. It returns the rate (0..1) and the burst in bytes; 0, 0 when the switch is off.
func TailDup() (rate float64, burst int) {
	v, ok := Value("tail-dup")
	if !ok {
		return 0, 0
	}
	pct := 10
	if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 100 {
		pct = n
	}
	return float64(pct) / 100, 256 << 10
}
