//go:build fieldlab && advlab

package cuventransport

// SetDatagramMarkStampForLab turns the DATAGRAM mark's ticket handling on (the default) or off, for tlab's A/B of the
// handshake tail (cell A2): off, the tap still offers DATAGRAM only to a valid token but leaves tickets unpadded, and
// a PSK that opens to a marked ticket no longer marks. The fieldlab and advlab tags only; no shipped build has it.
func SetDatagramMarkStampForLab(on bool) { datagramMarkNoStamp.Store(!on) }
