//go:build fieldlab && advlab

package cuventransport

// SetDatagramMarkStampForLab turns the DATAGRAM mark's ticket stamp on (the default) or off, for tlab's A/B of the
// handshake tail (cell A2): off, the tap still offers DATAGRAM only to a valid token but adds neither stamp nor filler
// to tickets, and a stamped PSK no longer marks. The fieldlab and advlab tags only; no shipped build has it.
func SetDatagramMarkStampForLab(on bool) { datagramMarkNoStamp.Store(!on) }
