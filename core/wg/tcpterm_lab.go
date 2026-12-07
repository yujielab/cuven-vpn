//go:build fieldlab && tcpterm

package wg

// LabTCPTermBBR1 keeps TCP-TERM's upload controller on BBRv1 (no experimental BBRv3) in this process: the field
// lab's BBRv1-versus-BBRv3 upload arm. Lab builds only (tags fieldlab, tcpterm); call it before Open.
func LabTCPTermBBR1(on bool) { tcpTermEnablesBBR3 = !on }
