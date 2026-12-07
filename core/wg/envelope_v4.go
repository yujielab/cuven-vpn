package wg

import (
	"runtime"

	"github.com/quic-go/quic-go"
	"golang.org/x/sys/cpu"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// ENVELOPE-V4 on the client (Config.EnvelopeV4, NEG ev4 and e4c; docs/roadmap/ENVELOPE-V4.md).

// hasHardwareAES reports whether AES-256-GCM runs in hardware here; without it the client asks for ChaCha20-Poly1305
// (e4c), once, with the ev4 ask. Tests replace it.
var hasHardwareAES = cpuHasAES

func cpuHasAES() bool {
	switch runtime.GOARCH {
	case "amd64", "386":
		return cpu.X86.HasAES && cpu.X86.HasPCLMULQDQ
	case "arm64":
		return cpu.ARM64.HasAES && cpu.ARM64.HasPMULL
	case "s390x":
		return cpu.S390X.HasAES && cpu.S390X.HasAESGCM
	}
	return false
}

// sessionCodecV4 is the version 4 codec of one CONNECT-UDP request when the relay granted ev4 (with e4c's AEAD), or
// nil when it did not.
func sessionCodecV4(relayKey []byte, state quic.ConnectionState, stream quic.StreamID,
	features cuventransport.RelayFeatures) (*cuventransport.Codec, error) {
	if !features.Granted(cuventransport.NegEV4) {
		return nil, nil
	}
	session := cuventransport.TLSSessionFromQUIC(state)
	return cuventransport.NewHTTPS3CodecV4Session(relayKey, session, uint64(stream), features.Granted(cuventransport.NegE4C))
}

// ledgerWire is the wire length the 混淆 ledger books for an envelope of ac's codec: it subtracts the v3 overhead,
// so a version 4 envelope is restated with that overhead to keep its padding exact.
func ledgerWire(ac *activeCarrier, wire int, padded bool) int {
	if !padded {
		return wire
	}
	return wire - ac.codec.Overhead() + coverOverhead
}
