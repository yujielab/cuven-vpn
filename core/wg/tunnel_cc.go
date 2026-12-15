package wg

import (
	"sync/atomic"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TunnelCC is the tunnel congestion controller the user picks (DESIGN17 E7, 实验性功能 「隧道拥塞控制」). It applies
// only to the HTTPS/3 carrier: upload through the client's own controller (hs threads it into QUICOptions.CC) and
// download by asking the relay per session with the NEG bits tcc and bb3 (E4). The TCP carrier rides the kernel's
// controller and raw UDP has none.
type TunnelCC uint8

const (
	TunnelCCNewReno TunnelCC = iota // 「NewReno（默认）」: asks the relay for nothing
	TunnelCCBreaker                 // 「断路器（实验性）」: NewReno with patch 15; asks for tcc
	TunnelCCBBR3                    // 「BBRv3（实验性）」: asks for bb3
	TunnelCCAuto                    // 「自动（实验性）」: Config.CCChooser picks one of the above per carrier connection
	// TunnelCCBBR1 is BBRv1 (quic-go's internal/congestion/bbr): TCP-TERM's loss-tolerant outer controller until
	// BBRv3 installs, 自动's loss-tolerant upload controller, and (NEG bb1, Solomon push) 自动's download controller.
	TunnelCCBBR1
	// TunnelCCLossTol is the loss-tolerant controller (core/internal/cc/losstol): TCP-TERM's outer controller in 标准
	// while LossTolerantCC is on (off by default: trm + BBRv1 won shield's lossy A/B), and 自动's lossy-long uploader
	// with SetLossyUploader("losstol") (r17).
	// Asked for, it uploads with losstol and asks the relay for BBRv1 downlink (bb1; no losstol NEG bit).
	TunnelCCLossTol
)

// resolveTunnelCC returns the controller to ask for now: cfg.TunnelCC, or for TunnelCCAuto what cfg.CCChooser
// says (NewReno without a chooser, or when it answers Auto or an unknown value).
func resolveTunnelCC(cfg Config) TunnelCC {
	cc := cfg.TunnelCC
	if cc == TunnelCCAuto {
		cc = TunnelCCNewReno
		if cfg.CCChooser != nil {
			cc = cfg.CCChooser()
		}
	}
	if cc == TunnelCCAuto || (cc > TunnelCCBBR1 && cc != TunnelCCLossTol) {
		return TunnelCCNewReno
	}
	return cc
}

// downlinkCCBits are the NEG positions that ask the relay for cc as this session's downlink controller.
func downlinkCCBits(cc TunnelCC) cuventransport.NegSet {
	switch cc {
	case TunnelCCBreaker:
		return cuventransport.NegSetOf(cuventransport.NegTCC)
	case TunnelCCBBR3:
		return cuventransport.NegSetOf(cuventransport.NegBB3)
	case TunnelCCBBR1, TunnelCCLossTol:
		// losstol uploads; its download is BBRv1 (bb1), the same as 自动's BBRv1 pick, so the two differ only in the
		// upload controller (asking bb3 here gave the losstol arm BBRv3's 10 % collapse on the download).
		return cuventransport.NegSetOf(cuventransport.NegBB1)
	}
	return 0
}

// autoDownlink is 自动's download controller (the one download setter, SetAutoDownlinkCC): BBRv1 (NEG bb1) wherever
// 自动 is not on NewReno, i.e. on every path without a detected policer, clean or lossy (Solomon push, lead's 自动
// table: BBRv1 matched BBRv3 under loss and beat it on clean and bloated downloads, TestCCLab 2026-12-07; BBRv3 fails
// FOCI-down). The upload follows 自动's own picks (mobile ccClean, ccLossyLong).
var autoDownlink atomic.Uint32

func init() { autoDownlink.Store(uint32(TunnelCCBBR1)) }

// SetAutoDownlinkCC sets 自动's download controller: TunnelCCBBR1, TunnelCCBBR3 or TunnelCCNewReno (ask for none).
func SetAutoDownlinkCC(cc TunnelCC) { autoDownlink.Store(uint32(cc)) }

// downlinkCC is the controller asked of the relay for this connection's download: 自动's download controller unless
// 自动 is on NewReno (a policer), else the controller chosen.
func downlinkCC(cfg Config) TunnelCC { return downlinkCCFor(cfg.TunnelCC, resolveTunnelCC(cfg)) }

// downlinkCCFor is downlinkCC for a connection whose controller was already resolved: asked is the configured mode
// (TunnelCCAuto for 自动), cc what it resolved to for this connection.
func downlinkCCFor(asked, cc TunnelCC) TunnelCC {
	if asked == TunnelCCAuto && cc != TunnelCCNewReno {
		return TunnelCC(autoDownlink.Load())
	}
	return cc
}

// quicFeatures are the client features of one HTTPS/3 carrier connection: base plus the downlink controller,
// resolved at each connection so 自动 follows its chooser without reconnecting on its own (E5).
// cfg is the tunnel's configuration (TunnelCC as configured, 自动 included) and cc the connection's resolved
// controller: given the resolved configuration instead, 自动's download controller was never asked for (its BBRv3
// clean pick asked bb3, which collapses at 10 % loss: shield's UDP cells).
func quicFeatures(cfg Config, cc TunnelCC, base cuventransport.ClientFeatures) cuventransport.ClientFeatures {
	base.Bits = (base.Bits | downlinkCCBits(downlinkCCFor(cfg.TunnelCC, cc))) &^ 1
	if cfg.LossRepair || lossRepair.Load() {
		// DESIGN19 LOSSY-1 (fec.go); with cuventransport.FECWithSplit the relay grants spl beside it.
		base.Bits = base.Bits.With(cuventransport.NegFEC)
	}
	if cfg.ReliableDownload {
		// 高安全's download: rc asked; the carrier sends its own upload as before (https3.go uses the stream only
		// under the process-wide lab switch), so only the relay's downlink rides the reliable stream.
		base.Bits = base.Bits.With(cuventransport.NegRC)
	} else if cfg.ReliableGated {
		// 智能 (gated.go): rcg, never beside rc; fec, dup and the controllers are asked as configured.
		base.Bits = base.Bits.With(cuventransport.NegRCG)
	}
	switch reliableCarriage.Load() {
	case reliableOn, reliableForce:
		// R18 reliable carriage (reliable.go): asked for; the carrier uses it only where the relay grants it.
		base.Bits = base.Bits.With(cuventransport.NegRC)
	case reliableOrdered:
		// The second arm: LOSSY-1 with ordered release (a relay without ord grants plain fec, as today).
		base.Bits = base.Bits.With(cuventransport.NegOrd).With(cuventransport.NegFEC)
	}
	if cuventransport.CurrentSplitShape() != cuventransport.SplitOff {
		// DESIGN19 option C: Split envelopes instead of capsules for envelopes over the DATAGRAM room.
		base.Bits = base.Bits.With(cuventransport.NegSpl)
	}
	return base
}
