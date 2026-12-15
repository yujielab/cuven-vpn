package quic

import (
	"fmt"
	"time"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/quicvarint"
)

// Clone clones a Config.
func (c *Config) Clone() *Config {
	copy := *c
	return &copy
}

func (c *Config) handshakeTimeout() time.Duration {
	return 2 * c.HandshakeIdleTimeout
}

func (c *Config) maxRetryTokenAge() time.Duration {
	return c.handshakeTimeout()
}

func (c *Config) initialPacketSize() protocol.ByteCount {
	if c.InitialPacketSize == 0 {
		return protocol.InitialPacketSize
	}
	return protocol.ByteCount(c.InitialPacketSize)
}

// Cuven: patch 41. maxPacketSize is the largest UDP payload this side announces and probes up to.
func (c *Config) maxPacketSize() protocol.ByteCount {
	if c.MaxPacketSize == 0 {
		return protocol.MaxPacketBufferSize
	}
	return protocol.ByteCount(c.MaxPacketSize)
}

func validateConfig(config *Config) error {
	if config == nil {
		return nil
	}
	const maxStreams = 1 << 60
	if config.MaxIncomingStreams > maxStreams {
		config.MaxIncomingStreams = maxStreams
	}
	if config.MaxIncomingUniStreams > maxStreams {
		config.MaxIncomingUniStreams = maxStreams
	}
	if config.MaxStreamReceiveWindow > quicvarint.Max {
		config.MaxStreamReceiveWindow = quicvarint.Max
	}
	if config.MaxConnectionReceiveWindow > quicvarint.Max {
		config.MaxConnectionReceiveWindow = quicvarint.Max
	}
	if config.InitialPacketSize > 0 && config.InitialPacketSize < protocol.MinInitialPacketSize {
		config.InitialPacketSize = protocol.MinInitialPacketSize
	}
	if config.InitialPacketSize > protocol.MaxPacketBufferSize {
		config.InitialPacketSize = protocol.MaxPacketBufferSize
	}
	// Cuven: patch 41.
	if n := config.MaxPacketSize; n != 0 && (n < protocol.MaxPacketBufferSize || n > protocol.MaxPacketBufferCap) {
		return fmt.Errorf("invalid max packet size: %d", n)
	}
	// Cuven: patch 9.
	if l := config.InitialDestinationConnectionIDLength; l != 0 && (l < protocol.MinConnectionIDLenInitial || l > protocol.MaxConnIDLen) {
		return fmt.Errorf("invalid initial destination connection ID length: %d", l)
	}
	if n := config.InitialPacketNumber; n < 0 || n > 16 {
		return fmt.Errorf("invalid initial packet number: %d", n)
	}
	// Cuven: patch 30.
	if n := config.InitialPacketNumberLength; n < 0 || n > 4 {
		return fmt.Errorf("invalid initial packet number length: %d", n)
	}
	// check that all QUIC versions are actually supported
	for _, v := range config.Versions {
		if !protocol.IsValidVersion(v) {
			return fmt.Errorf("invalid QUIC version: %s", v)
		}
	}
	return nil
}

// populateConfig populates fields in the quic.Config with their default values, if none are set
// it may be called with nil
// InitialPacketSize keeps zero to distinguish the default from an explicit packet-size floor.
func populateConfig(config *Config) *Config {
	if config == nil {
		config = &Config{}
	}
	versions := config.Versions
	if len(versions) == 0 {
		versions = protocol.SupportedVersions
	}
	handshakeIdleTimeout := protocol.DefaultHandshakeIdleTimeout
	if config.HandshakeIdleTimeout != 0 {
		handshakeIdleTimeout = config.HandshakeIdleTimeout
	}
	idleTimeout := protocol.DefaultIdleTimeout
	if config.MaxIdleTimeout != 0 {
		idleTimeout = config.MaxIdleTimeout
	}
	initialStreamReceiveWindow := config.InitialStreamReceiveWindow
	if initialStreamReceiveWindow == 0 {
		initialStreamReceiveWindow = protocol.DefaultInitialMaxStreamData
	}
	maxStreamReceiveWindow := config.MaxStreamReceiveWindow
	if maxStreamReceiveWindow == 0 {
		maxStreamReceiveWindow = protocol.DefaultMaxReceiveStreamFlowControlWindow
	}
	initialConnectionReceiveWindow := config.InitialConnectionReceiveWindow
	if initialConnectionReceiveWindow == 0 {
		initialConnectionReceiveWindow = protocol.DefaultInitialMaxData
	}
	maxConnectionReceiveWindow := config.MaxConnectionReceiveWindow
	if maxConnectionReceiveWindow == 0 {
		maxConnectionReceiveWindow = protocol.DefaultMaxReceiveConnectionFlowControlWindow
	}
	maxIncomingStreams := config.MaxIncomingStreams
	if maxIncomingStreams == 0 {
		maxIncomingStreams = protocol.DefaultMaxIncomingStreams
	} else if maxIncomingStreams < 0 {
		maxIncomingStreams = 0
	}
	maxIncomingUniStreams := config.MaxIncomingUniStreams
	if maxIncomingUniStreams == 0 {
		maxIncomingUniStreams = protocol.DefaultMaxIncomingUniStreams
	} else if maxIncomingUniStreams < 0 {
		maxIncomingUniStreams = 0
	}
	return &Config{
		GetConfigForClient:                   config.GetConfigForClient,
		Versions:                             versions,
		HandshakeIdleTimeout:                 handshakeIdleTimeout,
		MaxIdleTimeout:                       idleTimeout,
		KeepAlivePeriod:                      config.KeepAlivePeriod,
		InitialStreamReceiveWindow:           initialStreamReceiveWindow,
		MaxStreamReceiveWindow:               maxStreamReceiveWindow,
		InitialConnectionReceiveWindow:       initialConnectionReceiveWindow,
		MaxConnectionReceiveWindow:           maxConnectionReceiveWindow,
		AllowConnectionWindowIncrease:        config.AllowConnectionWindowIncrease,
		AllowStreamWindowIncrease:            config.AllowStreamWindowIncrease, // Cuven: see Config.
		MaxIncomingStreams:                   maxIncomingStreams,
		MaxIncomingUniStreams:                maxIncomingUniStreams,
		RequireStreamCreditRelease:           config.RequireStreamCreditRelease,
		TokenStore:                           config.TokenStore,
		EnableDatagrams:                      config.EnableDatagrams,
		DatagramCCBypass:                     config.DatagramCCBypass,           // Cuven: patch 15
		IgnoreUnauthenticatedClose:           config.IgnoreUnauthenticatedClose, // Cuven: patch 25
		CongestionControlBBR:                 config.CongestionControlBBR,
		ProbeCeiling:                         config.ProbeCeiling,                         // Cuven: patch 37
		ProbeCeilingWindow:                   config.ProbeCeilingWindow,                   // Cuven: patch 37
		ProbeCeilingJitter:                   config.ProbeCeilingJitter,                   // Cuven: patch 45
		ProbeSplit:                           config.ProbeSplit,                           // Cuven: patch 46
		ProbeOnHeard:                         config.ProbeOnHeard,                         // Cuven: patch 48
		AckDecimation:                        config.AckDecimation,                        // Cuven: patch 28
		InlineSend:                           config.InlineSend,                           // Cuven: patch 51
		AckDecimationLossPause:               config.AckDecimationLossPause,               // Cuven: patch 52
		MaxPacketSize:                        config.MaxPacketSize,                        // Cuven: patch 41
		FastPMTUD:                            config.FastPMTUD,                            // Cuven: patch 41
		PacketSizePolicy:                     config.PacketSizePolicy,                     // Cuven: see Config.
		ClientTLSDriver:                      config.ClientTLSDriver,                      // Cuven: see Config.
		TransportParameterProgram:            config.TransportParameterProgram,            // Cuven: see Config.
		InitialDestinationConnectionIDLength: config.InitialDestinationConnectionIDLength, // Cuven: see Config.
		InitialPacketNumber:                  config.InitialPacketNumber,                  // Cuven: see Config.
		InitialPacketNumberLength:            config.InitialPacketNumberLength,            // Cuven: see Config.
		InitialLayout:                        config.InitialLayout,                        // Cuven: see Config.
		DisableClientHelloScrambling:         config.DisableClientHelloScrambling,         // Cuven: see Config.
		InitialPlan:                          config.InitialPlan,                          // Cuven: see Config.
		HandshakeSizePolicy:                  config.HandshakeSizePolicy,                  // Cuven: see Config.
		FlightHold:                           config.FlightHold,                           // Cuven: see Config.
		InitialGap:                           config.InitialGap,                           // Cuven: see Config.
		ServerHelloTap:                       config.ServerHelloTap,                       // Cuven: see Config.
		CarefulResume:                        config.CarefulResume,                        // Cuven: see Config.
		ResumeOnMigration:                    config.ResumeOnMigration,                    // Cuven: see Config.
		ServerTLSDriver:                      config.ServerTLSDriver,                      // Cuven: see Config.
		InitialPacketSize:                    config.InitialPacketSize,
		DisablePathMTUDiscovery:              config.DisablePathMTUDiscovery,
		EnableStreamResetPartialDelivery:     config.EnableStreamResetPartialDelivery,
		Allow0RTT:                            config.Allow0RTT,
		Tracer:                               config.Tracer,
	}
}
