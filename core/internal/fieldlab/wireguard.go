//go:build fieldlab && advlab

package fieldlab

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/cc/bbr3"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// The WireGuard-based rows (Solomon in every mode, and bare WireGuard) share
// one server side: a userspace wireguard-go device whose inner network is a
// gVisor stack serving the bulk service at ServerInner:BulkPort. Solomon adds
// its relay (cuventransport.ServeHTTPSRelay, the code cuven-wg-relay runs) in
// front of it. The client side is either bare wireguard-go (the same vendored
// module) or Solomon's client core (core/wg, what the app runs), each with a
// gVisor stack inside. Server and client are separate processes; the
// orchestrator's impairment proxy sits between them.

var (
	// ServerInner and ClientInner are the tunnel's inner addresses.
	ServerInner = netip.MustParseAddr("10.77.0.1")
	ClientInner = netip.MustParseAddr("10.77.0.2")
)

// BulkPort is the bulk service's port.
const BulkPort = 9000

// SolomonMTU is the app's tunnel MTU (ios/Shared/VPNProfile.swift mtu), the
// inner MTU of every Solomon row.
const SolomonMTU = 1280

// WireGuardMTU is wg-quick's default MTU, the headline WireGuard row's.
const WireGuardMTU = 1420

// WGSetup is what the orchestrator hands a server and a client helper: keys
// and the addresses each must use. It is written to a file in the run's
// scratch directory, never to the repository.
type WGSetup struct {
	ServerPrivate, ServerPublic string // base64
	ClientPrivate, ClientPublic string
	PSK                         string
	RelayKey                    string // base64; Solomon only
	CertPEM, KeyPEM             string // the relay's self-signed certificate
	ServerName                  string
	// WGPort is the WireGuard server's UDP port; RelayPort the relay's UDP
	// (QUIC) port; RelayTCPPort its TCP port (unused by the UDP cells).
	WGPort, RelayPort, RelayTCPPort uint16
	// Endpoint is where the client sends: the impairment proxy.
	Endpoint string
	// InnerMTU is the tunnel MTU at both ends (SolomonMTU when zero).
	InnerMTU int
	// ResultDir is where the server writes each upload's result out of band
	// (the run's scratch directory; "" for none).
	ResultDir string
	// SplitEnvelopes makes the relay offer Split envelopes (NEG spl, the
	// relay's -split-envelopes; DESIGN19 option C); the client asks by default.
	SplitEnvelopes bool
	// FEC makes the relay offer loss repair (NEG fec, the relay's -fec;
	// shield's LOSSY-1); the client asks when its loss repair is on.
	FEC bool
	// TCPTermination makes the relay offer TCP-TERM (trm) and the client ask
	// for it; HostBulk is then the bulk server on a host address the relay
	// dials itself ("ip:port"), which the client dials through the tunnel.
	TCPTermination bool
	HostBulk       string
	// ServeInner, when set, is started with the server's inner stack once it is up (extra inner services, such as
	// an HTTPS origin for the classifier cell's application workload). Not saved.
	ServeInner func(*Stack) `json:"-"`
	// RelayShaper, when set, is the relay's downstream size policy for sessions that ask for it (NEG shp, as the
	// relay's -shape installs one). Not saved.
	RelayShaper cuventransport.RelayShaper `json:"-"`
	// EnvelopeV4 makes the relay offer the version 4 envelope on both carrier kinds (NEG ev4 and e4c, the relay's
	// -envelope-v4 h3,tcp) and the client ask for it (wg.Config.EnvelopeV4).
	EnvelopeV4 bool
	// BBR3 runs BBRv3 as the outer controller both ways, before bbr3.GatePassed (lab only): the relay offers bb3
	// and installs it through DownlinkSwitch, the client picks 「BBRv3（实验性）」 (wg.LabInstallBBR3).
	BBR3 bool
	// ClampMTU, when non-zero, is the inner TCP stacks' MTU at both ends,
	// below the tunnel's: an MSS clamp (the tunnel MTU is unchanged).
	ClampMTU int
}

func (s *WGSetup) stackMTU() int {
	if s.ClampMTU > 0 {
		return min(s.ClampMTU, s.mtu())
	}
	return s.mtu()
}

func (s *WGSetup) mtu() int {
	if s.InnerMTU > 0 {
		return s.InnerMTU
	}
	return SolomonMTU
}

// NewWGSetup makes fresh keys and a certificate.
func NewWGSetup() (*WGSetup, error) {
	s := &WGSetup{ServerName: "fieldlab.test"}
	for _, kp := range []struct{ priv, pub *string }{{&s.ServerPrivate, &s.ServerPublic}, {&s.ClientPrivate, &s.ClientPublic}} {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		*kp.priv = base64.StdEncoding.EncodeToString(k.Bytes())
		*kp.pub = base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
	}
	for _, k := range []*string{&s.PSK, &s.RelayKey} {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		*k = base64.StdEncoding.EncodeToString(b)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: s.ServerName}, DNSNames: []string{s.ServerName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	s.CertPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	s.KeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return s, nil
}

// Save writes the setup to path (mode 0600).
func (s *WGSetup) Save(path string) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// LoadWGSetup reads a setup.
func LoadWGSetup(path string) (*WGSetup, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s WGSetup
	return &s, json.Unmarshal(b, &s)
}

func hexKey(b64 string) string {
	b, _ := base64.StdEncoding.DecodeString(b64)
	return hex.EncodeToString(b)
}

// ServeWireGuard runs the shared server side until ctx ends: the WireGuard
// device on WGPort with the bulk service inside, and with relay the Solomon
// relay on RelayPort (QUIC) and RelayTCPPort, forwarding to the device. ready
// is called once everything listens.
func ServeWireGuard(ctx context.Context, s *WGSetup, relay bool, ready func()) error {
	t, err := newStackTUN(ServerInner, s.mtu(), s.stackMTU())
	if err != nil {
		return err
	}
	dev := device.NewDevice(t, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\npreshared_key=%s\nallowed_ip=%s/32\n",
		hexKey(s.ServerPrivate), s.WGPort, hexKey(s.ClientPublic), hexKey(s.PSK), ClientInner)); err != nil {
		return err
	}
	if err := dev.Up(); err != nil {
		return err
	}
	l, err := t.stack.Listen(BulkPort)
	if err != nil {
		return err
	}
	go ServeBulkTo(l, s.ResultDir)
	if s.ServeInner != nil {
		go s.ServeInner(t.stack)
	}
	if d, err := time.ParseDuration(os.Getenv("CUVEN_FIELDLAB_CWND")); err == nil && d > 0 {
		go t.stack.TraceTCP(ctx, d, os.Stderr)
	}
	// The inner TCP counters of every run, out of band (lead, 2026-12-07).
	defer func() { WriteTCPStats(s.ResultDir, ServerTCPFile, t.stack.TCPStats()) }()
	if os.Getenv("CUVEN_FIELDLAB_TCPSTATS") != "" {
		defer func() { fmt.Fprintf(os.Stderr, "server inner TCP: %+v\n", t.stack.TCPStats()) }()
	}
	if !relay {
		ready()
		<-ctx.Done()
		return nil
	}
	cert, err := tls.X509KeyPair([]byte(s.CertPEM), []byte(s.KeyPEM))
	if err != nil {
		return err
	}
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{cert}}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(s.RelayPort)})
	if err != nil {
		return err
	}
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(s.RelayTCPPort)})
	if err != nil {
		return err
	}
	key, _ := base64.StdEncoding.DecodeString(s.RelayKey)
	cfg := cuventransport.RelayConfig{
		Key: key, Upstream: netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), s.WGPort), MaxPeersPerIP: 64,
	}
	if s.SplitEnvelopes {
		cfg.Negotiation.Offer = cfg.Negotiation.Offer.With(cuventransport.NegSpl)
	}
	if s.RelayShaper != nil {
		cuventransport.SetRelayShaper(s.RelayShaper, 0)
		defer cuventransport.SetRelayShaper(nil, 0)
		cfg.Negotiation.Offer = cfg.Negotiation.Offer.With(cuventransport.NegShp)
	}
	if s.EnvelopeV4 {
		cfg.Negotiation.EnvelopeV4 = cuventransport.EnvelopeV4Kinds{H3: true, TCP: true}
		cfg.Negotiation.Offer = cfg.Negotiation.Offer.With(cuventransport.NegEV4).With(cuventransport.NegE4C)
	}
	if s.TCPTermination {
		bulk, err := netip.ParseAddrPort(s.HostBulk)
		if err != nil {
			return fmt.Errorf("fieldlab: host bulk %q: %w", s.HostBulk, err)
		}
		if err := applyRelayTCPTerm(&cfg, netip.PrefixFrom(bulk.Addr(), bulk.Addr().BitLen())); err != nil {
			return err
		}
		hl, err := net.Listen("tcp4", bulk.String())
		if err != nil {
			return err
		}
		defer hl.Close()
		go ServeBulkTo(hl, s.ResultDir)
	}
	if s.FEC {
		cfg.Negotiation.Offer = cfg.Negotiation.Offer.With(cuventransport.NegFEC) // the relay's -fec
	}
	if s.BBR3 {
		cfg.Negotiation.Offer = cfg.Negotiation.Offer.With(cuventransport.NegBB3)
		cuventransport.DownlinkSwitch = func(conn *quic.Conn, c cuventransport.NegBit) error {
			if c != cuventransport.NegBB3 {
				return fmt.Errorf("fieldlab: no controller for NEG position %d", c)
			}
			err := conn.SetCongestionControl(bbr3.NewQUIC())
			fmt.Fprintf(os.Stderr, "relay downlink BBRv3 install: err=%v\n", err)
			return err
		}
	}
	var counters cuventransport.RelayCounters
	defer func() { writeJSON(s.ResultDir, RelayCountersFile, counters.Snapshot()) }()
	errc := make(chan error, 1)
	go func() {
		errc <- cuventransport.ServeHTTPSRelay(ctx, udp, tcp, tlsConfig, tlsConfig, cfg, cuventransport.HTTPS3Options{Counters: &counters})
	}()
	ready()
	select {
	case <-ctx.Done():
		return nil
	case err := <-errc:
		return err
	}
}

// BareWireGuardClient opens a bare wireguard-go client towards s.Endpoint and
// returns its inner stack.
func BareWireGuardClient(s *WGSetup) (*Stack, func(), error) {
	t, err := newStackTUN(ClientInner, s.mtu(), s.stackMTU())
	if err != nil {
		return nil, nil, err
	}
	// The client binds without UDP GSO/GRO, as wireguard-go runs on iOS;
	// the server keeps the default bind (a Linux server's).
	dev := device.NewDevice(t, NewNoOffloadBind(), device.NewLogger(device.LogLevelSilent, ""))
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\npreshared_key=%s\nendpoint=%s\nallowed_ip=%s/32\n",
		hexKey(s.ClientPrivate), hexKey(s.ServerPublic), hexKey(s.PSK), s.Endpoint, ServerInner)); err != nil {
		dev.Close()
		return nil, nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, nil, err
	}
	return t.stack, dev.Close, nil
}

// SolomonOptions select a Solomon row's settings, as the app's switches do.
type SolomonOptions struct {
	Carriers    []wg.Carrier
	Obfuscation int // cover level: 0 关闭, 1 平衡, 2 强
	// LossRepair turns on the client's loss repair (shield's LOSSY-1).
	LossRepair bool
	// TCPTermination asks the relay for TCP-TERM (标准 only).
	TCPTermination bool
	// SizePolicy pads the client's envelopes (nil: the default buckets); DownstreamShaping asks the relay for its
	// downstream policy (NEG shp).
	SizePolicy        cuventransport.SizePolicy
	DownstreamShaping bool
	// TCPTermBBR3 puts TCP-TERM's upload on BBRv3 instead of production's
	// BBRv1 (wg.LabTCPTermUplinkBBR3).
	TCPTermBBR3 bool
}

// SolomonClient opens Solomon's client core (core/wg.Open, what the app
// runs) towards the relay at s.Endpoint and returns its inner stack.
func SolomonClient(ctx context.Context, s *WGSetup, o SolomonOptions) (*Stack, func(), error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(s.CertPEM)) {
		return nil, nil, fmt.Errorf("fieldlab: bad certificate")
	}
	cfg := wg.Config{
		Endpoint:      s.Endpoint,
		PrivateKey:    s.ClientPrivate,
		PeerPublicKey: s.ServerPublic,
		PresharedKey:  s.PSK,
		TransportKey:  s.RelayKey,
		HTTPS3:        true,
		ServerName:    s.ServerName,
		RootCAs:       roots,
		Carriers:      o.Carriers,
		EnvelopeV4:    s.EnvelopeV4,
	}
	cfg.SizePolicy, cfg.DownstreamShaping = o.SizePolicy, o.DownstreamShaping
	if s.BBR3 {
		wg.LabInstallBBR3()
		cfg.TunnelCC = wg.TunnelCCBBR3
	}
	cfg.Obfuscation = coverLevel(o.Obfuscation)
	if err := enableLossRepair(o.LossRepair); err != nil {
		return nil, nil, err
	}
	if o.TCPTermination {
		if err := applyClientTCPTerm(&cfg, o.TCPTermBBR3); err != nil {
			return nil, nil, err
		}
	}
	tunnel, err := wg.Open(ctx, cfg, s.mtu())
	if err != nil {
		return nil, nil, err
	}
	st, err := NewStack(ClientInner, s.stackMTU(), tunnel.WritePacket)
	if err != nil {
		tunnel.Close()
		return nil, nil, err
	}
	pumpCtx, cancel := context.WithCancel(context.Background())
	go func() {
		for {
			p, err := tunnel.ReadPacket(pumpCtx)
			if err != nil {
				return
			}
			st.Inject(p)
		}
	}()
	return st, func() {
		// The carrier's counters (capsules, datagrams, Split pieces), out of band.
		writeJSON(s.ResultDir, ClientCarrierFile, tunnel.Counters())
		if cc, ok := tunnel.UplinkCC(); ok {
			writeJSON(s.ResultDir, ClientUplinkCCFile, uplinkCC(cc))
		}
		cancel()
		st.Close()
		tunnel.Close()
	}, nil
}

// ClientCarrierFile and RelayCountersFile are where the Solomon client
// writes its carrier counters (netpath.Counters) and the relay its operator
// counters, in the run's result directory.
const (
	ClientCarrierFile  = "client-carrier.json"
	ClientUplinkCCFile = "client-uplink-cc.json"
	RelayCountersFile  = "relay-counters.json"
)

// ClientUplinkCC is the Solomon client's upload controller at the end of a
// run (wg.UplinkCCStatus): which one was sending, and whether TCP-TERM pinned
// it. The relay's counters only cover its download controller.
type ClientUplinkCC struct {
	Requested       string `json:"requested"`
	InEffect        string `json:"inEffect"`
	TCPTermination  bool   `json:"tcpTermination,omitempty"`
	BBR3Unavailable bool   `json:"bbr3Unavailable,omitempty"`
	CCFallbacks     uint64 `json:"ccFallbacks,omitempty"`
}

func uplinkCC(st wg.UplinkCCStatus) ClientUplinkCC {
	return ClientUplinkCC{tunnelCCName(st.Requested), tunnelCCName(st.InEffect), st.TCPTermination, st.BBR3Unavailable, st.CCFallbacks}
}

func tunnelCCName(c wg.TunnelCC) string {
	switch c {
	case wg.TunnelCCNewReno:
		return "NewReno"
	case wg.TunnelCCBreaker:
		return "breaker"
	case wg.TunnelCCBBR3:
		return "BBRv3"
	case wg.TunnelCCAuto:
		return "auto"
	case wg.TunnelCCBBR1:
		return "BBRv1"
	}
	return fmt.Sprintf("cc%d", int(c))
}

// writeJSON writes v to dir/name atomically ("" dir: nothing).
func writeJSON(dir, name string, v any) {
	if dir == "" {
		return
	}
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	tmp := filepath.Join(dir, name+".part")
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, filepath.Join(dir, name))
	}
}

// ReadJSON reads dir/name into v; false when absent or malformed.
func ReadJSON(dir, name string, v any) bool {
	b, err := os.ReadFile(filepath.Join(dir, name))
	return err == nil && json.Unmarshal(b, v) == nil
}

func coverLevel(l int) cover.Level { return cover.Level(l) }
