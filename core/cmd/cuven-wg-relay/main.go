package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuvenenroll"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"golang.org/x/crypto/acme"
)

const (
	// maxRelayKeys bounds the keys of a raw UDP relay; an HTTPS relay takes
	// cuventransport.MaxHTTPS3RelayKeys.
	maxRelayKeys    = 32
	maxKeyFileSize  = 64 << 10
	credentialName  = "cuven-relay-key"
	keyEnvironment  = "CUVEN_RELAY_KEY"
	credentialsDirs = "CREDENTIALS_DIRECTORY"
	stateDirectory  = "STATE_DIRECTORY"
)

// -cover-max-mbps: the default and the largest value.
const (
	defaultCoverMbps = 32
	maxCoverMbps     = 10000
)

// The relay's limits (§7.2).
const (
	// defaultHTTPSPeers and defaultRawPeers replace -max-peers 0.
	defaultHTTPSPeers = 512
	defaultRawPeers   = 64
	// maxPeerLimit bounds -max-peers, -max-peers-per-ip and
	// -max-sessions-per-key.
	maxPeerLimit = 1024
	// defaultPeersPerIP is the default of -max-peers-per-ip.
	defaultPeersPerIP = 16
	// defaultEnrollSocket is the helper's socket (cuven-enroll.socket).
	defaultEnrollSocket = "/run/cuven-enroll.sock"
	// helperTimeout bounds one call of the enrollment helper.
	helperTimeout = 3 * time.Second
)

// hangups receives SIGHUP from the first moment on, in every mode: Go's
// default action for SIGHUP is to exit, which systemd counts as a clean exit
// (C A2). Serve mode reloads its keys on it; other modes drop it.
var hangups = make(chan os.Signal, 1)

func init() { notifyHangups() }

// notifyHangups routes SIGHUP to hangups.
func notifyHangups() { signal.Notify(hangups, syscall.SIGHUP) }

// Modes other than serving, selected by the flag of the same name.
const (
	modeServe         = ""
	modeGenerateKey   = "generate-key"
	modeGenerateCert  = "generate-cert"
	modePrintPin      = "print-pin"
	modeClientPayload = "client-payload"
	modeEnrollHelper  = "enroll-helper"
	modeEnrollAdmin   = "enroll-admin"
	// modeRomeNewUser is in rome_user.go.
)

// adminOptions are the flags of -enroll-admin.
type adminOptions struct {
	// root prefixes every path and makes wg resolve through $PATH (tests
	// only); empty means "/".
	root string
	// lockFD is a descriptor of /etc/cuven/lock that the caller holds
	// locked, or -1.
	lockFD int
}

type relayOptions struct {
	mode          string
	listen        string
	upstream      string
	maxPeers      int
	maxPeersPerIP int
	exitAddress   string
	idle          time.Duration
	version       int
	https3        bool
	certificate   string
	privateKey    string
	decoyURL      string
	decoyDir      string
	tcpDecoy      bool
	tcpDecoySet   bool
	keyFile       string
	generateKey   bool

	enrollKeyFile        string
	enrollSocket         string
	enrollSocketSet      bool
	maxSessionsPerKey    int
	maxSessionsPerKeySet bool

	tcpCarrier       bool
	tcpCarrierSet    bool
	coverMaxLevel    int
	coverMaxLevelSet bool
	coverMaxMbps     int
	bbr              bool
	coverMaxMbpsSet  bool

	acmeDomain       string
	acmeCache        string
	acmeEmail        string
	acmeDirectory    string
	acmeDirectorySet bool
	wildcard         wildcardOptions // C17/I19, acme_wildcard.go

	generateCert bool
	persona      personaOptions
	mirage       mirageOptions
	operator     operatorOptions
	printPin     bool
	force        bool
	certIPs      stringList
	certDNSNames stringList

	clientPayload bool
	payload       payloadOptions
	romeUser      romeUserOptions

	enrollHelper bool
	enrollAdmin  bool
	admin        adminOptions
	// adminArgs are the operation, its flags and its operand.
	adminArgs []string
	// extensions are the flags of the WP-NEG registry (flags.go).
	extensions relayExtensionSet
	rome       romeFlags
}

// stringList collects the values of a repeatable flag.
type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }

func (l *stringList) Set(value string) error {
	*l = append(*l, value)
	return nil
}

func main() {
	notifyHangups()
	opts, err := parseFlags(os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		os.Exit(2) // parseFlags has printed the error and usage.
	}
	switch opts.mode {
	case modeGenerateKey:
		err = writeNewKey(os.Stdout)
	case modeGenerateCert:
		err = generateCertificate(opts, os.Stdout)
	case modePrintPin:
		err = printCertificatePin(opts.certificate, os.Stdout)
	case modeClientPayload:
		err = writeClientPayload(opts.payload, os.Stdout)
	case modeRomeNewUser:
		err = newRomeUser(opts.payload, opts.romeUser, os.Stdout)
	case modeEnrollHelper:
		err = runEnrollHelper()
	case modeEnrollAdmin:
		err = runEnrollAdmin(opts.admin, opts.adminArgs, os.Stdout, os.Stderr)
	default:
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		err = run(ctx, opts)
	}
	if err != nil {
		log.Fatal(err)
	}
}

func parseFlags(args []string, output io.Writer) (relayOptions, error) {
	var opts relayOptions
	flags := flag.NewFlagSet("cuven-wg-relay", flag.ContinueOnError)
	flags.SetOutput(output)
	flags.StringVar(&opts.listen, "listen", ":51821", "UDP listen address; with -tcp-decoy also the TCP address")
	flags.StringVar(&opts.upstream, "upstream", "127.0.0.1:51820", "WireGuard loopback UDP endpoint")
	flags.IntVar(&opts.maxPeers, "max-peers", 0, "maximum concurrent upstream sessions, 1 to 1024; 0 selects 512 with -https3 and 64 without")
	flags.StringVar(&opts.exitAddress, "exit-address", "", "comma-separated host addresses (at most one IPv4 and one "+
		"IPv6) that the relay's own connections toward destinations leave from (-tcp-termination's dials): the exit "+
		"address of an entry/exit split, installer --exit-address; each must be an address of this host")
	flags.IntVar(&opts.maxPeersPerIP, "max-peers-per-ip", defaultPeersPerIP,
		"per IPv4 address or IPv6 /64, 1 to 1024: on raw UDP, sessions WireGuard has not answered (answered ones are "+
			"bounded by -max-peers); with -https3, unauthorized QUIC connections (at most just under a quarter of the "+
			"unauthorized room); authorized devices are not limited per address")
	flags.IntVar(&opts.maxSessionsPerKey, "max-sessions-per-key", 0,
		"maximum concurrent sessions per relay key, 0 (unlimited) to 1024. With -https3 a new session ends the key's "+
			"oldest; on raw UDP a new session never ends one WireGuard still answers (it waits over the cap). "+
			"Default 0 with -https3; on raw UDP 4 when the key file has more than one key (one per device) and 0 "+
			"with a single shared key (with a warning); set explicitly, it always wins")
	flags.DurationVar(&opts.idle, "idle-timeout", time.Minute, "evict a session after this much time without client data")
	flags.IntVar(&opts.version, "envelope-version", int(cuventransport.Version3),
		"envelope version; 1 and 2 are deprecated and allowed only for raw UDP serving old clients")
	flags.BoolVar(&opts.https3, "https3", false, "serve Cuven Solomon (envelope v3) over HTTP/3 CONNECT-UDP")
	flags.StringVar(&opts.certificate, "tls-cert", "", "certificate chain PEM for HTTPS/3; written by -generate-cert, read by -print-pin")
	flags.StringVar(&opts.privateKey, "tls-key", "", "certificate private key PEM for HTTPS/3; written by -generate-cert")
	flags.StringVar(&opts.decoyURL, "decoy-url", "", "with -https3, reverse proxy other requests to this http or https origin")
	flags.StringVar(&opts.decoyDir, "decoy-dir", "", "with -https3, serve other requests from this static file directory")
	flags.BoolVar(&opts.tcpDecoy, "tcp-decoy", true, "with -https3, also serve the decoy over TLS on TCP at the -listen address")
	flags.BoolVar(&opts.tcpCarrier, "tcp-carrier", true,
		"with -https3 and -tcp-decoy, also serve the Cuven TCP carrier (HTTP/2) on the TCP port, for networks that block UDP")
	flags.BoolVar(&opts.bbr, "bbr", false,
		"with -https3, send with BBR instead of NewReno (experimental: lower queueing delay under random loss, slower on clean paths)")
	flags.IntVar(&opts.coverMaxLevel, "cover-max-level", cuventransport.MaxCoverLevel,
		"with -https3, the highest traffic obfuscation level granted to clients, 0 (none) to 2")
	flags.IntVar(&opts.coverMaxMbps, "cover-max-mbps", defaultCoverMbps,
		"with -https3, the limit of all downstream cover traffic together, in Mbit/s (1 to 10000)")
	flags.StringVar(&opts.keyFile, "key-file", "",
		"file with one standard base64 relay key per line (mode 0600 or stricter, or 0640 when owned by root)")
	flags.StringVar(&opts.enrollKeyFile, "enroll-key-file", "",
		"with -https3, file with the relay keys of multi-device codes, in the -key-file format, for device enrollment")
	flags.StringVar(&opts.enrollSocket, "enroll-socket", defaultEnrollSocket,
		"with -enroll-key-file, the socket of the device enrollment helper")
	flags.BoolVar(&opts.generateKey, modeGenerateKey, false, "print a new random relay key and exit")

	flags.StringVar(&opts.acmeDomain, "acme-domain", "", "with -https3, get the certificate for this domain from an ACME CA "+
		"(TLS-ALPN-01 on the TCP decoy, so -listen must use port 443) and accept the CA's terms of service")
	flags.StringVar(&opts.acmeCache, "acme-cache", "", "directory for the ACME account and certificates (default $STATE_DIRECTORY/acme)")
	flags.StringVar(&opts.acmeEmail, "acme-email", "", "optional contact address for the ACME account")
	flags.StringVar(&opts.acmeDirectory, "acme-directory", acme.LetsEncryptURL, "ACME directory URL")

	flags.BoolVar(&opts.generateCert, modeGenerateCert, false,
		"write a new self-signed certificate to -tls-cert and its key to -tls-key, print its pin and exit")
	flags.Var(&opts.certIPs, "cert-ip", "with -generate-cert, an IP address the certificate names (repeatable)")
	flags.Var(&opts.certDNSNames, "cert-dns", "with -generate-cert, a DNS name the certificate names (repeatable)")
	flags.BoolVar(&opts.force, "force", false, "with -generate-cert, replace existing files")
	flags.BoolVar(&opts.printPin, modePrintPin, false, "print the SHA-256 pin of the leaf certificate in -tls-cert and exit")

	flags.BoolVar(&opts.clientPayload, modeClientPayload, false, "print a CUVEN1 client QR payload and exit; secrets are read from files")
	opts.payload.register(flags)
	opts.romeUser.register(flags)
	opts.persona.register(flags)
	opts.wildcard.register(flags)
	opts.rome.register(flags)
	opts.mirage.register(flags)
	opts.mirage.registerTwin(flags)
	opts.mirage.registerDatagramMark(flags)
	opts.operator.register(flags)

	flags.BoolVar(&opts.enrollHelper, modeEnrollHelper, false,
		"serve one device enrollment request of the socket-activated root helper on stdin and stdout, and exit")
	flags.BoolVar(&opts.enrollAdmin, modeEnrollAdmin, false,
		"run one device enrollment admin operation for cuvenctl: OP [op flags] [NAME]")
	flags.StringVar(&opts.admin.root, "root", "", "with -enroll-admin, a directory that prefixes every path (tests only)")
	flags.IntVar(&opts.admin.lockFD, "lock-fd", -1, "with -enroll-admin, a descriptor of /etc/cuven/lock that the caller holds locked")

	opts.extensions = registerExtensionFlags(flags)
	if err := flags.Parse(args); err != nil {
		return opts, err
	}
	err := checkFlags(flags, &opts)
	if err == nil && opts.mode == modeEnrollAdmin {
		opts.adminArgs = flags.Args()
	} else if err == nil && flags.NArg() > 0 {
		err = fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if err != nil {
		fmt.Fprintln(output, err)
		flags.Usage()
		return opts, err
	}
	return opts, nil
}

// checkFlags selects the mode and refuses flags that the mode does not use.
func checkFlags(flags *flag.FlagSet, opts *relayOptions) error {
	var modes []string
	for _, mode := range []struct {
		name    string
		enabled bool
	}{
		{modeGenerateKey, opts.generateKey},
		{modeGenerateCert, opts.generateCert},
		{modePrintPin, opts.printPin},
		{modeClientPayload, opts.clientPayload},
		{modeRomeNewUser, opts.romeUser.enabled},
		{modeEnrollHelper, opts.enrollHelper},
		{modeEnrollAdmin, opts.enrollAdmin},
	} {
		if mode.enabled {
			modes = append(modes, mode.name)
		}
	}
	if len(modes) > 1 {
		return fmt.Errorf("-%s and -%s cannot be combined", modes[0], modes[1])
	}
	if len(modes) == 1 {
		opts.mode = modes[0]
	}
	var err error
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "tcp-decoy":
			opts.tcpDecoySet = true
		case "tcp-carrier":
			opts.tcpCarrierSet = true
		case "cover-max-level":
			opts.coverMaxLevelSet = true
		case "cover-max-mbps":
			opts.coverMaxMbpsSet = true
		case "acme-directory":
			opts.acmeDirectorySet = true
		case "enroll-socket":
			opts.enrollSocketSet = true
		case "max-sessions-per-key":
			opts.maxSessionsPerKeySet = true
		}
		if err != nil {
			return
		}
		allowed := flagModes(f.Name)
		switch {
		case allowed == nil || slices.Contains(allowed, opts.mode):
		case !slices.Contains(allowed, modeServe):
			err = fmt.Errorf("-%s requires -%s", f.Name, strings.Join(allowed, " or -"))
		default:
			err = fmt.Errorf("-%s cannot be used with -%s", f.Name, opts.mode)
		}
	})
	return err
}

// flagModes returns the modes a flag may be used in, or nil for a mode flag.
// Flags not listed configure the relay server.
func flagModes(name string) []string {
	switch {
	case name == modeGenerateKey || name == modeGenerateCert || name == modePrintPin || name == modeClientPayload ||
		name == modeRomeNewUser || name == modeEnrollHelper || name == modeEnrollAdmin:
		return nil
	case name == "root" || name == "lock-fd":
		return []string{modeEnrollAdmin}
	case romeUserFlags[name]:
		return []string{modeClientPayload, modeRomeNewUser}
	case strings.HasPrefix(name, "payload-"):
		return []string{modeClientPayload}
	case name == "rome-user-out" || name == "rome-carriers":
		return []string{modeRomeNewUser}
	case name == "cert-ip" || name == "cert-dns" || name == "force":
		return []string{modeGenerateCert}
	case name == "tls-cert":
		return []string{modeServe, modeGenerateCert, modePrintPin}
	case name == "tls-key":
		return []string{modeServe, modeGenerateCert}
	default:
		return []string{modeServe}
	}
}

func run(ctx context.Context, opts relayOptions) error {
	version := opts.version
	switch version {
	case int(cuventransport.Version3):
	case int(cuventransport.Version1), int(cuventransport.Version2):
		if opts.https3 {
			return errors.New("-https3 requires envelope version 3")
		}
	default:
		return errors.New("-envelope-version must be 3, or 1 or 2 for old raw UDP clients")
	}
	if !opts.https3 {
		if opts.certificate != "" || opts.privateKey != "" {
			return errors.New("-tls-cert and -tls-key require -https3")
		}
		if opts.decoyURL != "" || opts.decoyDir != "" || (opts.tcpDecoySet && opts.tcpDecoy) {
			return errors.New("-decoy-url, -decoy-dir and -tcp-decoy require -https3")
		}
		if opts.tcpCarrierSet && opts.tcpCarrier {
			return errors.New("-tcp-carrier requires -https3")
		}
		if opts.coverMaxLevelSet || opts.coverMaxMbpsSet {
			return errors.New("-cover-max-level and -cover-max-mbps require -https3")
		}
		if opts.enrollKeyFile != "" {
			return errors.New("-enroll-key-file requires -https3")
		}
		if opts.bbr {
			return errors.New("-bbr requires -https3")
		}
	}
	if opts.enrollSocketSet && opts.enrollKeyFile == "" {
		return errors.New("-enroll-socket requires -enroll-key-file")
	}
	if opts.enrollKeyFile != "" && !filepath.IsAbs(opts.enrollSocket) {
		return errors.New("-enroll-socket must be an absolute path")
	}
	maxPeers := opts.maxPeers
	if maxPeers == 0 {
		maxPeers = defaultRawPeers
		if opts.https3 {
			maxPeers = defaultHTTPSPeers
		}
	}
	if maxPeers < 1 || maxPeers > maxPeerLimit {
		return fmt.Errorf("-max-peers must be between 1 and %d, or 0 for the default", maxPeerLimit)
	}
	if opts.maxPeersPerIP < 1 || opts.maxPeersPerIP > maxPeerLimit {
		return fmt.Errorf("-max-peers-per-ip must be between 1 and %d", maxPeerLimit)
	}
	if opts.maxSessionsPerKey < 0 || opts.maxSessionsPerKey > maxPeerLimit {
		return fmt.Errorf("-max-sessions-per-key must be between 0 and %d", maxPeerLimit)
	}
	// Only an explicit -tcp-carrier fails without the decoy, so the default
	// never stops a relay started with -tcp-decoy=false.
	if opts.tcpCarrierSet && opts.tcpCarrier && opts.tcpDecoySet && !opts.tcpDecoy {
		return errors.New("-tcp-carrier requires -tcp-decoy")
	}
	if opts.coverMaxLevel < 0 || opts.coverMaxLevel > cuventransport.MaxCoverLevel {
		return errors.New("-cover-max-level must be 0, 1 or 2")
	}
	if opts.coverMaxMbps < 1 || opts.coverMaxMbps > maxCoverMbps {
		return fmt.Errorf("-cover-max-mbps must be between 1 and %d", maxCoverMbps)
	}
	if opts.decoyURL != "" && opts.decoyDir != "" {
		return errors.New("-decoy-url and -decoy-dir are mutually exclusive")
	}
	if err := checkACMEOptions(opts); err != nil {
		return err
	}
	if err := opts.wildcard.check(opts); err != nil {
		return err
	}
	if err := opts.mirage.check(opts.tcpDecoy); err != nil {
		return err
	}
	if err := opts.persona.check(opts.acmeDomain); err != nil {
		return err
	}

	var quicTLS, tcpTLS *tls.Config
	var certificates *acmeCertificates
	var wildcard *wildcardCertificates
	if opts.https3 && opts.wildcard.domain != "" {
		var err error
		if wildcard, err = newWildcardCertificates(opts, os.Getenv(stateDirectory), os.Getenv(credentialsDirs)); err != nil {
			return err
		}
		quicTLS, tcpTLS = wildcard.tlsConfigs()
	} else if opts.https3 {
		var err error
		quicTLS, tcpTLS, certificates, err = serverTLSConfigs(opts, os.Getenv(stateDirectory))
		if err != nil {
			return err
		}
	}

	sources := keySources{
		keyFile: opts.keyFile, enrollKeyFile: opts.enrollKeyFile, environment: os.Getenv(keyEnvironment),
		credentialsDir: os.Getenv(credentialsDirs), https: opts.https3, rome: opts.https3 && opts.rome.users != "",
	}
	set, err := loadRelayKeys(sources)
	if err != nil {
		return err
	}
	defer set.clear()
	upstream, err := netip.ParseAddrPort(opts.upstream)
	if err != nil || !upstream.Addr().Unmap().IsLoopback() || upstream.Port() == 0 {
		return errors.New("-upstream requires a loopback IP address and port")
	}
	address, err := net.ResolveUDPAddr("udp", opts.listen)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", address)
	if err != nil {
		return err
	}

	config := cuventransport.RelayConfig{
		Upstream: upstream, MaxPeers: maxPeers, MaxPeersPerIP: opts.maxPeersPerIP,
		IdleTimeout: opts.idle, Version: cuventransport.Version(version), MaxSessionsPerKey: opts.maxSessionsPerKey,
		EgressAllow: labEgressAllow(), // nil outside the field lab's build (lab_egress.go)
	}
	if config.Negotiation, err = opts.extensions.apply(opts.https3); err != nil {
		conn.Close()
		return err
	}
	if config.ExitAddresses, err = parseExitAddresses(opts.exitAddress, hostAddressSet); err != nil {
		conn.Close()
		return err
	}
	if !opts.https3 && opts.rome.users != "" {
		conn.Close()
		return errors.New("-rome-users requires -https3")
	}
	if !opts.https3 {
		if opts.operator.counters != "" {
			return errors.New("-operator-counters needs -https3 (the raw UDP relay has no decoy or Mirage to count)")
		}
		if version != int(cuventransport.Version3) {
			log.Printf("warning: envelope version %d has no timestamp, a weaker replay defence and, for version 1, "+
				"a cleartext marker; use it only until old clients are upgraded", version)
		}
		log.Printf("Cuven WireGuard relay listening on %s using raw UDP, envelope version %d and %d key(s)",
			conn.LocalAddr(), version, len(set.relay))
		config.Keys = set.relay
		var how string
		config.MaxSessionsPerKey, how = rawSessionsPerKey(opts, len(set.relay))
		log.Printf("sessions per relay key: %s (%s)", sessionsLimit(config.MaxSessionsPerKey), how)
		if config.MaxSessionsPerKey == 0 && !opts.maxSessionsPerKeySet {
			log.Printf("warning: the key file has a single relay key shared by every device, so its holder can " +
				"occupy every session slot; give each device its own key, or set -max-sessions-per-key")
		}
		notifyReady()
		return cuventransport.ServeRelay(ctx, conn, config)
	}

	ring, err := cuventransport.NewKeyRing(set.relay)
	if err != nil {
		conn.Close()
		return err
	}
	config.KeyRing = ring
	decoySite, err := loadDecoySite(opts)
	if err != nil {
		conn.Close()
		return err
	}
	https3 := cuventransport.HTTPS3Options{
		DecoyURL: opts.decoyURL, DecoyDir: opts.decoyDir, DecoySite: decoySite, ServerHeader: opts.persona.serverHeader, MaxConnectionsPerIP: opts.maxPeersPerIP,
		DisableTCPCarrier: !opts.tcpCarrier, MaxCoverLevel: opts.coverMaxLevel,
		CoverBytesPerSecond:  opts.coverMaxMbps * 1_000_000 / 8,
		BBRCongestionControl: relayBBR(opts.bbr), // -quic-cc (flags_cc.go); -bbr is its alias.
		// The app's speed test of the segment to this relay, for each key
		// (SPEC11 §5): authorized like the carrier, otherwise the decoy.
		SpeedTest:          true,
		EarlyData:          relayEarlyData, // -early-data (flags_early.go, REL-1b)
		EarlyInitiation:    relayEarlyInitiation,
		EarlyWindow:        relayEarlyWindow,
		NoFullPad:          !relayFullPad,         // -fullpad (flags_fullpad.go, DESIGN19 R17)
		AckDecimation:      relayAckDecimation,    // -quic-ack-decimation (flags_ackdec.go)
		ProbeCeiling:       relayProbeCeiling,     // -quic-probe-ceiling (flags_probeceiling.go)
		CoverPauseSilent:   relayCoverPauseSilent, // -cover-pause-silent (flags_probeceiling.go)
		ProbeSplit:         relayProbeSplit,       // -quic-probe-split (flags_probeceiling.go)
		ProbeOnHeard:       relayProbeHeard,       // -quic-probe-heard (flags_probeceiling.go)
		NoServerPersona:    opts.persona.off,
		Mirage:             opts.mirage.mode,
		DatagramMark:       opts.mirage.datagramMark,
		FirstFlightPadding: opts.persona.firstFlightPadding,
		H2liteRelay:        opts.persona.h2lite,
		MirageReport:       opts.mirage.report,
	}
	reloader := newKeyReloader(sources, ring, reloadStatusPath(os.Getenv(stateDirectory)))
	if https3.Rome, err = opts.rome.server(opts.https3); err != nil {
		conn.Close()
		return err
	}
	reloader.rome = https3.Rome
	if https3.Rome != nil {
		log.Printf("Cuven Rome served on the same ports for %d user(s)", https3.Rome.Users())
	}
	if opts.enrollKeyFile != "" {
		router, err := cuvenenroll.NewRouter(set.enroll, cuvenenroll.RouterOptions{
			Helper: cuvenenroll.UnixHelper{Path: opts.enrollSocket, Timeout: helperTimeout},
			Reload: reloader.reload,
		})
		if err != nil {
			conn.Close()
			return err
		}
		reloader.router = router
		https3.Routes = router
	}
	https3.Routes = config.Negotiation.WrapRoutes(ring, https3.Routes)
	udpPort := conn.LocalAddr().(*net.UDPAddr).Port
	var tcp net.Listener
	if opts.tcpDecoy {
		host, _, err := net.SplitHostPort(opts.listen)
		if err != nil {
			conn.Close()
			return err
		}
		tcp, err = listenTCP(ctx, net.JoinHostPort(host, strconv.Itoa(udpPort)))
		if err != nil {
			conn.Close()
			return fmt.Errorf("-tcp-decoy: %w", err)
		}
	}
	log.Printf("Cuven WireGuard relay listening on %s using HTTPS/3, envelope version 3 and %d key(s)", conn.LocalAddr(), len(set.relay))
	if tcp != nil {
		log.Printf("HTTPS decoy listening on TCP %s", tcp.Addr())
		if opts.tcpCarrier {
			log.Printf("Cuven TCP carrier (HTTP/2) served on the same TCP port")
		}
		if socket, ok := tcp.(syscall.Conn); ok {
			if name := congestionControl(socket); name != "" {
				log.Printf("TCP congestion control of the TCP port: %s", name)
			}
		}
	}
	if opts.enrollKeyFile != "" {
		log.Printf("device enrollment enabled for %d code(s)", len(set.enroll))
	}
	log.Printf("Traffic obfuscation: cover level up to %d, at most %d Mbit/s of cover in total", opts.coverMaxLevel, opts.coverMaxMbps)
	if warning := decoyWarning(opts); warning != "" {
		log.Print(warning)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if wildcard != nil {
		go wildcard.run(ctx) // DNS-01 needs no listener
	}
	if tcp != nil && certificates != nil {
		// The listeners are bound, so the CA can reach the TLS-ALPN-01
		// responder while the certificate is requested.
		go certificates.prepare(ctx)
	}
	// Keys are loaded, the listeners are bound and the reload loop runs:
	// systemd may deliver reloads from now on.
	reloader.started(set)
	go reloader.serveHangups(ctx, hangups)
	// DESIGN17 E4: a session granted a downlink controller gets it through patch 19 (downlink_cc.go).
	cuventransport.DownlinkSwitch = downlinkSwitch
	// TCP-TERM: trm sessions get BBRv3 under the same rule as a bb3 grant, else BBRv1 (cuventransport.TrmBBR3).
	cuventransport.TrmBBR3 = trmBBR3
	if https3.Counters, err = opts.operator.start(ctx); err != nil {
		return err
	}
	if https3.Twin, err = opts.mirage.twin(opts.acmeDomain, tcpTLS); err != nil {
		return err
	}
	if https3.Twin != nil {
		// Before the relay reports ready: an origin that is down or not the domain's ends the start here.
		if err := https3.Twin.Check(); err != nil {
			https3.Twin.Listener.Close()
			return err
		}
	}
	if https3.MirageOrigin, err = opts.mirage.mirageOrigin(opts.acmeDomain, tcpTLS); err != nil {
		return err
	}
	if https3.MirageOrigin != nil {
		if tcp == nil {
			return errors.New("-mirage-origin requires the TCP decoy")
		}
		// Before the relay reports ready, as for the twin: an origin that is down or not the domain's ends the start.
		if err := https3.MirageOrigin.CheckMirageOrigin(tcp.Addr()); err != nil {
			return err
		}
	}
	if https3.MirageQUIC, https3.MirageQUICOrigin, err = opts.mirage.quicMode(); err != nil {
		return err
	}
	notifyReady()
	return cuventransport.ServeHTTPSRelay(ctx, conn, tcp, quicTLS, tcpTLS, config, https3)
}

// noDecoyWarning is logged at start by an HTTPS relay without a decoy site
// (DESIGN14 P4a). It is only a log line: nothing on the wire changes, and the
// Cuven-Relay header stays frozen (TestRelayHeaderFrozen in cuventransport).
const noDecoyWarning = "warning: no decoy site is configured (-decoy-url or -decoy-dir): every request that is not an " +
	"authorized Cuven carrier gets a 404 (the persona's empty one, or the stock Go server's with -server-persona=false) " +
	"from a server that announces HTTP/3 and has no site, which an active prober can tell " +
	"apart from an ordinary website; proxy a site you control with -decoy-url or serve one with -decoy-dir"

// decoyWarning returns noDecoyWarning for an HTTPS relay with neither
// -decoy-url nor -decoy-dir, and "" otherwise. A raw UDP relay has no decoy.
func decoyWarning(opts relayOptions) string {
	if !opts.https3 || opts.decoyURL != "" || opts.decoyDir != "" || opts.persona.siteSeed != "" {
		return ""
	}
	return noDecoyWarning
}

// notifyReady tells systemd that the relay serves (Type=notify).
func notifyReady() {
	if err := sdNotify("READY=1"); err != nil {
		log.Printf("cannot notify systemd: %v", err)
	}
}

// keySources are where the relay's keys come from.
type keySources struct {
	keyFile        string // -key-file, or "".
	enrollKeyFile  string // -enroll-key-file, or "".
	environment    string // $CUVEN_RELAY_KEY, or "".
	credentialsDir string // $CREDENTIALS_DIRECTORY, or "".
	// https allows MaxHTTPS3RelayKeys relay keys, and none when there is
	// an enrollment code.
	https bool
	// rome allows no relay key and no enrollment code: Cuven Rome
	// (-rome-users) may be the relay's only service.
	rome bool
}

// keySet is one load of the relay's keys.
type keySet struct {
	relay  [][]byte // Distinct relay keys.
	enroll [][]byte // Distinct code relay keys.
	// The SHA-256 of each file's contents in lowercase hex, or "-" when
	// the file is not used or could not be read.
	relayDigest, enrollDigest string
}

func (s keySet) clear() {
	for _, key := range append(s.relay, s.enroll...) {
		clear(key)
	}
}

// The stages at which loading keys fails, as the reload status names them.
const (
	stageRead      = "read"
	stageParse     = "parse"
	stageLimit     = "limit"
	stageDuplicate = "duplicate"
	stageEmpty     = "empty"
)

// loadError is an error of loading keys with its stage.
type loadError struct {
	stage string
	err   error
}

func (e *loadError) Error() string { return e.err.Error() }

func (e *loadError) Unwrap() error { return e.err }

func stageError(stage string, err error) error { return &loadError{stage: stage, err: err} }

// stageOf returns the stage of a loading error; an error without one failed
// reading.
func stageOf(err error) string {
	if e, ok := errors.AsType[*loadError](err); ok {
		return e.stage
	}
	return stageRead
}

// prefixed adds context to a loading error and keeps its stage.
func prefixed(prefix string, err error) error {
	return stageError(stageOf(err), fmt.Errorf("%s: %w", prefix, err))
}

// The permission rules of key files (C A13).
var (
	// keyFileRule: no group write or execute and nothing for others; group
	// read only for a file owned by root (root:cuven-relay 0640).
	keyFileRule = permissionRule{forbidden: 0o037, groupReadNeedsRoot: true}
	// credentialRule: systemd shows credentials as group-readable when it
	// grants access with an ACL, so only access by others is refused.
	credentialRule = permissionRule{forbidden: 0o007}
)

// permissionRule is what readKeyFile accepts of a file's mode and owner.
type permissionRule struct {
	forbidden          fs.FileMode
	groupReadNeedsRoot bool
}

// fileOwner returns the owner of a file; tests replace it.
var fileOwner = func(info fs.FileInfo) (uint32, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return stat.Uid, true
}

// loadRelayKeys merges the relay keys from the environment, a key file and a
// systemd credential, and reads the enrollment keys (§7.2). Error messages
// never contain key material; their stage is told by stageOf.
func loadRelayKeys(src keySources) (keySet, error) {
	set := keySet{relayDigest: "-", enrollDigest: "-"}
	fail := func(err error) (keySet, error) {
		set.clear()
		set.relay, set.enroll = nil, nil
		return set, err
	}
	limit := maxRelayKeys
	if src.https {
		limit = cuventransport.MaxHTTPS3RelayKeys
	}
	var keys [][]byte
	if src.environment != "" {
		key, err := decodeRelayKey([]byte(src.environment))
		if err != nil {
			return fail(stageError(stageParse, errors.New(keyEnvironment+" must contain a 32-byte nonzero key in standard base64")))
		}
		keys = append(keys, key)
	}
	if src.keyFile != "" {
		fileKeys, digest, err := readKeyFile(src.keyFile, keyFileRule, limit)
		set.relayDigest = digest
		if err != nil {
			return fail(prefixed("-key-file", err))
		}
		keys = append(keys, fileKeys...)
	}
	if src.credentialsDir != "" {
		credentialKeys, _, err := readKeyFile(filepath.Join(src.credentialsDir, credentialName), credentialRule, limit)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fail(prefixed("credential "+credentialName, err))
		}
		keys = append(keys, credentialKeys...)
	}
	set.relay = distinctKeys(keys)
	if len(set.relay) > limit {
		return fail(stageError(stageLimit, fmt.Errorf("at most %d relay keys are supported", limit)))
	}
	if src.enrollKeyFile != "" {
		codes, digest, err := readKeyFile(src.enrollKeyFile, keyFileRule, cuvenenroll.MaxCodes)
		set.enrollDigest = digest
		if err != nil {
			return fail(prefixed("-enroll-key-file", err))
		}
		set.enroll = distinctKeys(codes)
	}
	for _, code := range set.enroll {
		if slices.ContainsFunc(set.relay, func(key []byte) bool { return bytes.Equal(key, code) }) {
			return fail(stageError(stageDuplicate, errors.New("a key is both a relay key and an enrollment key")))
		}
	}
	switch {
	case len(set.relay) != 0:
	case src.enrollKeyFile != "" && len(set.enroll) != 0:
		if !src.https {
			return fail(stageError(stageEmpty, errors.New("device enrollment requires -https3")))
		}
	case src.rome:
	case src.enrollKeyFile != "":
		return fail(stageError(stageEmpty, errors.New("no relay key and no enrollment code")))
	default:
		return fail(stageError(stageEmpty, errors.New("no relay key: set "+keyEnvironment+", use -key-file or provide the "+credentialName+" credential")))
	}
	return set, nil
}

// distinctKeys returns keys without repeats; it clears the repeats.
func distinctKeys(keys [][]byte) [][]byte {
	var unique [][]byte
	for _, key := range keys {
		if slices.ContainsFunc(unique, func(existing []byte) bool { return bytes.Equal(existing, key) }) {
			clear(key)
			continue
		}
		unique = append(unique, key)
	}
	return unique
}

// readKeyFile reads one base64 key per line, at most limit keys, and returns
// them with the SHA-256 of the file's contents in hex ("-" when it was not
// read). Blank lines and text after '#' are ignored; a file without keys is
// valid. The file must be a regular file of at most 64 KiB that rule
// accepts.
func readKeyFile(path string, rule permissionRule, limit int) ([][]byte, string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, "-", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, "-", err
	}
	if !info.Mode().IsRegular() {
		return nil, "-", errors.New("key file must be a regular file")
	}
	mode := info.Mode().Perm()
	if mode&rule.forbidden != 0 {
		return nil, "-", fmt.Errorf("key file mode %04o allows access by group or others; restrict it, for example with chmod 600", mode)
	}
	if rule.groupReadNeedsRoot && mode&0o040 != 0 {
		if owner, ok := fileOwner(info); !ok || owner != 0 {
			return nil, "-", fmt.Errorf("key file mode %04o allows access by group or others, which only a file owned by root may; "+
				"restrict it, for example with chmod 600", mode)
		}
	}
	data, err := io.ReadAll(io.LimitReader(file, maxKeyFileSize+1))
	defer clear(data)
	if err != nil {
		return nil, "-", err
	}
	if len(data) > maxKeyFileSize {
		return nil, "-", errors.New("key file is too large")
	}
	digest := sha256.Sum256(data)
	hexDigest := hex.EncodeToString(digest[:])
	var keys [][]byte
	fail := func(err error) ([][]byte, string, error) {
		for _, key := range keys {
			clear(key)
		}
		return nil, hexDigest, err
	}
	number := 0
	for line := range bytes.Lines(data) {
		number++
		if comment := bytes.IndexByte(line, '#'); comment >= 0 {
			line = line[:comment]
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		key, err := decodeRelayKey(line)
		if err != nil {
			return fail(stageError(stageParse, fmt.Errorf("line %d is not a 32-byte nonzero key in standard base64", number)))
		}
		keys = append(keys, key)
		if len(keys) > limit {
			return fail(stageError(stageLimit, fmt.Errorf("key file holds more than %d keys", limit)))
		}
	}
	return keys, hexDigest, nil
}

// decodeRelayKey decodes a 32-byte nonzero key in standard base64, with or
// without padding. It is also used for WireGuard keys.
func decodeRelayKey(value []byte) ([]byte, error) {
	var decoded [48]byte
	defer clear(decoded[:])
	for _, encoding := range []*base64.Encoding{base64.StdEncoding.Strict(), base64.RawStdEncoding.Strict()} {
		if encoding.DecodedLen(len(value)) > len(decoded) {
			continue
		}
		n, err := encoding.Decode(decoded[:], value)
		var zero [cuventransport.KeySize]byte
		if err == nil && n == cuventransport.KeySize && !bytes.Equal(decoded[:n], zero[:]) {
			return bytes.Clone(decoded[:n]), nil
		}
	}
	return nil, errors.New("invalid relay key")
}

func writeNewKey(w io.Writer) error {
	key := make([]byte, cuventransport.KeySize)
	defer clear(key)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	_, err := fmt.Fprintln(w, base64.StdEncoding.EncodeToString(key))
	return err
}

// rawSessionsDefault is -max-sessions-per-key's raw UDP default when the key
// file holds more than one key (one per device), as the installer's HTTPS
// value.
const rawSessionsDefault = 4

// rawSessionsPerKey returns the raw UDP relay's sessions-per-key cap and how
// it was chosen: an explicit -max-sessions-per-key always wins (0 included);
// otherwise rawSessionsDefault with more than one key, and 0 (unlimited)
// with a single key, which devices then share, so a default cap would cut
// them off on upgrade.
func rawSessionsPerKey(opts relayOptions, keys int) (int, string) {
	switch {
	case opts.maxSessionsPerKeySet:
		return opts.maxSessionsPerKey, "set by -max-sessions-per-key"
	case keys > 1:
		return rawSessionsDefault, fmt.Sprintf("default for a key file with %d keys, one per device", keys)
	default:
		return 0, "default for a key file with a single shared key"
	}
}

func sessionsLimit(n int) string {
	if n == 0 {
		return "unlimited"
	}
	return strconv.Itoa(n)
}
