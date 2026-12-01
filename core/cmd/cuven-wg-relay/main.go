package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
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

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"golang.org/x/crypto/acme"
)

const (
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

// Modes other than serving, selected by the flag of the same name.
const (
	modeServe         = ""
	modeGenerateKey   = "generate-key"
	modeGenerateCert  = "generate-cert"
	modePrintPin      = "print-pin"
	modeClientPayload = "client-payload"
	modeEnrollHelper  = "enroll-helper"
	modeEnrollAdmin   = "enroll-admin"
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

	tcpCarrier       bool
	tcpCarrierSet    bool
	coverMaxLevel    int
	coverMaxLevelSet bool
	coverMaxMbps     int
	coverMaxMbpsSet  bool

	acmeDomain       string
	acmeCache        string
	acmeEmail        string
	acmeDirectory    string
	acmeDirectorySet bool

	generateCert bool
	printPin     bool
	force        bool
	certIPs      stringList
	certDNSNames stringList

	clientPayload bool
	payload       payloadOptions

	enrollHelper bool
	enrollAdmin  bool
	admin        adminOptions
	// adminArgs are the operation, its flags and its operand.
	adminArgs []string
}

// stringList collects the values of a repeatable flag.
type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }

func (l *stringList) Set(value string) error {
	*l = append(*l, value)
	return nil
}

func main() {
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
	flags.IntVar(&opts.maxPeers, "max-peers", 64, "maximum concurrent upstream sessions")
	flags.IntVar(&opts.maxPeersPerIP, "max-peers-per-ip", 4, "maximum concurrent sessions or HTTPS/3 connections per IPv4 address or IPv6 /64")
	flags.DurationVar(&opts.idle, "idle-timeout", time.Minute, "evict a session after this much time without client data")
	flags.IntVar(&opts.version, "envelope-version", int(cuventransport.Version3),
		"envelope version; 1 and 2 are deprecated and allowed only for raw UDP serving old clients")
	flags.BoolVar(&opts.https3, "https3", false, "serve Cuven v3 over HTTP/3 CONNECT-UDP")
	flags.StringVar(&opts.certificate, "tls-cert", "", "certificate chain PEM for HTTPS/3; written by -generate-cert, read by -print-pin")
	flags.StringVar(&opts.privateKey, "tls-key", "", "certificate private key PEM for HTTPS/3; written by -generate-cert")
	flags.StringVar(&opts.decoyURL, "decoy-url", "", "with -https3, reverse proxy other requests to this http or https origin")
	flags.StringVar(&opts.decoyDir, "decoy-dir", "", "with -https3, serve other requests from this static file directory")
	flags.BoolVar(&opts.tcpDecoy, "tcp-decoy", true, "with -https3, also serve the decoy over TLS on TCP at the -listen address")
	flags.BoolVar(&opts.tcpCarrier, "tcp-carrier", true,
		"with -https3 and -tcp-decoy, also serve the Cuven TCP carrier (HTTP/2) on the TCP port, for networks that block UDP")
	flags.IntVar(&opts.coverMaxLevel, "cover-max-level", cuventransport.MaxCoverLevel,
		"with -https3, the highest traffic obfuscation level granted to clients, 0 (none) to 2")
	flags.IntVar(&opts.coverMaxMbps, "cover-max-mbps", defaultCoverMbps,
		"with -https3, the limit of all downstream cover traffic together, in Mbit/s (1 to 10000)")
	flags.StringVar(&opts.keyFile, "key-file", "", "file with one standard base64 relay key per line (mode 0600 or stricter)")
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

	flags.BoolVar(&opts.enrollHelper, modeEnrollHelper, false,
		"serve one device enrollment request of the socket-activated root helper on stdin and stdout, and exit")
	flags.BoolVar(&opts.enrollAdmin, modeEnrollAdmin, false,
		"run one device enrollment admin operation for cuvenctl: OP [op flags] [NAME]")
	flags.StringVar(&opts.admin.root, "root", "", "with -enroll-admin, a directory that prefixes every path (tests only)")
	flags.IntVar(&opts.admin.lockFD, "lock-fd", -1, "with -enroll-admin, a descriptor of /etc/cuven/lock that the caller holds locked")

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
		}
		if err != nil {
			return
		}
		allowed := flagModes(f.Name)
		switch {
		case allowed == nil || slices.Contains(allowed, opts.mode):
		case len(allowed) == 1 && allowed[0] != modeServe:
			err = fmt.Errorf("-%s requires -%s", f.Name, allowed[0])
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
		name == modeEnrollHelper || name == modeEnrollAdmin:
		return nil
	case name == "root" || name == "lock-fd":
		return []string{modeEnrollAdmin}
	case strings.HasPrefix(name, "payload-"):
		return []string{modeClientPayload}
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

	var quicTLS, tcpTLS *tls.Config
	var certificates *acmeCertificates
	if opts.https3 {
		var err error
		quicTLS, tcpTLS, certificates, err = serverTLSConfigs(opts, os.Getenv(stateDirectory))
		if err != nil {
			return err
		}
	}

	keys, err := loadRelayKeys(opts.keyFile, os.Getenv(keyEnvironment), os.Getenv(credentialsDirs))
	if err != nil {
		return err
	}
	defer func() {
		for _, key := range keys {
			clear(key)
		}
	}()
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
		Keys: keys, Upstream: upstream, MaxPeers: opts.maxPeers, MaxPeersPerIP: opts.maxPeersPerIP,
		IdleTimeout: opts.idle, Version: cuventransport.Version(version),
	}
	if !opts.https3 {
		if version != int(cuventransport.Version3) {
			log.Printf("warning: envelope version %d has no timestamp, a weaker replay defence and, for version 1, "+
				"a cleartext marker; use it only until old clients are upgraded", version)
		}
		log.Printf("Cuven WireGuard relay listening on %s using raw UDP, envelope version %d and %d key(s)",
			conn.LocalAddr(), version, len(keys))
		return cuventransport.ServeRelay(ctx, conn, config)
	}

	https3 := cuventransport.HTTPS3Options{
		DecoyURL: opts.decoyURL, DecoyDir: opts.decoyDir, MaxConnectionsPerIP: opts.maxPeersPerIP,
		DisableTCPCarrier: !opts.tcpCarrier, MaxCoverLevel: opts.coverMaxLevel,
		CoverBytesPerSecond: opts.coverMaxMbps * 1_000_000 / 8,
	}
	udpPort := conn.LocalAddr().(*net.UDPAddr).Port
	var tcp net.Listener
	if opts.tcpDecoy {
		host, _, err := net.SplitHostPort(opts.listen)
		if err != nil {
			conn.Close()
			return err
		}
		tcp, err = net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(udpPort)))
		if err != nil {
			conn.Close()
			return fmt.Errorf("-tcp-decoy: %w", err)
		}
	}
	log.Printf("Cuven WireGuard relay listening on %s using HTTPS/3, envelope version 3 and %d key(s)", conn.LocalAddr(), len(keys))
	if tcp != nil {
		log.Printf("HTTPS decoy listening on TCP %s", tcp.Addr())
		if opts.tcpCarrier {
			log.Printf("Cuven TCP carrier (HTTP/2) served on the same TCP port")
		}
	}
	log.Printf("Traffic obfuscation: cover level up to %d, at most %d Mbit/s of cover in total", opts.coverMaxLevel, opts.coverMaxMbps)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if tcp != nil && certificates != nil {
		// The listeners are bound, so the CA can reach the TLS-ALPN-01
		// responder while the certificate is requested.
		go certificates.prepare(ctx)
	}
	return cuventransport.ServeHTTPSRelay(ctx, conn, tcp, quicTLS, tcpTLS, config, https3)
}

// loadRelayKeys merges the keys from the environment, a key file and a
// systemd credential. Error messages never contain key material.
func loadRelayKeys(keyFile, environment, credentialsDir string) ([][]byte, error) {
	var keys [][]byte
	if environment != "" {
		key, err := decodeRelayKey([]byte(environment))
		if err != nil {
			return nil, errors.New(keyEnvironment + " must contain a 32-byte nonzero key in standard base64")
		}
		keys = append(keys, key)
	}
	if keyFile != "" {
		fileKeys, err := readKeyFile(keyFile, 0o077)
		if err != nil {
			return nil, fmt.Errorf("-key-file: %w", err)
		}
		keys = append(keys, fileKeys...)
	}
	if credentialsDir != "" {
		// systemd shows credentials as group-readable when it grants access
		// with an ACL, so only access by others is refused here.
		credentialKeys, err := readKeyFile(filepath.Join(credentialsDir, credentialName), 0o007)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("credential %s: %w", credentialName, err)
		}
		keys = append(keys, credentialKeys...)
	}
	var unique [][]byte
	for _, key := range keys {
		duplicate := false
		for _, existing := range unique {
			duplicate = duplicate || bytes.Equal(existing, key)
		}
		if !duplicate {
			unique = append(unique, key)
		}
	}
	if len(unique) == 0 {
		return nil, errors.New("no relay key: set " + keyEnvironment + ", use -key-file or provide the " + credentialName + " credential")
	}
	if len(unique) > maxRelayKeys {
		return nil, fmt.Errorf("at most %d relay keys are supported", maxRelayKeys)
	}
	return unique, nil
}

// readKeyFile reads one base64 key per line. Blank lines and text after '#'
// are ignored. Files with any permission bit in forbidden are refused.
func readKeyFile(path string, forbidden fs.FileMode) ([][]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("key file must be a regular file")
	}
	if info.Mode().Perm()&forbidden != 0 {
		return nil, fmt.Errorf("key file mode %04o allows access by group or others; restrict it, for example with chmod 600",
			info.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(file, maxKeyFileSize+1))
	defer clear(data)
	if err != nil {
		return nil, err
	}
	if len(data) > maxKeyFileSize {
		return nil, errors.New("key file is too large")
	}
	var keys [][]byte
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
			return nil, fmt.Errorf("line %d is not a 32-byte nonzero key in standard base64", number)
		}
		keys = append(keys, key)
		if len(keys) > maxRelayKeys {
			return nil, fmt.Errorf("key file holds more than %d keys", maxRelayKeys)
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("key file holds no keys")
	}
	return keys, nil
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
