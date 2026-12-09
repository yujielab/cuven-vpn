package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/yujielab/cuven-vpn/core/cuvenpayload"
)

const maxSecretFileSize = 256

// payloadOptions holds the -payload-* flags of -client-payload. Public values
// come from flags; secret keys only from files, so they never appear in a
// process list or shell history.
type payloadOptions struct {
	host             string
	port             int
	serverName       string
	pin              string
	name             string
	addresses        stringList
	altHosts         stringList
	serverPublicKey  string
	privateKeyFile   string
	presharedKeyFile string
	relayKeyFile     string
}

func (o *payloadOptions) register(flags *flag.FlagSet) {
	flags.StringVar(&o.host, "payload-host", "", "with -client-payload, the relay's public IPv4 or IPv6 address; with -rome-new-user, up to 8 addresses separated by commas")
	flags.IntVar(&o.port, "payload-port", 443, "with -client-payload, the relay's UDP port; with -rome-new-user, its UDP and TCP port")
	flags.StringVar(&o.serverName, "payload-sni", "", "with -client-payload or -rome-new-user, the TLS server name of a CA-signed relay certificate")
	flags.StringVar(&o.pin, "payload-pin", "", "with -client-payload or -rome-new-user, the relay certificate pin that -print-pin prints")
	flags.StringVar(&o.name, "payload-name", "", "with -client-payload, an optional display name of up to 32 characters from A-Z a-z 0-9 . _ -; with -rome-new-user, the required display name of up to 64 characters")
	flags.Var(&o.addresses, "payload-address", "with -client-payload, a client tunnel address ip/prefix (repeatable, at most one IPv4 and one IPv6)")
	flags.Var(&o.altHosts, "payload-alt-host", "with -client-payload, an additional numeric relay address for multi-address failover, embedded as \"ha\" (repeatable, at most two)")
	flags.StringVar(&o.serverPublicKey, "payload-server-public-key", "", "with -client-payload, the server's WireGuard public key")
	flags.StringVar(&o.privateKeyFile, "payload-private-key-file", "", "with -client-payload, a file holding the client's WireGuard private key")
	flags.StringVar(&o.presharedKeyFile, "payload-preshared-key-file", "", "with -client-payload, an optional file holding the WireGuard preshared key")
	flags.StringVar(&o.relayKeyFile, "payload-relay-key-file", "", "with -client-payload, a file holding the client's single relay key")
}

// payloadFlags names the flag behind each payload field in error messages.
var payloadFlags = map[string]string{
	"n":   "-payload-name",
	"h":   "-payload-host",
	"ha":  "-payload-alt-host",
	"p":   "-payload-port",
	"sni": "-payload-sni",
	"pin": "-payload-pin",
	"k":   "-payload-private-key-file",
	"pk":  "-payload-server-public-key",
	"psk": "-payload-preshared-key-file",
	"rk":  "-payload-relay-key-file",
	"a":   "-payload-address",
}

// writeClientPayload prints the CUVEN1 text for one client. Errors never
// contain key material.
func writeClientPayload(opts payloadOptions, w io.Writer) error {
	for _, required := range []struct{ flag, value string }{
		{"-payload-host", opts.host},
		{"-payload-server-public-key", opts.serverPublicKey},
		{"-payload-private-key-file", opts.privateKeyFile},
		{"-payload-relay-key-file", opts.relayKeyFile},
	} {
		if required.value == "" {
			return fmt.Errorf("-client-payload requires %s", required.flag)
		}
	}
	if len(opts.addresses) == 0 {
		return errors.New("-client-payload requires -payload-address")
	}
	if opts.serverName == "" && opts.pin == "" {
		return errors.New("-client-payload requires -payload-sni or -payload-pin")
	}
	payload := cuvenpayload.Payload{
		Version:        cuvenpayload.Version,
		Type:           cuvenpayload.TypeWireGuard,
		Name:           opts.name,
		Host:           opts.host,
		HostAlternates: opts.altHosts,
		Port:           opts.port,
		ServerName:     opts.serverName,
		CertificatePin: opts.pin,
		PeerPublicKey:  opts.serverPublicKey,
		Addresses:      opts.addresses,
	}
	var err error
	if payload.PrivateKey, err = readSecretKey(opts.privateKeyFile); err != nil {
		return fmt.Errorf("-payload-private-key-file: %w", err)
	}
	if opts.presharedKeyFile != "" {
		if payload.PresharedKey, err = readSecretKey(opts.presharedKeyFile); err != nil {
			return fmt.Errorf("-payload-preshared-key-file: %w", err)
		}
	}
	if payload.RelayKey, err = readSecretKey(opts.relayKeyFile); err != nil {
		return fmt.Errorf("-payload-relay-key-file: %w", err)
	}
	text, err := cuvenpayload.Encode(payload)
	if err != nil {
		var field *cuvenpayload.FieldError
		if errors.As(err, &field) && payloadFlags[field.Key] != "" {
			return fmt.Errorf("%s: %s", payloadFlags[field.Key], field.Reason)
		}
		return fmt.Errorf("-client-payload: %w", err)
	}
	_, err = fmt.Fprintln(w, text)
	return err
}

// readSecretKey reads a file holding one 32-byte nonzero key in standard
// base64, optionally followed by a line break, as wg genkey, wg genpsk and
// -generate-key write it, and returns the key in padded standard base64. The
// file must be a regular file without any permission for group or others.
// Errors never contain the file's content.
func readSecretKey(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("key file must be a regular file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("key file mode %04o allows access by group or others; restrict it, for example with chmod 600",
			info.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(file, maxSecretFileSize+1))
	defer clear(data)
	if err != nil {
		return "", err
	}
	if len(data) > maxSecretFileSize {
		return "", errors.New("key file is too large")
	}
	line, ok := bytes.CutSuffix(data, []byte("\n"))
	if ok {
		line, _ = bytes.CutSuffix(line, []byte("\r"))
	}
	invalid := errors.New("key file must hold one 32-byte nonzero key in standard base64")
	// The base64 decoder would skip line breaks inside the key.
	if bytes.ContainsAny(line, "\r\n") {
		return "", invalid
	}
	key, err := decodeRelayKey(line)
	if err != nil {
		return "", invalid
	}
	defer clear(key)
	return base64.StdEncoding.EncodeToString(key), nil
}
