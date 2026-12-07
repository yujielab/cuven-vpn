package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"

	"github.com/yujielab/cuven-vpn/core/rome"
)

const modeRomeNewUser = "rome-new-user"

// romeUserOptions are the flags of -rome-new-user besides the -payload-* flags it shares with -client-payload.
type romeUserOptions struct {
	enabled  bool
	userOut  string
	carriers int
}

func (o *romeUserOptions) register(flags *flag.FlagSet) {
	flags.BoolVar(&o.enabled, modeRomeNewUser, false,
		"create a Cuven Rome user: write its users-file line to -rome-user-out, print its ROME1 link and exit")
	flags.StringVar(&o.userOut, "rome-user-out", "",
		"with -rome-new-user, a new file that receives the user's line for the -rome-users file (key ID and public key)")
	flags.IntVar(&o.carriers, "rome-carriers", 3,
		"with -rome-new-user, the carriers the link allows: 1 HTTP/3, 2 HTTP/2 over TCP, 3 both")
}

// romeUserFlags are the -payload-* flags that -rome-new-user uses.
var romeUserFlags = map[string]bool{
	"payload-host": true, "payload-port": true, "payload-sni": true, "payload-pin": true, "payload-name": true,
}

// newRomeUser creates a Rome user (ROME-v1 §3, §10.4): a random key ID and Ed25519 key. It writes the users-file
// line, which holds only the key ID and the public key, to a new file at o.userOut, then prints the ROME1 link,
// which holds the private key, to w. The private key exists only in the link: the server keeps the public key.
// Errors never contain key material.
func newRomeUser(p payloadOptions, o romeUserOptions, w io.Writer) error {
	link, err := romeLinkTemplate(p, o)
	if err != nil {
		return err
	}
	if o.userOut == "" {
		return errors.New("-rome-new-user requires -rome-user-out")
	}
	if _, err := rand.Read(link.KeyID[:]); err != nil {
		return err
	}
	if _, err := rand.Read(link.Seed[:]); err != nil {
		return err
	}
	defer clear(link.Seed[:])
	text, err := link.Encode()
	if err != nil {
		return fmt.Errorf("-rome-new-user: %w", err)
	}
	public := link.PrivateKey().Public().(ed25519.PublicKey)
	line := base64.RawURLEncoding.EncodeToString(link.KeyID[:]) + " " + base64.RawURLEncoding.EncodeToString(public) + "\n"
	file, err := os.OpenFile(o.userOut, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("-rome-user-out: %w", err)
	}
	if _, err := io.WriteString(file, line); err != nil {
		file.Close()
		os.Remove(o.userOut)
		return fmt.Errorf("-rome-user-out: %w", err)
	}
	if err := file.Close(); err != nil {
		os.Remove(o.userOut)
		return fmt.Errorf("-rome-user-out: %w", err)
	}
	_, err = fmt.Fprintln(w, text)
	return err
}

// romeLinkTemplate checks the public flags of -rome-new-user and returns the link without its keys.
func romeLinkTemplate(p payloadOptions, o romeUserOptions) (rome.Link, error) {
	var link rome.Link
	if p.name == "" {
		return link, errors.New("-rome-new-user requires -payload-name")
	}
	if p.host == "" {
		return link, errors.New("-rome-new-user requires -payload-host")
	}
	if p.serverName == "" && p.pin == "" {
		return link, errors.New("-rome-new-user requires -payload-sni or -payload-pin")
	}
	link.Name = p.name
	if !validRomeName(p.name) {
		return link, errors.New("-payload-name must be 1 to 64 printable characters")
	}
	for _, host := range strings.Split(p.host, ",") {
		addr, err := netip.ParseAddr(host)
		if err != nil || addr.Zone() != "" || addr.Is4In6() {
			return link, errors.New("-payload-host must be IPv4 or IPv6 addresses, separated by commas")
		}
		link.Hosts = append(link.Hosts, addr)
	}
	if len(link.Hosts) > 8 {
		return link, errors.New("-payload-host takes at most 8 addresses")
	}
	if p.port < 1 || p.port > 65535 {
		return link, errors.New("-payload-port must be 1 to 65535")
	}
	link.Port = uint16(p.port)
	link.SNI = p.serverName
	if p.pin != "" {
		pin, err := hex.DecodeString(p.pin)
		if err != nil || len(pin) != 32 || p.pin != strings.ToLower(p.pin) {
			return link, errors.New("-payload-pin must be 64 lowercase hexadecimal digits")
		}
		link.Pin = pin
	}
	if o.carriers < 1 || o.carriers > rome.CarrierQUIC|rome.CarrierTCP {
		return link, errors.New("-rome-carriers must be 1, 2 or 3")
	}
	link.Carriers = o.carriers
	return link, nil
}

// validRomeName reports whether a display name is 1–64 printable characters without line breaks.
func validRomeName(name string) bool {
	n := 0
	for _, r := range name {
		if r == '�' || r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == ' ' || r == ' ' {
			return false
		}
		n++
	}
	return n >= 1 && n <= 64
}
