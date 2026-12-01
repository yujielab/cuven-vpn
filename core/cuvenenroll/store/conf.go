package store

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

const confFile = "wg-cuven.conf"

// The [Interface] keys that wg-quick handles and wg does not; the stripped
// configuration for wg syncconf leaves them out.
var wgQuickKeys = map[string]bool{
	"address": true, "dns": true, "mtu": true, "table": true, "preup": true,
	"postup": true, "predown": true, "postdown": true, "saveconfig": true,
}

// The [Peer] keys a peer may carry.
var peerKeys = map[string]bool{
	"publickey": true, "presharedkey": true, "allowedips": true, "endpoint": true, "persistentkeepalive": true,
}

// clientComment matches the "# Client = name" line cuvenctl writes into a peer.
var clientComment = regexp.MustCompile(`^\s*#\s*Client\s*=\s*([A-Za-z0-9._-]{1,32})\s*$`)

// ipv6Net is the IPv6 tunnel network; an interface address in it turns IPv6 on.
var ipv6Net = netip.MustParsePrefix("fd66:66::/64")

// wgConf is the parsed WireGuard configuration. It keeps the lines, so the
// file changes only where a peer is added or removed.
type wgConf struct {
	lines      []string
	privateKey []byte
	addresses  []netip.Prefix // [Interface] Address
	ipv6       bool
	peers      []*confPeer
}

type confPeer struct {
	// start and end bound the peer's lines, blank lines before its header
	// included.
	start, end   int
	name         string // from "# Client = name", or ""
	publicKey    string // canonical base64
	presharedKey string // canonical base64, or ""
	allowedIPs   []netip.Prefix
}

// confLine splits a line into its key and value, without the comment.
func confLine(line string) (key, value string, ok bool) {
	stripped, _, _ := strings.Cut(line, "#")
	key, value, ok = strings.Cut(stripped, "=")
	return strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(value), ok
}

func section(line string) (string, bool) {
	stripped, _, _ := strings.Cut(line, "#")
	stripped = strings.TrimSpace(stripped)
	if strings.HasPrefix(stripped, "[") && strings.HasSuffix(stripped, "]") {
		return strings.ToLower(stripped), true
	}
	return "", false
}

func parsePrefixes(value string) ([]netip.Prefix, bool) {
	var list []netip.Prefix
	for item := range strings.SplitSeq(value, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(item)
		if err != nil {
			addr, addrErr := netip.ParseAddr(item)
			if addrErr != nil {
				return nil, false
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		list = append(list, prefix)
	}
	return list, true
}

// parseConf parses the configuration as wg-quick accepts it: comments,
// blank lines, any key case, spaces around "=", Endpoint and
// PersistentKeepalive in peers and unknown [Interface] keys. Errors name the
// line, never a value.
func parseConf(data []byte) (*wgConf, error) {
	conf := &wgConf{lines: lines(data)}
	current := ""
	sections := 0
	var peer *confPeer
	lastContent := -1
	for i, line := range conf.lines {
		trimmed := strings.TrimSpace(line)
		if name, ok := section(line); ok {
			start := i
			for start > lastContent+1 && strings.TrimSpace(conf.lines[start-1]) == "" {
				start--
			}
			if peer != nil {
				peer.end = start
			}
			peer = nil
			switch name {
			case "[interface]":
				if sections > 0 {
					return nil, lineError(confFile, i+1, "[Interface] must be the first and only interface section")
				}
			case "[peer]":
				if sections == 0 {
					return nil, lineError(confFile, i+1, "[Peer] before [Interface]")
				}
				peer = &confPeer{start: start}
				conf.peers = append(conf.peers, peer)
			default:
				return nil, lineError(confFile, i+1, "unknown section")
			}
			current = name
			sections++
			lastContent = i
			continue
		}
		if trimmed == "" {
			continue
		}
		lastContent = i
		if strings.HasPrefix(trimmed, "#") {
			if m := clientComment.FindStringSubmatch(line); m != nil && peer != nil && peer.name == "" {
				peer.name = m[1]
			}
			continue
		}
		key, value, ok := confLine(line)
		if !ok || key == "" {
			return nil, lineError(confFile, i+1, "not a section, a key = value line or a comment")
		}
		switch current {
		case "":
			return nil, lineError(confFile, i+1, "a key outside a section")
		case "[interface]":
			switch key {
			case "privatekey":
				key, ok := decodeKey(value)
				if !ok {
					return nil, lineError(confFile, i+1, "invalid PrivateKey")
				}
				conf.privateKey = key
			case "address":
				list, ok := parsePrefixes(value)
				if !ok {
					return nil, lineError(confFile, i+1, "invalid Address")
				}
				conf.addresses = append(conf.addresses, list...)
			}
		case "[peer]":
			if !peerKeys[key] {
				return nil, lineError(confFile, i+1, "unknown key in a [Peer] section")
			}
			switch key {
			case "publickey":
				if !validKeyText(value) {
					return nil, lineError(confFile, i+1, "invalid PublicKey")
				}
				peer.publicKey = value
			case "presharedkey":
				if !validKeyText(value) {
					return nil, lineError(confFile, i+1, "invalid PresharedKey")
				}
				peer.presharedKey = value
			case "allowedips":
				list, ok := parsePrefixes(value)
				if !ok {
					return nil, lineError(confFile, i+1, "invalid AllowedIPs")
				}
				peer.allowedIPs = append(peer.allowedIPs, list...)
			}
		}
	}
	if peer != nil {
		peer.end = lastContent + 1
	}
	if sections == 0 {
		return nil, fmt.Errorf("%s: no [Interface] section", confFile)
	}
	if conf.privateKey == nil {
		return nil, fmt.Errorf("%s: the [Interface] section has no PrivateKey", confFile)
	}
	seen := map[string]bool{}
	for _, p := range conf.peers {
		if p.publicKey == "" {
			return nil, lineError(confFile, p.start+1, "a [Peer] section has no PublicKey")
		}
		if seen[p.publicKey] {
			return nil, lineError(confFile, p.start+1, "a peer is listed twice")
		}
		seen[p.publicKey] = true
	}
	for _, address := range conf.addresses {
		if ipv6Net.Contains(address.Addr()) {
			conf.ipv6 = true
		}
	}
	return conf, nil
}

func validKeyText(value string) bool {
	_, ok := decodeKey(value)
	return ok
}

func (c *wgConf) peerByKey(publicKey string) *confPeer {
	for _, p := range c.peers {
		if p.publicKey == publicKey {
			return p
		}
	}
	return nil
}

// withPeer returns the configuration with a peer appended, written exactly
// as cuvenctl add-client writes it.
func (c *wgConf) withPeer(name, publicKey string, presharedKey []byte, allowed []netip.Prefix) []byte {
	var b bytes.Buffer
	b.Write(joinLines(c.lines))
	text := make([]string, len(allowed))
	for i, prefix := range allowed {
		text[i] = prefix.String()
	}
	fmt.Fprintf(&b, "\n[Peer]\n# Client = %s\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = %s\n",
		name, publicKey, base64.StdEncoding.EncodeToString(presharedKey), strings.Join(text, ", "))
	return b.Bytes()
}

// withoutPeers returns the configuration without the peers of the given
// public keys and the blank lines before their headers.
func (c *wgConf) withoutPeers(publicKeys map[string]bool) []byte {
	drop := make([]bool, len(c.lines))
	for _, p := range c.peers {
		if publicKeys[p.publicKey] {
			for i := p.start; i < p.end; i++ {
				drop[i] = true
			}
		}
	}
	var kept []string
	for i, line := range c.lines {
		if !drop[i] {
			kept = append(kept, line)
		}
	}
	return joinLines(kept)
}

// stripConf returns the configuration for wg syncconf: without comments,
// blank lines and the keys only wg-quick knows. Unknown [Interface] keys stay,
// as wg-quick strip keeps them.
func stripConf(data []byte) []byte {
	var b bytes.Buffer
	current := ""
	for _, line := range lines(data) {
		if name, ok := section(line); ok {
			current = name
			b.WriteString(map[string]string{"[interface]": "[Interface]", "[peer]": "[Peer]"}[name])
			b.WriteByte('\n')
			continue
		}
		key, value, ok := confLine(line)
		if !ok || key == "" || current == "[interface]" && wgQuickKeys[key] {
			continue
		}
		stripped, _, _ := strings.Cut(line, "#")
		name, _, _ := strings.Cut(stripped, "=")
		fmt.Fprintf(&b, "%s = %s\n", strings.TrimSpace(name), value)
	}
	return b.Bytes()
}
