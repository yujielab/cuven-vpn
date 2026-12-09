package store

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuvenenroll"
	"github.com/yujielab/cuven-vpn/core/cuvenpayload"
)

// The admin operations of cuvenctl (§10.2). Each runs Recover first; its
// errors are messages for the user.

// Server is what a code's payload says about the server.
type Server struct {
	Host string
	// HostAlternates are up to two additional numeric relay addresses embedded as "ha" for multi-address failover.
	HostAlternates []string
	Port           int
	ServerName     string
	Pin            string
	// RomeLink is the optional ROME1: link of the code's own Rome user,
	// embedded as "r" so that one code imports both Solomon and Rome.
	RomeLink string
}

// CodeInfo describes a code for cuvenctl's messages.
type CodeInfo struct {
	Name    string
	State   string // open, closed, expired or full
	Max     int
	Used    int
	Until   time.Time // zero: no end
	Devices []string  // its current devices
	Revoked int       // its tombstones
}

func (s *Store) prepare(ctx context.Context) (*state, error) {
	if _, err := s.Recover(ctx); err != nil {
		return nil, err
	}
	return s.load()
}

func noCode(name string) error {
	return fmt.Errorf("there is no code named %s (see cuvenctl list)", name)
}

func (s *Store) info(st *state, c *code) CodeInfo {
	info := CodeInfo{Name: c.name, State: c.state(s.now()), Max: c.max, Used: c.used, Until: c.until, Revoked: st.tombstones(c.name)}
	for _, row := range st.clients.rows {
		if row.code == c.name {
			info.Devices = append(info.Devices, row.name)
		}
	}
	return info
}

// Code returns the description of a code.
func (s *Store) Code(ctx context.Context, name string) (CodeInfo, error) {
	st, err := s.prepare(ctx)
	if err != nil {
		return CodeInfo{}, err
	}
	c := st.codeByName(name)
	if c == nil {
		return CodeInfo{}, noCode(name)
	}
	return s.info(st, c), nil
}

func checkMax(limit, used int) error {
	low := max(used, 1)
	if limit < low || limit > MaxClients {
		if used > 0 {
			return fmt.Errorf("--max must be from %d (devices already added) to %d", low, MaxClients)
		}
		return fmt.Errorf("--max must be from 1 to %d", MaxClients)
	}
	return nil
}

func (s *Store) until(expires string) (time.Time, error) {
	window, err := ParseExpires(expires)
	if err != nil || window == 0 {
		return time.Time{}, err
	}
	return s.now().Add(window).UTC().Truncate(time.Second), nil
}

// CodeAdd creates a code and returns its payload text.
func (s *Store) CodeAdd(ctx context.Context, name string, server Server, max int, expires string) (string, CodeInfo, error) {
	if !ValidCodeName(name) {
		return "", CodeInfo{}, errors.New("a code NAME must be 1 to 24 characters from A-Z a-z 0-9 _ -")
	}
	if err := checkMax(max, 0); err != nil {
		return "", CodeInfo{}, err
	}
	until, err := s.until(expires)
	if err != nil {
		return "", CodeInfo{}, err
	}
	st, err := s.prepare(ctx)
	if err != nil {
		return "", CodeInfo{}, err
	}
	if st.nameUsed(name) {
		return "", CodeInfo{}, fmt.Errorf("the name %s is already used by a code or a client", name)
	}
	if len(st.codes) >= cuvenenroll.MaxCodes {
		return "", CodeInfo{}, fmt.Errorf("at most %d codes", cuvenenroll.MaxCodes)
	}
	var secret []byte
	var keys cuvenenroll.CodeKeys
	for range 8 {
		if secret, err = s.randomKey(nil); err != nil {
			return "", CodeInfo{}, err
		}
		if keys, err = cuvenenroll.DeriveCode(secret); err != nil {
			return "", CodeInfo{}, err
		}
		if !st.relayKeys.contains(keys.RelayKey) && !st.enrollKeys.contains(keys.RelayKey) {
			break
		}
	}
	defer clearKeys(keys)
	c := &code{name: name, open: true, max: max, until: until, created: s.now().UTC().Truncate(time.Second), secret: secret}
	payload, err := s.payload(st, c, server)
	if err != nil {
		return "", CodeInfo{}, err
	}
	st.codes = append(st.codes, c)
	files := map[string][]byte{
		relCodes:      formatCodes(st.codes),
		relEnrollKeys: st.enrollKeys.format(nil, keyEntry{key: keys.RelayKey, name: name}),
	}
	err = s.change(ctx, files)
	clear(files[relCodes])
	clear(files[relEnrollKeys])
	if err != nil {
		return "", CodeInfo{}, err
	}
	return payload, s.info(st, c), nil
}

func (s *Store) payload(st *state, c *code, server Server) (string, error) {
	public, err := st.serverPublicKey()
	if err != nil {
		return "", errors.New("cannot derive the server's WireGuard public key")
	}
	text, err := cuvenpayload.EncodeEnroll(cuvenpayload.EnrollPayload{
		Version: cuvenpayload.Version, Type: cuvenpayload.TypeEnroll, Name: c.name,
		Host: server.Host, HostAlternates: server.HostAlternates, Port: server.Port, ServerName: server.ServerName, CertificatePin: server.Pin,
		CodeSecret: base64.StdEncoding.EncodeToString(c.secret), PeerPublicKey: base64.StdEncoding.EncodeToString(public),
		RomeLink: server.RomeLink,
	})
	if err != nil {
		return "", fmt.Errorf("cannot create the payload: %v", err)
	}
	return text, nil
}

// CodeShow returns the payload text of a code from the stored secret.
func (s *Store) CodeShow(ctx context.Context, name string, server Server) (string, CodeInfo, error) {
	st, err := s.prepare(ctx)
	if err != nil {
		return "", CodeInfo{}, err
	}
	c := st.codeByName(name)
	if c == nil {
		return "", CodeInfo{}, noCode(name)
	}
	payload, err := s.payload(st, c, server)
	if err != nil {
		return "", CodeInfo{}, err
	}
	return payload, s.info(st, c), nil
}

// CodeOpen opens a code; a negative max and expires "" keep the current values.
func (s *Store) CodeOpen(ctx context.Context, name string, max int, expires string) (CodeInfo, error) {
	var until time.Time
	var err error
	if expires != "" {
		if until, err = s.until(expires); err != nil {
			return CodeInfo{}, err
		}
	}
	st, err := s.prepare(ctx)
	if err != nil {
		return CodeInfo{}, err
	}
	c := st.codeByName(name)
	if c == nil {
		return CodeInfo{}, noCode(name)
	}
	if max >= 0 {
		if err := checkMax(max, c.used); err != nil {
			return CodeInfo{}, err
		}
		c.max = max
	}
	if expires != "" {
		c.until = until
	}
	c.open = true
	if err := s.change(ctx, map[string][]byte{relCodes: formatCodes(st.codes)}); err != nil {
		return CodeInfo{}, err
	}
	return s.info(st, c), nil
}

// CodeClose stops new devices from joining a code.
func (s *Store) CodeClose(ctx context.Context, name string) (CodeInfo, error) {
	st, err := s.prepare(ctx)
	if err != nil {
		return CodeInfo{}, err
	}
	c := st.codeByName(name)
	if c == nil {
		return CodeInfo{}, noCode(name)
	}
	c.open = false
	if err := s.change(ctx, map[string][]byte{relCodes: formatCodes(st.codes)}); err != nil {
		return CodeInfo{}, err
	}
	return s.info(st, c), nil
}

// CodeRevoke deletes a code, its enrollment key and its tombstones; with
// devices it also revokes each of its devices. It returns the code as it was.
func (s *Store) CodeRevoke(ctx context.Context, name string, devices bool) (CodeInfo, error) {
	st, err := s.prepare(ctx)
	if err != nil {
		return CodeInfo{}, err
	}
	c := st.codeByName(name)
	if c == nil {
		return CodeInfo{}, noCode(name)
	}
	info := s.info(st, c)
	var codes []*code
	for _, other := range st.codes {
		if other != c {
			codes = append(codes, other)
		}
	}
	var revoked []tombstone
	for _, t := range st.revoked {
		if t.code != name {
			revoked = append(revoked, t)
		}
	}
	files := map[string][]byte{
		relCodes:      formatCodes(codes),
		relEnrollKeys: st.enrollKeys.format(map[string]bool{name: true}),
		relRevoked:    formatRevoked(revoked),
	}
	if devices && len(info.Devices) > 0 {
		names, keys := map[string]bool{}, map[string]bool{}
		for _, row := range st.clients.rows {
			if row.code == name {
				names[row.name], keys[row.publicKey] = true, true
			}
		}
		files[relConf] = st.conf.withoutPeers(keys)
		files[relRelayKeys] = st.relayKeys.format(names)
		files[relClients] = st.clients.format(names)
	}
	if err := s.change(ctx, files); err != nil {
		return CodeInfo{}, err
	}
	return info, nil
}

// DeviceRevoked describes a revoked device.
type DeviceRevoked struct {
	Name string
	// Code is the device's code; CodeExists is false when the code was
	// revoked earlier, and Code then holds its state after the change.
	Code       CodeInfo
	CodeExists bool
}

// DeviceRevoke removes a device's peer, client row and relay key, and writes
// a tombstone while its code exists. reuseSlot gives its place back;
// closeCode closes the code.
func (s *Store) DeviceRevoke(ctx context.Context, name string, reuseSlot, closeCode bool) (DeviceRevoked, error) {
	st, err := s.prepare(ctx)
	if err != nil {
		return DeviceRevoked{}, err
	}
	row := st.clients.byName(name)
	if row == nil {
		return DeviceRevoked{}, fmt.Errorf("there is no device named %s (see cuvenctl list)", name)
	}
	if !row.device() {
		return DeviceRevoked{}, fmt.Errorf("%s is a single-device client, not a device of a code; remove it with: cuvenctl remove %s", name, name)
	}
	result := DeviceRevoked{Name: name, Code: CodeInfo{Name: row.code}}
	files := map[string][]byte{
		relConf:      st.conf.withoutPeers(map[string]bool{row.publicKey: true}),
		relRelayKeys: st.relayKeys.format(map[string]bool{name: true}),
		relClients:   st.clients.format(map[string]bool{name: true}),
	}
	if c := st.codeByName(row.code); c != nil {
		result.CodeExists = true
		if reuseSlot && c.used > 0 {
			c.used--
		}
		if closeCode {
			c.open = false
		}
		st.revoked = append(st.revoked, tombstone{publicKey: row.publicKey, code: c.name, name: name, at: s.now()})
		files[relCodes] = formatCodes(st.codes)
		files[relRevoked] = formatRevoked(st.revoked)
		removed := *st.clients
		removed.rows = nil
		for _, other := range st.clients.rows {
			if other.name != name {
				removed.rows = append(removed.rows, other)
			}
		}
		st.clients = &removed
		result.Code = s.info(st, c)
	}
	if err := s.change(ctx, files); err != nil {
		return DeviceRevoked{}, err
	}
	return result, nil
}

// Counts are the numbers cuvenctl status shows.
type Counts struct {
	Clients   int // clients and devices
	Devices   int
	Codes     int
	Open      int
	RelayKeys int
}

// Counts returns the numbers of clients, devices, codes and relay keys.
func (s *Store) Counts(ctx context.Context) (Counts, error) {
	st, err := s.prepare(ctx)
	if err != nil {
		return Counts{}, err
	}
	counts := Counts{Clients: len(st.clients.rows), Codes: len(st.codes), RelayKeys: len(st.relayKeys.entries)}
	for _, row := range st.clients.rows {
		if row.device() {
			counts.Devices++
		}
	}
	now := s.now()
	for _, c := range st.codes {
		if c.state(now) == "open" {
			counts.Open++
		}
	}
	return counts, nil
}

// FormatUntil formats the end of a new-device window for cuvenctl.
func FormatUntil(until time.Time) string {
	if until.IsZero() {
		return "never"
	}
	return until.UTC().Format("2006-01-02 15:04 UTC")
}

func (s *Store) writeCodes(w io.Writer, st *state) {
	fmt.Fprintf(w, "%-25s %-8s %-8s %s\n", "CODE", "STATE", "DEVICES", "NEW DEVICES UNTIL")
	now := s.now()
	for _, c := range st.codes {
		line := fmt.Sprintf("%-25s %-8s %-8s %s", c.name, c.state(now), fmt.Sprintf("%d/%d", c.used, c.max), FormatUntil(c.until))
		if n := st.tombstones(c.name); n > 0 {
			line += fmt.Sprintf("   (%d revoked)", n)
		}
		fmt.Fprintln(w, line)
	}
}

// CodeList writes the table of codes.
func (s *Store) CodeList(ctx context.Context, w io.Writer) error {
	st, err := s.prepare(ctx)
	if err != nil {
		return err
	}
	if len(st.codes) == 0 {
		fmt.Fprintln(w, "(no multi-device codes; add one with cuvenctl code add NAME)")
		return nil
	}
	s.writeCodes(w, st)
	return nil
}

// List writes the codes and the clients with their latest handshakes. A
// warning goes to warn when the interface is down.
func (s *Store) List(ctx context.Context, w, warn io.Writer) error {
	st, err := s.prepare(ctx)
	if err != nil {
		return err
	}
	if len(st.codes) > 0 {
		s.writeCodes(w, st)
		fmt.Fprintln(w)
	}
	var handshakes map[string]time.Time
	up, err := s.wg.Up(ctx)
	if err != nil {
		up = false
	}
	if up {
		if handshakes, err = s.wg.LatestHandshakes(ctx); err != nil {
			up = false
		}
	}
	if !up {
		fmt.Fprintf(warn, "warning: the WireGuard interface %s is not up, so handshake times are unknown; see: systemctl status wg-quick@%s.service\n",
			InterfaceName, InterfaceName)
	}
	fmt.Fprintf(w, "%-25s %-9s %-7s %-14s %-14s %-21s %s\n", "NAME", "CODE", "MODEL", "IPV4", "IPV6", "ADDED", "LATEST HANDSHAKE")
	now := s.now()
	orphans := false
	for _, row := range st.clients.rows {
		codeName := row.code
		if row.device() && st.codeByName(row.code) == nil {
			codeName += "*"
			orphans = true
		}
		ipv6 := "-"
		if row.ipv6.IsValid() {
			ipv6 = row.ipv6.String()
		}
		seen := "unknown"
		if up {
			seen = since(now, handshakes[row.publicKey])
		}
		fmt.Fprintf(w, "%-25s %-9s %-7s %-14s %-14s %-21s %s\n", row.name, codeName, row.model, row.ipv4, ipv6, row.added, seen)
	}
	if len(st.clients.rows) == 0 {
		fmt.Fprintln(w, "(no clients; add one with cuvenctl add-client NAME or scan a code from cuvenctl code add NAME)")
	}
	if orphans {
		fmt.Fprintln(w, "* code revoked")
	}
	return nil
}

func since(now, t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	seconds := int64(now.Sub(t) / time.Second)
	switch {
	case seconds < 120:
		return fmt.Sprintf("%d s ago", max(seconds, 0))
	case seconds < 7200:
		return fmt.Sprintf("%d min ago", seconds/60)
	case seconds < 172800:
		return fmt.Sprintf("%d h ago", seconds/3600)
	}
	return fmt.Sprintf("%d days ago", seconds/86400)
}

// DescribeCode is the text cuvenctl prints above a code's QR code.
func DescribeCode(info CodeInfo) string {
	var b strings.Builder
	switch info.State {
	case "open":
		window := "new devices can join until " + FormatUntil(info.Until)
		if info.Until.IsZero() {
			window = "new devices can join until the code is closed"
		}
		fmt.Fprintf(&b, "Multi-device code %s: up to %d devices; %s.\n", info.Name, info.Max, window)
	default:
		fmt.Fprintf(&b, "Multi-device code %s is %s (%d of %d devices); no new device can join until you run: cuvenctl code open %s\n",
			info.Name, info.State, info.Used, info.Max, info.Name)
	}
	b.WriteString("Scan it with Cuven Solomon (扫描二维码) on every device that should use this server. Each device\n" +
		"makes its own keys and gets its own address; the code itself cannot connect. Every device that\n" +
		"scans it uses one place. Anyone who has the code can add devices until it is full, expires or is\n" +
		"closed, so share it only with people you trust.\n")
	fmt.Fprintf(&b, "Show it again: cuvenctl code show %s     Stop new devices: cuvenctl code close %s\n", info.Name, info.Name)
	return b.String()
}
