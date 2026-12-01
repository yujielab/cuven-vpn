package store

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuvenenroll"
	"github.com/yujielab/cuven-vpn/core/cuvenpayload"
)

// Limits of the server state (§9.4).
const (
	// MaxClients is the most clients and devices a server holds: hosts 2 to 254.
	MaxClients = 253
	// MaxRelayKeys is the most keys the relay accepts over HTTPS.
	MaxRelayKeys = 256
	// DefaultMax is the default device limit of a code.
	DefaultMax = 5
	// DefaultExpires is the default new-device window of a code.
	DefaultExpires = "7d"
	// maxCodeName is the longest code name.
	maxCodeName = 24
	// timeLayout is RFC 3339 in UTC with whole seconds.
	timeLayout = "2006-01-02T15:04:05Z"
)

// The first lines the files carry.
const (
	codesHeader      = "# Cuven Solomon multi-device codes: name state max used until created secret\n"
	enrollKeysHeader = "# Cuven Solomon enrollment keys, managed by cuvenctl: <key> # <code>\n"
	relayKeysHeader  = "# Cuven relay keys, one per client, managed by cuvenctl: <key> # <client name>\n"
	clientsHeader    = "# Cuven clients (name, WireGuard public key, IPv4, IPv6, added). Client private keys are not stored.\n"
	revokedHeader    = "# Cuven Solomon revoked device keys: pubkey code name revoked-at\n"
)

// ValidCodeName reports whether name is a code name: 1 to 24 characters from
// A-Z a-z 0-9 _ and -. Code names hold no '.', so a device name splits
// unambiguously.
func ValidCodeName(name string) bool {
	if len(name) < 1 || len(name) > maxCodeName {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if !('A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// validClientName reports whether name is a client or device name: 1 to 32
// characters from A-Z a-z 0-9 . _ and -, as cuvenctl add-client requires.
func validClientName(name string) bool {
	if len(name) < 1 || len(name) > 32 {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if !('A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// lineError is a parse error. It names the file and the line, never a value.
func lineError(file string, line int, what string) error {
	return fmt.Errorf("%s line %d: %s", file, line, what)
}

// lines splits data into lines without their "\n". A missing final newline
// is tolerated.
func lines(data []byte) []string {
	text := strings.TrimSuffix(string(data), "\n")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

// joinLines is the inverse of lines: every line ends in "\n".
func joinLines(list []string) []byte {
	var b bytes.Buffer
	for _, line := range list {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// ---- codes -----------------------------------------------------------------

// code is one row of /etc/cuven/codes.
type code struct {
	name    string
	open    bool
	max     int
	used    int
	until   time.Time // zero: new devices can join until the code is closed
	created time.Time
	secret  []byte
}

// state returns the state cuvenctl shows: open, closed, expired or full.
func (c *code) state(now time.Time) string {
	switch {
	case !c.open:
		return "closed"
	case !c.until.IsZero() && !now.Before(c.until):
		return "expired"
	case c.used >= c.max:
		return "full"
	}
	return "open"
}

func parseTime(value string) (time.Time, bool) {
	t, err := time.Parse(timeLayout, value)
	return t, err == nil && t.Format(timeLayout) == value
}

func parseCount(value string, low, high int) (int, bool) {
	if value == "" || len(value) > 4 || value[0] == '0' && value != "0" {
		return 0, false
	}
	n, err := strconv.Atoi(value)
	return n, err == nil && n >= low && n <= high && strconv.Itoa(n) == value
}

// decodeKey decodes a 32-byte nonzero key in canonical padded standard base64.
func decodeKey(value string) ([]byte, bool) {
	if !cuvenpayload.ValidKey(value) {
		return nil, false
	}
	key, err := base64.StdEncoding.DecodeString(value)
	return key, err == nil
}

const codesFile = "codes"

func parseCodes(data []byte) ([]*code, error) {
	var codes []*code
	for i, line := range lines(data) {
		if line == "" || line[0] == '#' {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 7 {
			return nil, lineError(codesFile, i+1, "must hold 7 tab-separated fields")
		}
		c := &code{name: fields[0]}
		var ok bool
		switch {
		case !ValidCodeName(c.name):
			return nil, lineError(codesFile, i+1, "invalid code name")
		case fields[1] != "open" && fields[1] != "closed":
			return nil, lineError(codesFile, i+1, "the state must be open or closed")
		}
		c.open = fields[1] == "open"
		if c.max, ok = parseCount(fields[2], 1, MaxClients); !ok {
			return nil, lineError(codesFile, i+1, "invalid device limit")
		}
		if c.used, ok = parseCount(fields[3], 0, MaxClients); !ok {
			return nil, lineError(codesFile, i+1, "invalid device count")
		}
		if fields[4] != "-" {
			if c.until, ok = parseTime(fields[4]); !ok {
				return nil, lineError(codesFile, i+1, "invalid new-device window")
			}
		}
		if c.created, ok = parseTime(fields[5]); !ok {
			return nil, lineError(codesFile, i+1, "invalid creation time")
		}
		if c.secret, ok = decodeKey(fields[6]); !ok {
			return nil, lineError(codesFile, i+1, "invalid code secret")
		}
		if slices.ContainsFunc(codes, func(other *code) bool { return other.name == c.name }) {
			return nil, lineError(codesFile, i+1, "a code name is listed twice")
		}
		codes = append(codes, c)
	}
	if len(codes) > cuvenenroll.MaxCodes {
		return nil, fmt.Errorf("%s: more than %d codes", codesFile, cuvenenroll.MaxCodes)
	}
	return codes, nil
}

func formatCodes(codes []*code) []byte {
	var b bytes.Buffer
	b.WriteString(codesHeader)
	for _, c := range codes {
		state, until := "closed", "-"
		if c.open {
			state = "open"
		}
		if !c.until.IsZero() {
			until = c.until.UTC().Format(timeLayout)
		}
		fmt.Fprintf(&b, "%s\t%s\t%d\t%d\t%s\t%s\t%s\n", c.name, state, c.max, c.used, until,
			c.created.UTC().Format(timeLayout), base64.StdEncoding.EncodeToString(c.secret))
	}
	return b.Bytes()
}

// ---- clients ---------------------------------------------------------------

// client is one row of /etc/cuven/clients: a single-device client (code "-")
// or a device of a multi-device code.
type client struct {
	name      string
	publicKey string // canonical base64
	ipv4      netip.Addr
	ipv6      netip.Addr // invalid when the row has "-"
	added     string
	code      string // "-" for a single-device client
	model     string // "-" when unknown
}

func (c *client) device() bool { return c.code != "-" }

// clientsFile keeps the file's lines, so rows that do not change stay
// byte-identical, including old 5-column rows.
type clientsFile struct {
	lines []string
	rows  []*client
	index []int // line of each row
}

const clientsFileName = "clients"

func parseClients(data []byte) (*clientsFile, error) {
	f := &clientsFile{lines: lines(data)}
	for i, line := range f.lines {
		if line == "" || line[0] == '#' {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 5 || len(fields) > 7 {
			return nil, lineError(clientsFileName, i+1, "must hold 5 to 7 tab-separated fields")
		}
		for len(fields) < 7 {
			fields = append(fields, "-")
		}
		c := &client{name: fields[0], publicKey: fields[1], added: fields[4], code: fields[5], model: fields[6]}
		var err error
		switch {
		case !validClientName(c.name):
			return nil, lineError(clientsFileName, i+1, "invalid name")
		case !cuvenpayload.ValidKey(c.publicKey):
			return nil, lineError(clientsFileName, i+1, "invalid public key")
		case c.added == "" || strings.ContainsAny(c.added, " "):
			return nil, lineError(clientsFileName, i+1, "invalid time added")
		case c.code != "-" && !ValidCodeName(c.code):
			return nil, lineError(clientsFileName, i+1, "invalid code name")
		case c.model != "-" && !slices.Contains(cuvenenroll.Models, c.model):
			return nil, lineError(clientsFileName, i+1, "invalid model")
		}
		if c.ipv4, err = netip.ParseAddr(fields[2]); err != nil || !c.ipv4.Is4() {
			return nil, lineError(clientsFileName, i+1, "invalid IPv4 address")
		}
		if fields[3] != "-" {
			if c.ipv6, err = netip.ParseAddr(fields[3]); err != nil || !c.ipv6.Is6() || c.ipv6.Is4In6() || c.ipv6.Zone() != "" {
				return nil, lineError(clientsFileName, i+1, "invalid IPv6 address")
			}
		}
		for _, other := range f.rows {
			if other.name == c.name || other.publicKey == c.publicKey {
				return nil, lineError(clientsFileName, i+1, "a name or key is listed twice")
			}
		}
		f.rows = append(f.rows, c)
		f.index = append(f.index, i)
	}
	return f, nil
}

func (f *clientsFile) byName(name string) *client {
	for _, c := range f.rows {
		if c.name == name {
			return c
		}
	}
	return nil
}

func (f *clientsFile) byKey(publicKey string) *client {
	for _, c := range f.rows {
		if c.publicKey == publicKey {
			return c
		}
	}
	return nil
}

// format returns the file with the rows in remove left out and add appended.
func (f *clientsFile) format(remove map[string]bool, add ...*client) []byte {
	out := make([]string, 0, len(f.lines)+len(add))
	if len(f.lines) == 0 {
		out = append(out, strings.TrimSuffix(clientsHeader, "\n"))
	}
	skip := map[int]bool{}
	for r, c := range f.rows {
		if remove[c.name] {
			skip[f.index[r]] = true
		}
	}
	for i, line := range f.lines {
		if !skip[i] {
			out = append(out, line)
		}
	}
	for _, c := range add {
		ipv6 := "-"
		if c.ipv6.IsValid() {
			ipv6 = c.ipv6.String()
		}
		out = append(out, strings.Join([]string{c.name, c.publicKey, c.ipv4.String(), ipv6, c.added, c.code, c.model}, "\t"))
	}
	return joinLines(out)
}

// ---- key files -------------------------------------------------------------

// keyEntry is one key of relay-keys or enroll-keys: "<key> # <name>".
type keyEntry struct {
	line int
	key  []byte
	name string
}

// keyFile keeps the lines of a key file, so lines that do not change stay
// byte-identical.
type keyFile struct {
	name    string
	header  string
	lines   []string
	entries []keyEntry
}

func parseKeyFile(fileName, header string, data []byte) (*keyFile, error) {
	f := &keyFile{name: fileName, header: header, lines: lines(data)}
	for i, line := range f.lines {
		value, comment, _ := strings.Cut(line, "#")
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		key, ok := decodeAnyKey(value)
		if !ok {
			return nil, lineError(fileName, i+1, "not a 32-byte nonzero key in standard base64")
		}
		f.entries = append(f.entries, keyEntry{line: i, key: key, name: strings.TrimSpace(comment)})
	}
	return f, nil
}

// decodeAnyKey accepts a key with or without padding, as the relay does.
func decodeAnyKey(value string) ([]byte, bool) {
	for _, encoding := range []*base64.Encoding{base64.StdEncoding.Strict(), base64.RawStdEncoding.Strict()} {
		key, err := encoding.DecodeString(value)
		if err == nil && len(key) == 32 && !bytes.Equal(key, make([]byte, 32)) {
			return key, true
		}
	}
	return nil, false
}

func (f *keyFile) byName(name string) []byte {
	for _, e := range f.entries {
		if e.name == name {
			return e.key
		}
	}
	return nil
}

func (f *keyFile) contains(key []byte) bool {
	return slices.ContainsFunc(f.entries, func(e keyEntry) bool { return bytes.Equal(e.key, key) })
}

// format returns the file without the keys of the names in remove and with
// add appended, each as "<key> # <name>".
func (f *keyFile) format(remove map[string]bool, add ...keyEntry) []byte {
	out := make([]string, 0, len(f.lines)+len(add))
	if len(f.lines) == 0 {
		out = append(out, strings.TrimSuffix(f.header, "\n"))
	}
	skip := map[int]bool{}
	for _, e := range f.entries {
		if remove[e.name] {
			skip[e.line] = true
		}
	}
	for i, line := range f.lines {
		if !skip[i] {
			out = append(out, line)
		}
	}
	for _, e := range add {
		out = append(out, base64.StdEncoding.EncodeToString(e.key)+" # "+e.name)
	}
	return joinLines(out)
}

// ---- revoked ---------------------------------------------------------------

// tombstone records that a device key may not join a code again.
type tombstone struct {
	publicKey string
	code      string
	name      string
	at        time.Time
}

const revokedFile = "revoked"

func parseRevoked(data []byte) ([]tombstone, error) {
	var list []tombstone
	for i, line := range lines(data) {
		if line == "" || line[0] == '#' {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 4 {
			return nil, lineError(revokedFile, i+1, "must hold 4 tab-separated fields")
		}
		t := tombstone{publicKey: fields[0], code: fields[1], name: fields[2]}
		var ok bool
		switch {
		case !cuvenpayload.ValidKey(t.publicKey):
			return nil, lineError(revokedFile, i+1, "invalid public key")
		case !ValidCodeName(t.code):
			return nil, lineError(revokedFile, i+1, "invalid code name")
		case !validClientName(t.name):
			return nil, lineError(revokedFile, i+1, "invalid device name")
		}
		if t.at, ok = parseTime(fields[3]); !ok {
			return nil, lineError(revokedFile, i+1, "invalid time")
		}
		list = append(list, t)
	}
	return list, nil
}

func formatRevoked(list []tombstone) []byte {
	var b bytes.Buffer
	b.WriteString(revokedHeader)
	for _, t := range list {
		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\n", t.publicKey, t.code, t.name, t.at.UTC().Format(timeLayout))
	}
	return b.Bytes()
}

// ---- expiry ----------------------------------------------------------------

var errExpires = errors.New("--expires must be 1h to 8760h, 1d to 365d or never")

// ParseExpires parses a new-device window: "<1-8760>h", "<1-365>d" or
// "never", which gives 0.
func ParseExpires(value string) (time.Duration, error) {
	if value == "never" {
		return 0, nil
	}
	if len(value) < 2 {
		return 0, errExpires
	}
	unit, digits := value[len(value)-1], value[:len(value)-1]
	switch unit {
	case 'h':
		if n, ok := parseCount(digits, 1, 8760); ok {
			return time.Duration(n) * time.Hour, nil
		}
	case 'd':
		if n, ok := parseCount(digits, 1, 365); ok {
			return time.Duration(n) * 24 * time.Hour, nil
		}
	}
	return 0, errExpires
}
