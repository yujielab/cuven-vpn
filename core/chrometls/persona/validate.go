package persona

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"slices"
	"strings"
)

// Error is a bounds or grammar violation. Its text is short Chinese for the
// module page, with the field named.
type Error struct{ msg string }

func (e *Error) Error() string { return e.msg }

func errorf(format string, args ...any) error { return &Error{msg: fmt.Sprintf(format, args...)} }

// Decode parses a spec strictly: unknown fields, trailing data, a size above
// MaxSize and a grammar other than GrammarVersion are refused. It does not
// validate; Parse does both.
func Decode(data []byte) (*Spec, error) {
	if len(data) > MaxSize {
		return nil, errorf("指纹参数超过 %d KiB", MaxSize>>10)
	}
	if err := checkKeys(data); err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var s Spec
	if err := d.Decode(&s); err != nil {
		return nil, errorf("指纹参数格式错误")
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, errorf("指纹参数格式错误")
	}
	if s.Grammar != 1 && s.Grammar != GrammarVersion {
		return nil, errorf("指纹参数语法版本 %d 不受支持", s.Grammar)
	}
	return &s, nil
}

// fieldNames are the JSON names of every field of the grammar.
var fieldNames = func() map[string]bool {
	names := map[string]bool{}
	var walk func(reflect.Type)
	walk = func(t reflect.Type) {
		for t.Kind() == reflect.Slice || t.Kind() == reflect.Array || t.Kind() == reflect.Pointer {
			t = t.Elem()
		}
		if t.Kind() != reflect.Struct {
			return
		}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if !names[name] {
				names[name] = true
				walk(f.Type)
			}
		}
	}
	walk(reflect.TypeFor[Spec]())
	return names
}()

// checkKeys refuses what encoding/json tolerates: a key twice in one object
// (the last would win) and a key that matches a field only when case is
// ignored. A signer and the core then always read the same persona.
func checkKeys(data []byte) error {
	// A persona is printable ASCII without escapes, so every reader sees the
	// same keys and strings.
	for _, c := range data {
		if c == '\\' || c > 0x7e || (c < 0x20 && c != '\n' && c != '\r' && c != '\t') {
			return errorf("指纹参数只能是不含转义的 ASCII")
		}
	}
	d := json.NewDecoder(bytes.NewReader(data))
	type frame struct {
		object bool
		keys   map[string]bool
		key    bool // the next token is a key
	}
	var stack []*frame
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return errorf("指纹参数格式错误")
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.object && top.key {
			if key, ok := tok.(string); ok {
				if top.keys[key] || !fieldNames[key] {
					return errorf("指纹参数含重复或未知的字段 %q", key)
				}
				top.keys[key] = true
				top.key = false
				continue
			}
		}
		switch tok {
		case json.Delim('{'):
			if top != nil && top.object {
				top.key = true
			}
			stack = append(stack, &frame{object: true, keys: map[string]bool{}, key: true})
			continue
		case json.Delim('['):
			if top != nil && top.object {
				top.key = true
			}
			stack = append(stack, &frame{})
			continue
		case json.Delim('}'), json.Delim(']'):
			stack = stack[:len(stack)-1]
			continue
		}
		if top != nil && top.object {
			top.key = true // a value was read; a key follows
		}
	}
}

// Parse decodes and validates a spec.
func Parse(data []byte) (*Spec, error) {
	s, err := Decode(data)
	if err != nil {
		return nil, err
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return s, nil
}

// Limits of the grammar.
const (
	maxList       = 32
	maxExtensions = 32
	maxGrease     = 2
	maxOpaque     = 4
	maxOpaqueLen  = 64
	maxSettings   = 8
	maxUserAgent  = 256
	maxSource     = 64
	maxSizes      = 11 // no finer than the envelope's 11 buckets
)

// Cuven's floors: a persona never advertises less than the carrier needs.
const (
	minConnectionWindow   = 256 << 10
	maxConnectionWindow   = 16 << 20
	minStreamWindow       = 64 << 10
	maxStreamWindow       = 8 << 20
	minDatagramFrame      = 1500 // envelope ceiling 1452 + quarter stream id, context id and frame header
	maxDatagramFrame      = 65536
	minUDPPayload         = 1200
	maxUDPPayload         = 1472
	minConnectionIDLimit  = 4 // endpoint hopping (D15-I8) needs CID churn
	maxConnectionIDLimit  = 16
	maxStreamsBidi        = 128
	minStreamsUni         = 3 // HTTP/3 control and two QPACK streams
	maxStreamsUni         = 128
	minInitialPacket      = 1200
	maxInitialPacket      = 1452
	minPacketSize         = 64
	maxPacketSize         = 1452
	maxRaceDelayMs        = 2000
	minBrokenBackoffSec   = 30
	maxBrokenBackoffSec   = 3600
	maxH2Window           = 1<<31 - 1
	minH2MaxFrame         = 1 << 14
	maxH2MaxFrame         = 1<<24 - 1
	maxH2HeaderTable      = 1 << 16
	minH2HeaderList       = 1 << 14
	quicVarintMax         = 1<<62 - 1
	tls13                 = 0x0304
	tls12                 = 0x0303
	x25519MLKEM768        = 0x11ec
	appSettingsOld        = 0x4469
	appSettingsNew        = 0x44cd
	h2SettingHeaderTable  = 1
	h2SettingEnablePush   = 2
	h2SettingInitialWin   = 4
	h2SettingMaxFrame     = 5
	h2SettingMaxHeaderLst = 6
)

var (
	namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

	// TLS 1.3's AEAD suites, the only ones a Cuven connection negotiates.
	suites13 = []uint16{0x1301, 0x1302, 0x1303}
	// TLS 1.2 suites a browser advertises. A hello may list them for
	// parity: supported_versions offers TLS 1.3 first, and Cuven refuses a
	// server that chooses TLS 1.2, during the handshake (stage B's
	// VerifyConnection, before the client's key exchange), so none is ever
	// used. Those crypto/tls does not offer (RSA key exchange: 0x009c,
	// 0x009d, 0x002f, 0x0035) are advertise-only in cuventls besides: a
	// server that picks one fails the handshake.
	suites12 = []uint16{0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}
	groups   = []uint16{Grease, x25519MLKEM768, 0x001d, 0x0017, 0x0018}
	// Signature schemes a hello may offer. ML-DSA (0x0904–0x0906) and
	// rsa_pkcs1_sha1 (0x0201) are advertised by Chromium; Cuven's TLS 1.3
	// stacks refuse a SHA-1 or PKCS#1 v1.5 CertificateVerify and cannot
	// verify ML-DSA, so a server that picks one fails the handshake. On TLS
	// 1.2, cuventls checks a ServerKeyExchange against its own list and
	// uTLS cannot verify ML-DSA; SHA-1 is refused on TCP (see validate).
	sigAlgs  = []uint16{Grease, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0603, 0x0807, 0x0904, 0x0905, 0x0906, 0x0201}
	certAlgs = []uint16{1, 2, 3} // zlib, brotli, zstd
	// Transport parameters the program may place (RFC 9000 §18.2, RFC 9221,
	// RFC 9368, the GREASE QUIC bit and reset_stream_at).
	semanticParams = []uint64{0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0e, 0x0f, 0x11, 0x20, 0x2ab2, 0x17f7586d2cb571}
	// Opaque parameters Chrome is known to send: google_connection_options
	// and google_version.
	opaqueParams = []uint64{0x3128, 0x4752}
	// alwaysWritten are the parameters quic-go writes on every client
	// connection; patch 8's program refuses an order that leaves one out.
	alwaysWritten = []uint64{0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0f}
	pseudoHeaders = []string{":method", ":authority", ":scheme", ":path"}
)

// Validate checks every bound of DESIGN14 §4. A spec that passes is safe to
// compile: TLS 1.3 only with AEAD suites, X25519MLKEM768 first, no early data,
// psk_dhe_ke only, ALPN h2 (TCP) and h3 (QUIC) only, windows at or above
// Cuven's floors, and every size inside its range.
func (s *Spec) Validate() error {
	if s.Grammar != 1 && s.Grammar != GrammarVersion {
		return errorf("指纹参数语法版本 %d 不受支持", s.Grammar)
	}
	if s.Grammar == 1 && (s.Initial.FirstPacketNumberLength != 0 || s.Initial.Chaos != nil &&
		(s.Initial.Chaos.Splits != (Range{}) || s.Initial.Chaos.Head != (Range{}))) {
		return errorf("语法版本 1 没有 firstPacketNumberLength、chaos head 和 chaos splits，请写 grammar 2")
	}
	if !namePattern.MatchString(s.Name) {
		return errorf("name 无效")
	}
	if !printable(s.Source, maxSource) {
		return errorf("source 无效")
	}
	if err := s.TCP.validate(false); err != nil {
		return fmt.Errorf("tcp: %w", err)
	}
	if err := s.QUIC.validate(true); err != nil {
		return fmt.Errorf("quic: %w", err)
	}
	if err := s.Transport.validate(); err != nil {
		return fmt.Errorf("transport: %w", err)
	}
	if err := s.Initial.validate(); err != nil {
		return fmt.Errorf("initial: %w", err)
	}
	if err := s.H2.validate(); err != nil {
		return fmt.Errorf("h2: %w", err)
	}
	if !printable(s.UserAgent, maxUserAgent) || strings.TrimSpace(s.UserAgent) != s.UserAgent {
		return errorf("userAgent 无效")
	}
	if c := s.Carrier; c.RaceDelayMs < 0 || c.RaceDelayMs > maxRaceDelayMs ||
		c.BrokenBackoffSec < minBrokenBackoffSec || c.BrokenBackoffSec > maxBrokenBackoffSec {
		return errorf("carrier 超出范围")
	}
	if len(s.PacketSizes) > maxSizes {
		return errorf("packetSizes 最多 %d 个", maxSizes)
	}
	for i, size := range s.PacketSizes {
		if size < minPacketSize || size > maxPacketSize || (i > 0 && size <= s.PacketSizes[i-1]) {
			return errorf("packetSizes 应在 %d–%d 之间且递增", minPacketSize, maxPacketSize)
		}
	}
	return nil
}

func printable(v string, limit int) bool {
	if len(v) > limit {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return false
		}
	}
	return true
}

// parameters says which parameter fields each extension type may set.
type parameters struct{ groups, algorithms, versions, protocols, codepoint, lengths, data bool }

var extensionTypes = map[string]parameters{
	ExtGrease: {}, ExtServerName: {}, ExtExtendedMaster: {}, ExtRenegotiation: {},
	ExtSupportedGroups: {groups: true}, ExtPointFormats: {}, ExtSessionTicket: {},
	ExtALPN: {protocols: true}, ExtStatusRequest: {}, ExtSignatureAlgs: {algorithms: true}, ExtSCT: {},
	ExtKeyShare: {groups: true}, ExtPSKModes: {}, ExtSupportedVers: {versions: true},
	ExtCompressCert: {algorithms: true}, ExtAppSettings: {protocols: true, codepoint: true},
	ExtECHGrease: {lengths: true}, ExtQUICParams: {}, ExtPadding: {}, ExtPreSharedKey: {},
	ExtOpaque: {codepoint: true, data: true},
}

// required are the extensions every hello carries.
var required = []string{ExtServerName, ExtSupportedGroups, ExtKeyShare, ExtSupportedVers, ExtSignatureAlgs, ExtPSKModes, ExtALPN, ExtPreSharedKey}

func (h *Hello) validate(quic bool) error {
	if len(h.CipherSuites) == 0 || len(h.CipherSuites) > maxList {
		return errorf("cipherSuites 数量无效")
	}
	if !slices.Contains(h.CipherSuites, 0x1301) {
		return errorf("cipherSuites 必须包含 TLS_AES_128_GCM_SHA256")
	}
	allowedSuites := append([]uint16{Grease}, suites13...)
	if !quic {
		// TCP may advertise a browser's TLS 1.2 suites (never negotiated, see
		// suites12). QUIC is TLS 1.3 by definition (RFC 9001).
		allowedSuites = append(allowedSuites, suites12...)
	}
	if err := uniqueFrom("cipherSuites", h.CipherSuites, allowedSuites, 1); err != nil {
		return err
	}
	if h.Shuffle != ShuffleNone && h.Shuffle != ShuffleChrome {
		return errorf("shuffle 只能是 none 或 chrome")
	}
	if len(h.Extensions) == 0 || len(h.Extensions) > maxExtensions {
		return errorf("extensions 数量无效")
	}
	seen := map[string]int{}
	var supported, shares []uint16
	for i, e := range h.Extensions {
		p, ok := extensionTypes[e.Type]
		if !ok {
			return errorf("不允许的扩展 %q", e.Type)
		}
		seen[e.Type]++
		if e.Type != ExtGrease && e.Type != ExtOpaque && seen[e.Type] > 1 || seen[ExtGrease] > maxGrease {
			return errorf("扩展 %s 重复", e.Type)
		}
		if (!p.groups && e.Groups != nil) || (!p.algorithms && e.Algorithms != nil) || (!p.versions && e.Versions != nil) ||
			(!p.protocols && e.Protocols != nil) || (!p.codepoint && e.Codepoint != 0) || (!p.lengths && e.Lengths != nil) ||
			(!p.data && e.Data != "") {
			return errorf("扩展 %s 带有不属于它的参数", e.Type)
		}
		switch e.Type {
		case ExtSupportedGroups:
			if err := firstAfterGrease("supported_groups", e.Groups, x25519MLKEM768); err != nil {
				return err
			}
			if err := uniqueFrom("supported_groups", e.Groups, groups, 1); err != nil {
				return err
			}
			supported = e.Groups
		case ExtKeyShare:
			if err := firstAfterGrease("key_share", e.Groups, x25519MLKEM768); err != nil {
				return err
			}
			if err := uniqueFrom("key_share", e.Groups, groups, 1); err != nil {
				return err
			}
			if len(e.Groups) > 3 {
				return errorf("key_share 最多 3 个")
			}
			shares = e.Groups
		case ExtSignatureAlgs:
			if err := uniqueFrom("signature_algorithms", e.Algorithms, sigAlgs, 1); err != nil {
				return err
			}
			// Something Cuven's relay can sign with must be offered.
			if !slices.Contains(e.Algorithms, 0x0403) {
				return errorf("signature_algorithms 必须包含 ecdsa_secp256r1_sha256")
			}
			// On TCP the hello may negotiate TLS 1.2, where uTLS verifies a
			// ServerKeyExchange against the hello's own list: SHA-1 only
			// where TLS 1.3 alone is spoken (QUIC).
			if !quic && slices.Contains(e.Algorithms, 0x0201) {
				return errorf("rsa_pkcs1_sha1 只能用于 QUIC")
			}
		case ExtOpaque:
			limit, ok := OpaqueExtensions[e.Codepoint]
			body, err := hex.DecodeString(e.Data)
			if !ok || err != nil || len(body) > limit {
				return errorf("不允许的扩展 0x%04x", e.Codepoint)
			}
			for _, o := range h.Extensions[:i] {
				if o.Type == ExtOpaque && o.Codepoint == e.Codepoint {
					return errorf("扩展 0x%04x 重复", e.Codepoint)
				}
			}
		case ExtCompressCert:
			if err := uniqueFrom("compress_certificate", e.Algorithms, certAlgs, 1); err != nil {
				return err
			}
		case ExtSupportedVers:
			if err := firstAfterGrease("supported_versions", e.Versions, tls13); err != nil {
				return err
			}
			versions := []uint16{Grease, tls13, tls12}
			if quic {
				versions = versions[:2]
			}
			if err := uniqueFrom("supported_versions", e.Versions, versions, 1); err != nil {
				return err
			}
		case ExtALPN:
			want := [][]string{{"h3"}}
			if !quic {
				want = [][]string{{"h2"}, {"h2", "http/1.1"}}
			}
			if !slices.ContainsFunc(want, func(w []string) bool { return slices.Equal(w, e.Protocols) }) {
				return errorf("alpn 只能是 %v", want)
			}
		case ExtAppSettings:
			alpn := "h2"
			if quic {
				alpn = "h3"
			}
			if !slices.Equal(e.Protocols, []string{alpn}) || (e.Codepoint != appSettingsOld && e.Codepoint != appSettingsNew) {
				return errorf("application_settings 无效")
			}
		case ExtECHGrease:
			if len(e.Lengths) == 0 || len(e.Lengths) > 8 {
				return errorf("ech_grease 长度数量无效")
			}
			for _, l := range e.Lengths {
				if l < 32 || l > 512 || l%16 != 0 {
					return errorf("ech_grease 长度应为 32–512 之间 16 的倍数")
				}
			}
		case ExtQUICParams:
			if !quic {
				return errorf("TCP 握手不能带 QUIC 传输参数")
			}
		case ExtPadding:
			if quic {
				return errorf("QUIC 握手不使用 padding 扩展")
			}
		case ExtPreSharedKey:
			if i != len(h.Extensions)-1 {
				return errorf("pre_shared_key 必须是最后一个扩展")
			}
		}
	}
	for _, t := range required {
		if seen[t] == 0 {
			return errorf("缺少扩展 %s", t)
		}
	}
	if quic && seen[ExtQUICParams] == 0 {
		return errorf("缺少扩展 %s", ExtQUICParams)
	}
	for _, g := range shares {
		if !slices.Contains(supported, g) {
			return errorf("key_share 的组必须在 supported_groups 中")
		}
	}
	// The hybrid share carries its X25519 half in a separate X25519 share
	// (uTLS and BoringSSL); without one the handshake cannot complete.
	if !slices.Contains(shares, 0x001d) {
		return errorf("key_share 必须同时包含 X25519")
	}
	return nil
}

// uniqueFrom checks that list has at least min entries, at most maxList, each
// from allowed and none twice.
func uniqueFrom(field string, list, allowed []uint16, min int) error {
	if len(list) < min || len(list) > maxList {
		return errorf("%s 数量无效", field)
	}
	for i, v := range list {
		if !slices.Contains(allowed, v) {
			return errorf("%s 含不允许的值 0x%04x", field, v)
		}
		if slices.Contains(list[:i], v) {
			return errorf("%s 含重复值 0x%04x", field, v)
		}
	}
	return nil
}

// firstAfterGrease checks that the first entry other than GREASE is want.
func firstAfterGrease(field string, list []uint16, want uint16) error {
	for _, v := range list {
		if v != Grease {
			if v != want {
				return errorf("%s 的第一项必须是 0x%04x", field, want)
			}
			return nil
		}
	}
	return errorf("%s 不能为空", field)
}

func (t *Transport) validate() error {
	if len(t.Order) == 0 || len(t.Order) > maxList {
		return errorf("order 数量无效")
	}
	for i, id := range t.Order {
		if id > quicVarintMax {
			return errorf("order 含无效参数")
		}
		if slices.Contains(t.Order[:i], id) {
			return errorf("order 含重复参数 0x%x", id)
		}
		if id != GreaseID && !slices.Contains(semanticParams, id) && !slices.Contains(opaqueParams, id) {
			return errorf("order 含不允许的参数 0x%x", id)
		}
	}
	for _, id := range alwaysWritten {
		if !slices.Contains(t.Order, id) {
			return errorf("order 缺少参数 0x%x", id)
		}
	}
	for i, id := range t.Omit {
		if !slices.Contains(Omittable, id) || slices.Contains(t.Omit[:i], id) || slices.Contains(t.Order, id) {
			return errorf("omit 只能包含 0x0b、0x0e，且不能同时在 order 中")
		}
	}
	if t.VersionInformation != slices.Contains(t.Order, 0x11) {
		return errorf("versionInformation 与 order 中的 0x11 必须一致")
	}
	if g := t.GreaseLength; g[0] < 0 || g[1] < g[0] || g[1] > 16 {
		return errorf("greaseLength 应在 0–16 之间")
	}
	if len(t.Opaque) > maxOpaque {
		return errorf("opaque 最多 %d 个", maxOpaque)
	}
	for i, o := range t.Opaque {
		if !slices.Contains(opaqueParams, o.ID) || !slices.Contains(t.Order, o.ID) {
			return errorf("opaque 参数 0x%x 不允许或不在 order 中", o.ID)
		}
		if slices.ContainsFunc(t.Opaque[:i], func(p Opaque) bool { return p.ID == o.ID }) {
			return errorf("opaque 参数 0x%x 重复", o.ID)
		}
		value, err := hex.DecodeString(o.Value)
		if err != nil || len(value) > maxOpaqueLen {
			return errorf("opaque 参数 0x%x 的值无效", o.ID)
		}
	}
	for _, id := range t.Order {
		if slices.Contains(opaqueParams, id) && !slices.ContainsFunc(t.Opaque, func(o Opaque) bool { return o.ID == id }) {
			return errorf("order 中的参数 0x%x 没有值", id)
		}
	}
	w := t.Windows
	switch {
	case w.InitialMaxData < minConnectionWindow || w.InitialMaxData > maxConnectionWindow:
		return errorf("initialMaxData 应在 %d–%d 之间", minConnectionWindow, maxConnectionWindow)
	case w.InitialMaxStreamData < minStreamWindow || w.InitialMaxStreamData > maxStreamWindow:
		return errorf("initialMaxStreamData 应在 %d–%d 之间", minStreamWindow, maxStreamWindow)
	case w.InitialMaxStreamData > w.InitialMaxData:
		return errorf("initialMaxStreamData 不能大于 initialMaxData")
	case w.InitialMaxStreamsBidi > maxStreamsBidi:
		return errorf("initialMaxStreamsBidi 最多 %d", maxStreamsBidi)
	case w.InitialMaxStreamsUni < minStreamsUni || w.InitialMaxStreamsUni > maxStreamsUni:
		return errorf("initialMaxStreamsUni 应在 %d–%d 之间", minStreamsUni, maxStreamsUni)
	case w.MaxUDPPayloadSize < minUDPPayload || w.MaxUDPPayloadSize > maxUDPPayload:
		return errorf("maxUdpPayloadSize 应在 %d–%d 之间", minUDPPayload, maxUDPPayload)
	case w.MaxDatagramFrameSize < minDatagramFrame || w.MaxDatagramFrameSize > maxDatagramFrame:
		return errorf("maxDatagramFrameSize 应在 %d–%d 之间", minDatagramFrame, maxDatagramFrame)
	case w.ActiveConnectionIDLimit < minConnectionIDLimit || w.ActiveConnectionIDLimit > maxConnectionIDLimit:
		return errorf("activeConnectionIdLimit 应在 %d–%d 之间", minConnectionIDLimit, maxConnectionIDLimit)
	}
	return nil
}

func (i *Initial) validate() error {
	switch {
	case i.DCIDLength < 8 || i.DCIDLength > 20:
		return errorf("dcidLength 应在 8–20 之间")
	case i.SCIDLength != 0 && i.SCIDLength != 8:
		return errorf("scidLength 只能是 0 或 8")
	case i.PacketSize < minInitialPacket || i.PacketSize > maxInitialPacket:
		return errorf("packetSize 应在 %d–%d 之间", minInitialPacket, maxInitialPacket)
	case i.Fragments[0] < 1 || i.Fragments[1] < i.Fragments[0] || i.Fragments[1] > 16:
		return errorf("fragments 应在 1–16 之间")
	case i.Pings[0] < 0 || i.Pings[1] < i.Pings[0] || i.Pings[1] > 8:
		return errorf("pings 应在 0–8 之间")
	case i.FirstPacketNumber < 0 || i.FirstPacketNumber > 16:
		return errorf("firstPacketNumber 应在 0–16 之间")
	case i.FirstPacketNumberLength < 0 || i.FirstPacketNumberLength > 4:
		return errorf("firstPacketNumberLength 应在 0–4 之间")
	}
	if c := i.Chaos; c != nil {
		in := func(r [2]int, lo, hi int) bool { return r[0] >= lo && r[1] >= r[0] && r[1] <= hi }
		if !in(c.Packets, 1, 6) || !in(c.Pieces, 1, 16) || !in(c.Pings, 0, 16) || !in(c.Paddings, 0, 12) || !in(c.PaddingLength, 1, 300) {
			return errorf("chaos 超出范围")
		}
		if c.Head != (Range{}) && (!in(c.Head, 1, 256) || c.Packets != (Range{2, 2}) || c.Pieces[0] < 2) {
			return errorf("chaos head 只用于两个包的首包，应在 1–256 之间，每包至少 2 段")
		}
		if c.Splits != (Range{}) && (!in(c.Splits, 0, 16) || c.Head == (Range{})) {
			return errorf("chaos splits 只用于 Chromium 的首包布局（需要 head），应在 0–16 之间")
		}
	}
	return nil
}

func (h *H2) validate() error {
	if len(h.Settings) > maxSettings {
		return errorf("settings 最多 %d 个", maxSettings)
	}
	for i, s := range h.Settings {
		if slices.ContainsFunc(h.Settings[:i], func(o Setting) bool { return o.ID == s.ID }) {
			return errorf("setting %d 重复", s.ID)
		}
		bad := false
		switch s.ID {
		case h2SettingHeaderTable:
			bad = s.Value > maxH2HeaderTable
		case h2SettingEnablePush:
			bad = s.Value != 0
		case 3: // MAX_CONCURRENT_STREAMS
			bad = s.Value == 0
		case h2SettingInitialWin:
			bad = s.Value < 65535 || s.Value > maxH2Window
		case h2SettingMaxFrame:
			bad = s.Value < minH2MaxFrame || s.Value > maxH2MaxFrame
		case h2SettingMaxHeaderLst:
			bad = s.Value < minH2HeaderList
		case 9: // SETTINGS_NO_RFC7540_PRIORITIES
			bad = s.Value > 1
		default:
			return errorf("不允许的 setting %d", s.ID)
		}
		if bad {
			return errorf("setting %d 的值无效", s.ID)
		}
	}
	if h.WindowUpdate > maxH2Window-65535 {
		return errorf("windowUpdate 过大")
	}
	if len(h.PseudoHeaderOrder) != len(pseudoHeaders) {
		return errorf("pseudoHeaderOrder 无效")
	}
	for _, p := range pseudoHeaders {
		if !slices.Contains(h.PseudoHeaderOrder, p) {
			return errorf("pseudoHeaderOrder 无效")
		}
	}
	return nil
}

// Range is a closed range [min, max]. Its JSON form is an array of exactly two
// integers: encoding/json would silently zero-fill or drop elements of a
// fixed array, so a range of another length is refused.
type Range [2]int

func (r *Range) UnmarshalJSON(data []byte) error {
	var v []int
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	if len(v) != 2 {
		return errorf("范围必须是两个整数")
	}
	copy(r[:], v)
	return nil
}
