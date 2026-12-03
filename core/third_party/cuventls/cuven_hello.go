package cuventls

import (
	"bytes"
	"errors"
	"slices"

	"golang.org/x/crypto/cryptobyte"
)

// Cuven: the ClientHello template (DESIGN14 P1 stage B). Config.HelloTemplate
// gives, for each handshake, the wire order of the cipher suites and of the
// extensions, with GREASE values in place. Extensions crypto/tls produces
// itself are encoded by crypto/tls; supported_groups, signature_algorithms,
// supported_versions and key_share take their lists from the template (GREASE
// values included, a GREASE key share carries one zero byte); other
// extensions carry the template's bytes. The handshake logic sees the lists
// without GREASE. Everything crypto/tls would send must be in the template,
// and nothing it negotiates may be weakened: a template that would drop an
// extension or offer a key share crypto/tls did not generate fails the
// handshake.

// HelloTemplate is one ClientHello's layout.
type HelloTemplate struct {
	// CipherSuites in wire order, GREASE values included.
	CipherSuites []uint16
	// Extensions in wire order.
	Extensions []TemplateExtension
}

// TemplateExtension is one extension of a HelloTemplate.
type TemplateExtension struct {
	Type uint16
	// Groups: supported_groups (10) and key_share (51), wire order.
	Groups []CurveID
	// SignatureSchemes: signature_algorithms (13).
	SignatureSchemes []SignatureScheme
	// Versions: supported_versions (43).
	Versions []uint16
	// Data is the body of an extension crypto/tls does not produce, such
	// as a GREASE extension, application_settings, compress_certificate or
	// a GREASE encrypted_client_hello. padding (21) without Data is sized
	// the way BoringSSL does it.
	Data []byte
}

const extensionPadding uint16 = 21

// testingOnlyRelabelSignature, when set, makes a server sign its
// CertificateVerify (TLS 1.3) or ServerKeyExchange (TLS 1.2) with this scheme,
// or only label the signature with it when it cannot sign with it (ML-DSA),
// to test that a client refuses schemes it only advertises.
var testingOnlyRelabelSignature SignatureScheme

var errTemplate = errors.New("tls: ClientHello template does not fit the handshake")

// IsGREASE reports whether v is an RFC 8701 GREASE value.
func IsGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

func nonGREASE[T ~uint16](list []T) []T {
	return slices.DeleteFunc(slices.Clone(list), func(v T) bool { return IsGREASE(uint16(v)) })
}

func (t *HelloTemplate) extension(typ uint16) *TemplateExtension {
	for i := range t.Extensions {
		if t.Extensions[i].Type == typ {
			return &t.Extensions[i]
		}
	}
	return nil
}

// applyHelloTemplate sets the hello's lists from the template (without GREASE)
// before its key shares are generated.
func applyHelloTemplate(hello *clientHelloMsg, t *HelloTemplate) error {
	suites := nonGREASE(t.CipherSuites)
	if !slices.ContainsFunc(suites, isTLS13CipherSuite) {
		return errTemplate
	}
	// What crypto/tls itself would offer from this configuration: a server
	// may only choose one of these (pickCipherSuite), whatever the template
	// lists, so a template never weakens what is negotiated.
	allowed := slices.Clone(hello.cipherSuites)
	for _, id := range suites {
		if !isTLS13CipherSuite(id) && !slices.Contains(allowed, id) && !legacyAdvertisedSuite(id) {
			return errTemplate
		}
	}
	hello.cuvenAllowedSuites = allowed
	hello.cipherSuites = suites
	if e := t.extension(extensionSupportedCurves); e != nil {
		hello.supportedCurves = nonGREASE(e.Groups)
	}
	if e := t.extension(extensionSignatureAlgorithms); e != nil {
		hello.supportedSignatureAlgorithms = nonGREASE(e.SignatureSchemes)
	}
	if t.extension(extensionSignatureAlgorithmsCert) == nil {
		hello.supportedSignatureAlgorithmsCert = nil
	}
	if e := t.extension(extensionSupportedVersions); e != nil {
		versions := nonGREASE(e.Versions)
		if len(versions) == 0 || versions[0] != VersionTLS13 {
			return errTemplate
		}
		for _, v := range versions {
			if !slices.Contains(hello.supportedVersions, v) {
				return errTemplate // never offer a version the configuration does not allow
			}
		}
		hello.supportedVersions = versions
	}
	// status_request and signed_certificate_timestamp only ask for OCSP and
	// SCT data, which Cuven's pin never uses; a template may leave them out
	// (Chromium does on QUIC).
	if t.extension(extensionStatusRequest) == nil {
		hello.ocspStapling = false
	}
	if t.extension(extensionSCT) == nil {
		hello.scts = false
	}
	// A hello that offers only TLS 1.3 may leave out the extensions that
	// matter to TLS 1.2 alone (the QUIC persona does, as browsers do on QUIC).
	if !slices.Contains(hello.supportedVersions, VersionTLS12) {
		if t.extension(extensionSupportedPoints) == nil {
			hello.supportedPoints = nil
		}
		if t.extension(extensionRenegotiationInfo) == nil {
			hello.secureRenegotiationSupported = false
		}
		if t.extension(extensionExtendedMasterSecret) == nil {
			hello.extendedMasterSecret = false
		}
	}
	// A template's empty session_ticket asks a TLS 1.2 server for a ticket:
	// accept it (it is kept only with a session cache, see saveSessionTicket)
	// rather than fail on a ticket the hello requested.
	if t.extension(extensionSessionTicket) != nil && slices.Contains(hello.supportedVersions, VersionTLS12) {
		hello.ticketSupported = true
	}
	hello.cuvenTemplate = t
	return nil
}

// legacyAdvertisedSuite reports the TLS 1.2 suites a browser lists that
// crypto/tls does not offer by default (RSA key exchange, refused since Go
// 1.22): a template may list them, advertise-only, and a server that picks
// one fails the handshake (pickCipherSuite), as for the advertise-only
// signature algorithms.
func legacyAdvertisedSuite(id uint16) bool {
	switch id {
	case TLS_RSA_WITH_AES_128_GCM_SHA256, TLS_RSA_WITH_AES_256_GCM_SHA384,
		TLS_RSA_WITH_AES_128_CBC_SHA, TLS_RSA_WITH_AES_256_CBC_SHA:
		return true
	}
	return false
}

func isTLS13CipherSuite(id uint16) bool { return cipherSuiteTLS13ByID(id) != nil }

// marshalTemplate encodes the ClientHello in the template's layout.
func (m *clientHelloMsg) marshalTemplate() ([]byte, error) {
	t := m.cuvenTemplate
	plain := *m
	plain.cuvenTemplate = nil
	plain.original = nil
	raw, err := plain.marshalMsg(false)
	if err != nil {
		return nil, err
	}
	std, err := extensionsOf(raw)
	if err != nil {
		return nil, err
	}
	// session_ticket offers TLS 1.2 tickets only; crypto/tls adds it whenever
	// a session cache is set. A TLS 1.3-only template may leave it out.
	if !slices.Contains(m.supportedVersions, VersionTLS12) && t.extension(extensionSessionTicket) == nil {
		delete(std, extensionSessionTicket)
	}
	placed := map[uint16]bool{}
	// After a HelloRetryRequest the server's cookie is echoed. A browser
	// template, taken from first hellos, has no place for it: it goes last,
	// before pre_shared_key.
	_, retryCookie := std[extensionCookie]
	retryCookie = retryCookie && m.cuvenRetry && t.extension(extensionCookie) == nil
	addRetryCookie := func(exts *cryptobyte.Builder) {
		if retryCookie {
			placed[extensionCookie] = true
			exts.AddUint16(extensionCookie)
			exts.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(std[extensionCookie]) })
		}
	}
	build := func(padding int) ([]byte, error) {
		var exts cryptobyte.Builder
		for i, e := range t.Extensions {
			placed[e.Type] = true
			switch {
			case IsGREASE(e.Type):
				exts.AddUint16(e.Type)
				exts.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(e.Data) })
			case e.Type == extensionSupportedCurves:
				if !slices.Equal(nonGREASE(e.Groups), m.supportedCurves) {
					return nil, errTemplate
				}
				exts.AddUint16(e.Type)
				exts.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						for _, g := range e.Groups {
							b.AddUint16(uint16(g))
						}
					})
				})
			case e.Type == extensionSignatureAlgorithms:
				exts.AddUint16(e.Type)
				exts.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						for _, s := range e.SignatureSchemes {
							b.AddUint16(uint16(s))
						}
					})
				})
			case e.Type == extensionSupportedVersions:
				exts.AddUint16(e.Type)
				exts.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
						for _, v := range e.Versions {
							b.AddUint16(v)
						}
					})
				})
			case e.Type == extensionKeyShare:
				shares, err := templateKeyShares(e.Groups, m.keyShares, m.cuvenRetryShare)
				if err != nil {
					return nil, err
				}
				exts.AddUint16(e.Type)
				exts.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						for _, ks := range shares {
							b.AddUint16(uint16(ks.group))
							b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(ks.data) })
						}
					})
				})
			case e.Type == extensionPadding && e.Data == nil:
				if padding > 0 {
					exts.AddUint16(e.Type)
					exts.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(make([]byte, padding)) })
				}
			case e.Type == extensionPreSharedKey:
				if i != len(t.Extensions)-1 {
					return nil, errTemplate // pre_shared_key must be last
				}
				addRetryCookie(&exts)
				if body, ok := std[e.Type]; ok {
					exts.AddUint16(e.Type)
					exts.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(body) })
				}
			default:
				body, produced := std[e.Type]
				switch {
				case produced && e.Data != nil && !bytes.Equal(body, e.Data):
					return nil, errTemplate // crypto/tls's own extensions are never overridden
				case produced:
					exts.AddUint16(e.Type)
					exts.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(body) })
				case e.Data != nil && fixedStandardBody(e.Type, e.Data):
					// What browsers send even without a session to resume:
					// an empty session_ticket (TLS 1.2 ticket support) and
					// psk_key_exchange_modes psk_dhe_ke.
					exts.AddUint16(e.Type)
					exts.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(e.Data) })
				case e.Data != nil && !standardExtension(e.Type):
					exts.AddUint16(e.Type)
					exts.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(e.Data) })
				default:
					// A standard extension this handshake does not send
					// (no session ticket yet, no cookie): left out.
				}
			}
		}
		if !placed[extensionPreSharedKey] {
			addRetryCookie(&exts)
		}
		extBytes, err := exts.Bytes()
		if err != nil {
			return nil, err
		}
		var b cryptobyte.Builder
		b.AddUint8(typeClientHello)
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(m.vers)
			addBytesWithLength(b, m.random, 32)
			b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(m.sessionId) })
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				for _, s := range t.CipherSuites {
					b.AddUint16(s)
				}
			})
			b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(m.compressionMethods) })
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(extBytes) })
		})
		return b.Bytes()
	}
	out, err := build(0)
	if err != nil {
		return nil, err
	}
	for typ := range std {
		if !placed[typ] {
			return nil, errTemplate // the template would drop an extension crypto/tls sends
		}
	}
	if t.extension(extensionPadding) != nil && t.extension(extensionPadding).Data == nil {
		// BoringSSL pads a ClientHello whose record body would be 256–511
		// bytes to 512 (the F5 workaround); the 4-byte extension header
		// counts, and an empty padding extension is still sent.
		if l := len(out); l > 0xff && l < 0x200 {
			pad := 0x200 - l
			if pad >= 5 {
				pad -= 4
			} else {
				pad = 1
			}
			return build(pad)
		}
	}
	if !slices.Equal(nonGREASE(t.CipherSuites), m.cipherSuites) {
		return nil, errTemplate
	}
	return out, nil
}

// fixedStandardBody reports the only bodies a template may give a standard
// extension that this handshake does not produce itself.
func fixedStandardBody(t uint16, data []byte) bool {
	switch t {
	case extensionSessionTicket:
		return len(data) == 0
	case extensionPSKModes:
		return len(data) == 2 && data[0] == 1 && data[1] == pskModeDHE
	}
	return false
}

// standardExtension reports the extensions crypto/tls produces or
// understands; a template may not supply their bodies.
func standardExtension(t uint16) bool {
	switch t {
	case extensionServerName, extensionStatusRequest, extensionSupportedCurves, extensionSupportedPoints,
		extensionSignatureAlgorithms, extensionALPN, extensionSCT, extensionExtendedMasterSecret,
		extensionSessionTicket, extensionPreSharedKey, extensionEarlyData, extensionSupportedVersions,
		extensionCookie, extensionPSKModes, extensionCertificateAuthorities, extensionSignatureAlgorithmsCert,
		extensionKeyShare, extensionQUICTransportParameters, extensionRenegotiationInfo, extensionECHOuterExtensions:
		return true
	}
	return false
}

// templateKeyShares orders the generated key shares as the template lists
// them, with a one-byte GREASE share for each GREASE group. Every generated
// share must be listed, and only generated shares (or GREASE). After a
// HelloRetryRequest for a group (retry) only the share the server asked for
// is sent, without GREASE, as BoringSSL sends it (and as servers require).
func templateKeyShares(groups []CurveID, generated []keyShare, retry bool) ([]keyShare, error) {
	if retry {
		return generated, nil
	}
	var out []keyShare
	used := 0
	for _, g := range groups {
		if IsGREASE(uint16(g)) {
			out = append(out, keyShare{group: g, data: []byte{0}})
			continue
		}
		i := slices.IndexFunc(generated, func(ks keyShare) bool { return ks.group == g })
		if i < 0 {
			return nil, errTemplate
		}
		out = append(out, generated[i])
		used++
	}
	if used != len(generated) {
		return nil, errTemplate
	}
	return out, nil
}

// extensionsOf returns the extension bodies of a marshaled ClientHello.
func extensionsOf(raw []byte) (map[uint16][]byte, error) {
	s := cryptobyte.String(raw)
	var body cryptobyte.String
	var skip []byte
	var suites, exts cryptobyte.String
	if !s.Skip(1) || !s.ReadUint24LengthPrefixed(&body) || !body.Skip(2+32) ||
		!body.ReadUint8LengthPrefixed((*cryptobyte.String)(&skip)) ||
		!body.ReadUint16LengthPrefixed(&suites) ||
		!body.ReadUint8LengthPrefixed((*cryptobyte.String)(&skip)) {
		return nil, errTemplate
	}
	out := map[uint16][]byte{}
	if body.Empty() {
		return out, nil
	}
	if !body.ReadUint16LengthPrefixed(&exts) {
		return nil, errTemplate
	}
	for !exts.Empty() {
		var typ uint16
		var data cryptobyte.String
		if !exts.ReadUint16(&typ) || !exts.ReadUint16LengthPrefixed(&data) {
			return nil, errTemplate
		}
		out[typ] = []byte(data)
	}
	return out, nil
}
