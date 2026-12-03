package chrometls

import (
	"crypto/rand"
	"encoding/hex"
	"errors"

	utls "github.com/refraction-networking/utls"
	"github.com/refraction-networking/utls/dicttls"
	"github.com/yujielab/cuven-vpn/core/chrometls/persona"
)

var errPersona = errors.New("chrometls: persona is not valid")

// specFor validates p and compiles one of its hellos. Validation runs on every
// handshake (a few microseconds), so a persona built or edited in memory can
// never weaken a handshake.
func specFor(p *persona.Spec, quic bool) (*utls.ClientHelloSpec, error) {
	if err := p.Validate(); err != nil {
		return nil, errPersona
	}
	if quic {
		return HelloSpec(&p.QUIC)
	}
	return HelloSpec(&p.TCP)
}

// HelloSpec compiles a persona hello into a uTLS ClientHelloSpec. The hello
// must come from a validated persona (specFor).
// It returns a new spec on every call: GREASE values and, with shuffle
// "chrome", the extension order are drawn per handshake, as Chrome does.
// renegotiation_info is always the RenegotiateNever variant (the same empty
// extension, and it keeps the TLS exporter available), and
// psk_key_exchange_modes is always psk_dhe_ke.
func HelloSpec(h *persona.Hello) (*utls.ClientHelloSpec, error) {
	spec := &utls.ClientHelloSpec{
		CompressionMethods: []byte{0},
	}
	for _, suite := range h.CipherSuites {
		spec.CipherSuites = append(spec.CipherSuites, greaseValue(suite))
	}
	for _, e := range h.Extensions {
		ext, err := extension(e)
		if err != nil {
			return nil, err
		}
		spec.Extensions = append(spec.Extensions, ext)
	}
	switch h.Shuffle {
	case persona.ShuffleNone:
	case persona.ShuffleChrome:
		spec.Extensions = utls.ShuffleChromeTLSExtensions(spec.Extensions)
	default:
		return nil, errPersona
	}
	return spec, nil
}

func greaseValue(v uint16) uint16 {
	if v == persona.Grease {
		return utls.GREASE_PLACEHOLDER
	}
	return v
}

func curves(groups []uint16) []utls.CurveID {
	out := make([]utls.CurveID, len(groups))
	for i, g := range groups {
		out[i] = utls.CurveID(greaseValue(g))
	}
	return out
}

func extension(e persona.Extension) (utls.TLSExtension, error) {
	switch e.Type {
	case persona.ExtGrease:
		return &utls.UtlsGREASEExtension{}, nil
	case persona.ExtServerName:
		return &utls.SNIExtension{}, nil
	case persona.ExtExtendedMaster:
		return &utls.ExtendedMasterSecretExtension{}, nil
	case persona.ExtRenegotiation:
		return &utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateNever}, nil
	case persona.ExtSupportedGroups:
		return &utls.SupportedCurvesExtension{Curves: curves(e.Groups)}, nil
	case persona.ExtPointFormats:
		return &utls.SupportedPointsExtension{SupportedPoints: []byte{0}}, nil
	case persona.ExtSessionTicket:
		return &utls.SessionTicketExtension{}, nil
	case persona.ExtALPN:
		return &utls.ALPNExtension{AlpnProtocols: append([]string(nil), e.Protocols...)}, nil
	case persona.ExtStatusRequest:
		return &utls.StatusRequestExtension{}, nil
	case persona.ExtSignatureAlgs:
		algs := make([]utls.SignatureScheme, len(e.Algorithms))
		for i, a := range e.Algorithms {
			if a == persona.Grease {
				// uTLS draws no GREASE for this list: draw one per hello.
				a = randomGREASE()
			}
			algs[i] = utls.SignatureScheme(a)
		}
		return &utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: algs}, nil
	case persona.ExtSCT:
		return &utls.SCTExtension{}, nil
	case persona.ExtKeyShare:
		shares := make([]utls.KeyShare, len(e.Groups))
		for i, g := range e.Groups {
			shares[i] = utls.KeyShare{Group: utls.CurveID(greaseValue(g))}
			if g == persona.Grease {
				shares[i].Data = []byte{0}
			}
		}
		return &utls.KeyShareExtension{KeyShares: shares}, nil
	case persona.ExtPSKModes:
		return &utls.PSKKeyExchangeModesExtension{Modes: []uint8{utls.PskModeDHE}}, nil
	case persona.ExtSupportedVers:
		versions := make([]uint16, len(e.Versions))
		for i, v := range e.Versions {
			versions[i] = greaseValue(v)
		}
		return &utls.SupportedVersionsExtension{Versions: versions}, nil
	case persona.ExtCompressCert:
		algs := make([]utls.CertCompressionAlgo, len(e.Algorithms))
		for i, a := range e.Algorithms {
			algs[i] = utls.CertCompressionAlgo(a)
		}
		return &utls.UtlsCompressCertExtension{Algorithms: algs}, nil
	case persona.ExtAppSettings:
		protocols := append([]string(nil), e.Protocols...)
		if e.Codepoint == 0x44cd {
			return &utls.ApplicationSettingsExtensionNew{SupportedProtocols: protocols}, nil
		}
		return &utls.ApplicationSettingsExtension{SupportedProtocols: protocols}, nil
	case persona.ExtECHGrease:
		lens := make([]uint16, len(e.Lengths))
		for i, l := range e.Lengths {
			lens[i] = l - 16 // the AEAD tag; persona lengths are wire lengths
		}
		return &utls.GREASEEncryptedClientHelloExtension{
			CandidateCipherSuites: []utls.HPKESymmetricCipherSuite{{KdfId: dicttls.HKDF_SHA256, AeadId: dicttls.AEAD_AES_128_GCM}},
			CandidatePayloadLens:  lens,
		}, nil
	case persona.ExtQUICParams:
		return &utls.QUICTransportParametersExtension{}, nil
	case persona.ExtPadding:
		return &utls.UtlsPaddingExtension{GetPaddingLen: utls.BoringPaddingStyle}, nil
	case persona.ExtPreSharedKey:
		return &utls.UtlsPreSharedKeyExtension{}, nil
	case persona.ExtOpaque:
		body, err := hex.DecodeString(e.Data)
		if err != nil {
			return nil, errPersona
		}
		return &utls.GenericExtension{Id: e.Codepoint, Data: body}, nil
	}
	return nil, errPersona
}

// randomGREASE draws one RFC 8701 GREASE value.
func randomGREASE() uint16 {
	var b [1]byte
	_, _ = rand.Read(b[:])
	x := uint16(b[0]&0xf0) | 0x0a
	return x<<8 | x
}
