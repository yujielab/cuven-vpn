package cuventls

import (
	"slices"
	"strings"
	"testing"
)

// templateFromDefault builds a template with every extension this
// configuration's own hello sends, its signature list widened by extra.
func templateFromDefault(t *testing.T, config *Config, extra ...SignatureScheme) *HelloTemplate {
	t.Helper()
	c := &Conn{config: config, isClient: true}
	hello, _, _, err := c.makeClientHello()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hello.marshalMsg(false)
	if err != nil {
		t.Fatal(err)
	}
	std, err := extensionsOf(raw)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &HelloTemplate{CipherSuites: hello.cipherSuites}
	for typ := range std {
		e := TemplateExtension{Type: typ}
		switch typ {
		case extensionSupportedCurves:
			e.Groups = hello.supportedCurves
		case extensionKeyShare:
			for _, ks := range hello.keyShares {
				e.Groups = append(e.Groups, ks.group)
			}
		case extensionSignatureAlgorithms:
			e.SignatureSchemes = append(slices.Clone(extra), hello.supportedSignatureAlgorithms...)
		case extensionSupportedVersions:
			e.Versions = hello.supportedVersions
		}
		if typ == extensionPreSharedKey {
			continue
		}
		tmpl.Extensions = append(tmpl.Extensions, e)
	}
	return tmpl
}

// TestAdvertisedOnlySignatureRefused: a template may advertise schemes this
// stack cannot or will not verify (ML-DSA, SHA-1, as Chromium does). A
// server that picks one must fail the handshake, on TLS 1.3 and 1.2.
func TestAdvertisedOnlySignatureRefused(t *testing.T) {
	const mldsa65 SignatureScheme = 0x0905
	advertised := []SignatureScheme{mldsa65, 0x0904, 0x0906, PKCS1WithSHA1, ECDSAWithSHA1}
	for _, vers := range []uint16{VersionTLS13, VersionTLS12} {
		// Without relabeling the handshake works, so the failures below are
		// the scheme's.
		for _, relabel := range []SignatureScheme{0, mldsa65, PKCS1WithSHA1} {
			clientConfig := testConfig.Clone()
			// A template always offers TLS 1.3; the server picks vers.
			clientConfig.MinVersion, clientConfig.MaxVersion = VersionTLS12, VersionTLS13
			clientConfig.HelloTemplate = func() (*HelloTemplate, error) { return tmpl(t, clientConfig, advertised), nil }
			serverConfig := testConfig.Clone()
			serverConfig.MinVersion, serverConfig.MaxVersion = vers, vers
			testingOnlyRelabelSignature = relabel
			_, _, err := testHandshake(t, clientConfig, serverConfig)
			testingOnlyRelabelSignature = 0
			switch {
			case relabel == 0 && err != nil:
				t.Fatalf("%x: %v", vers, err)
			case relabel != 0 && err == nil:
				t.Fatalf("%x: the client accepted a %v signature", vers, relabel)
			case relabel != 0 && !strings.Contains(err.Error(), "invalid signature algorithm"):
				t.Fatalf("%x, %v: %v", vers, relabel, err)
			}
		}
	}
}

func tmpl(t *testing.T, config *Config, extra []SignatureScheme) *HelloTemplate {
	c := config.Clone()
	c.HelloTemplate = nil
	return templateFromDefault(t, c, extra...)
}
