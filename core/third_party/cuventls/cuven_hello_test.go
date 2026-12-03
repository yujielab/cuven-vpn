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

// TestAdvertisedOnlySuiteRefused: a template may list TLS 1.2 suites that
// crypto/tls does not offer (RSA key exchange, as Chromium does); a TLS 1.2
// server that picks one must fail the handshake, while one that picks an
// allowed suite succeeds.
func TestAdvertisedOnlySuiteRefused(t *testing.T) {
	for _, c := range []struct {
		suite uint16
		ok    bool
	}{
		{TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, true},
		{TLS_RSA_WITH_AES_128_GCM_SHA256, false}, // 0x009c
		{TLS_RSA_WITH_AES_128_CBC_SHA, false},    // 0x002f
	} {
		clientConfig := testConfig.Clone()
		clientConfig.MinVersion, clientConfig.MaxVersion = VersionTLS12, VersionTLS13
		clientConfig.CipherSuites = nil
		clientConfig.HelloTemplate = func() (*HelloTemplate, error) {
			tm := tmpl(t, clientConfig, nil)
			tm.CipherSuites = append(tm.CipherSuites, TLS_RSA_WITH_AES_128_GCM_SHA256, TLS_RSA_WITH_AES_256_GCM_SHA384,
				TLS_RSA_WITH_AES_128_CBC_SHA, TLS_RSA_WITH_AES_256_CBC_SHA)
			return tm, nil
		}
		serverConfig := testConfig.Clone()
		serverConfig.MinVersion, serverConfig.MaxVersion = VersionTLS12, VersionTLS12
		serverConfig.CipherSuites = []uint16{c.suite}
		_, _, err := testHandshake(t, clientConfig, serverConfig)
		if c.ok && err != nil {
			t.Fatalf("%#04x: %v", c.suite, err)
		}
		if !c.ok && (err == nil || !strings.Contains(err.Error(), "advertise-only cipher suite")) {
			t.Fatalf("%#04x: a server choice outside crypto/tls's suites: %v", c.suite, err)
		}
	}
}
