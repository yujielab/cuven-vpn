package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"strings"
)

// DESIGN14 P4c (X5, 实验性): a length-coherent chain. TLS 1.3 encrypts the certificate but not its length, so a lone
// self-signed leaf is told apart from a CA chain by the server's first flight. The pinned leaf stays byte-identical
// (the pin is SHA-256 of PeerCertificates[0]; saved QR codes keep working) and one well-formed padding certificate
// follows it: an ephemeral P-256 key, a neutral name, no SCT or any other attestation, sized in memory at start so
// the chain's DER length equals target to the byte. Nothing is stored; a restart makes a new one.

const (
	// maxPadChain bounds the target (a long real chain is about 5 KiB).
	maxPadChain = 16 << 10
	// padNameBase is the neutral common name of the padding certificate.
	padNameBase = "Intermediate"
)

// padChain returns the certificates to append after leaf so that the whole chain's DER length is target.
func padChain(leaf []byte, target int) ([][]byte, error) {
	if target <= 0 {
		return nil, nil
	}
	if target > maxPadChain {
		return nil, fmt.Errorf("-pad-chain %d is larger than %d", target, maxPadChain)
	}
	want := target - len(leaf)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParseCertificate(leaf)
	if err != nil {
		return nil, err
	}
	// Start without filler, then grow the organizational unit; DER lengths and ECDSA signatures (70-72 bytes) vary,
	// so the search converges by adjusting the filler and retrying the signature.
	filler := 0
	for attempt := 0; attempt < 4096; attempt++ {
		der, err := padCertificate(key, parsed, filler)
		if err != nil {
			return nil, err
		}
		switch diff := want - len(der); {
		case diff == 0:
			return [][]byte{der}, nil
		case diff > 0:
			filler += max(1, diff/2)
		case filler > 0:
			filler -= min(filler, max(1, -diff/2))
		default:
			return nil, fmt.Errorf("-pad-chain %d is shorter than the leaf plus the smallest padding certificate (%d)",
				target, len(leaf)+len(der))
		}
	}
	return nil, errors.New("-pad-chain: no padding certificate of the exact length")
}

func padCertificate(key *ecdsa.PrivateKey, leaf *x509.Certificate, filler int) ([]byte, error) {
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	keyID := sha256.Sum256(public)
	name := pkix.Name{CommonName: padNameBase}
	if filler > 0 {
		name.OrganizationalUnit = []string{strings.Repeat(" ", filler)}
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: name, Issuer: name,
		NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
		SubjectKeyId: keyID[:20],
	}
	return x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
}
