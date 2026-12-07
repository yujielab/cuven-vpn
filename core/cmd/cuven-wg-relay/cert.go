package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuvenpayload"
)

const (
	certificateLifetime = 10 // years: the pin in every QR code must outlive the install
	maxCertificateSize  = 1 << 20
)

// generateCertificate writes a new self-signed ECDSA P-256 certificate to
// -tls-cert (mode 0644) and its PKCS #8 key to -tls-key (mode 0600), then
// prints the certificate pin. Clients that carry the pin need no CA and no
// matching name, so the certificate names only what -cert-ip and -cert-dns
// add. Existing files are kept unless -force is set.
func generateCertificate(opts relayOptions, w io.Writer) error {
	if opts.certificate == "" || opts.privateKey == "" {
		return errors.New("-generate-cert requires -tls-cert and -tls-key")
	}
	certPath, err := filepath.Abs(opts.certificate)
	if err != nil {
		return err
	}
	keyPath, err := filepath.Abs(opts.privateKey)
	if err != nil {
		return err
	}
	if certPath == keyPath {
		return errors.New("-tls-cert and -tls-key must name different files")
	}
	template, err := certificateTemplate(opts.certIPs, opts.certDNSNames, time.Now())
	if err != nil {
		return err
	}
	if len(opts.certIPs) == 0 && len(opts.certDNSNames) == 0 {
		// The installer always names the server's address; by hand, without a name, the certificate has an empty
		// subject and no subjectAltName (RFC 5280 wants a critical SAN with an empty subject), a rare shape.
		log.Print(noNamesWarning)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	defer clear(keyDER)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	defer clear(keyPEM)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := writeFiles([]outputFile{
		{path: keyPath, data: keyPEM, mode: 0o600},
		{path: certPath, data: certPEM, mode: 0o644},
	}, opts.force); err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, certificatePin(der))
	return err
}

// noNamesWarning is logged by -generate-cert without -cert-ip or -cert-dns.
const noNamesWarning = "warning: -generate-cert without -cert-ip or -cert-dns makes a certificate with an empty " +
	"subject and no subjectAltName, which is rare among real servers; pass the server's address with -cert-ip " +
	"(the installer does)"

func certificateTemplate(ips, dnsNames []string, now time.Time) (*x509.Certificate, error) {
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName(ips, dnsNames)},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(certificateLifetime, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, value := range ips {
		addr, err := netip.ParseAddr(value)
		if err != nil || addr.Zone() != "" {
			return nil, fmt.Errorf("-cert-ip %q is not an IP address", value)
		}
		addr = addr.Unmap() // ::ffff:203.0.113.5 is 203.0.113.5, in the CN and the SAN alike
		template.IPAddresses = append(template.IPAddresses, addr.AsSlice())
	}
	for _, name := range dnsNames {
		if !cuvenpayload.ValidServerName(name) {
			return nil, fmt.Errorf("-cert-dns %q is not a lowercase DNS name", name)
		}
		template.DNSNames = append(template.DNSNames, name)
	}
	return template, nil
}

// commonName is a new certificate's subject CN (DESIGN19 PROBE-2): the first -cert-dns name, else the first -cert-ip
// address, else none (an empty subject), as the common self-signed one-liners make it. It used to be "localhost",
// a one-rule tell of the default install. Certificates already on disk are never regenerated (their pins are in
// every QR code); only -generate-cert uses this. A bare-IP self-signed certificate has no real server to match: this
// removes the tell, it does not claim parity with WebPKI (FP-3's domain path does).
func commonName(ips, dnsNames []string) string {
	if len(dnsNames) > 0 {
		return dnsNames[0]
	}
	if len(ips) > 0 {
		if addr, err := netip.ParseAddr(ips[0]); err == nil {
			return addr.Unmap().String() // as in the SAN
		}
		return ips[0]
	}
	return ""
}

// randomSerial returns a random nonzero 128-bit serial number.
func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	for {
		serial, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, err
		}
		if serial.Sign() > 0 {
			return serial, nil
		}
	}
}

// certificatePin returns the SHA-256 of a DER certificate as 64 lowercase
// hexadecimal digits, the format of the QR payload's "pin" field.
func certificatePin(der []byte) string {
	digest := sha256.Sum256(der)
	return hex.EncodeToString(digest[:])
}

// printCertificatePin prints the pin of the first certificate in a PEM file,
// which is the leaf in a chain file.
func printCertificatePin(path string, w io.Writer) error {
	if path == "" {
		return errors.New("-print-pin requires -tls-cert")
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxCertificateSize+1))
	if err != nil {
		return err
	}
	if len(data) > maxCertificateSize {
		return errors.New("-tls-cert file is too large")
	}
	for rest := data; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return errors.New("-tls-cert file holds no PEM certificate")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("-tls-cert: %w", err)
		}
		_, err = fmt.Fprintln(w, certificatePin(certificate.Raw))
		return err
	}
}

type outputFile struct {
	path string
	data []byte
	mode fs.FileMode
}

// writeFiles creates every file or none. Without replace it refuses to
// overwrite or follow an existing file, symbolic links included. With
// replace it writes temporary files next to the targets and renames them
// into place, so a target is either old or complete.
func writeFiles(files []outputFile, replace bool) (err error) {
	var written []string
	defer func() {
		if err != nil {
			for _, path := range written {
				os.Remove(path)
			}
		}
	}()
	if !replace {
		for _, f := range files {
			file, err := os.OpenFile(f.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if errors.Is(err, fs.ErrExist) {
				return fmt.Errorf("%s already exists; use -force to replace it", f.path)
			}
			if err != nil {
				return err
			}
			written = append(written, f.path)
			if err := finishFile(file, f); err != nil {
				return err
			}
		}
		return nil
	}
	temporary := make([]string, len(files))
	for i, f := range files {
		file, err := os.CreateTemp(filepath.Dir(f.path), "."+filepath.Base(f.path)+".*.tmp")
		if err != nil {
			return err
		}
		temporary[i] = file.Name()
		written = append(written, file.Name())
		if err := finishFile(file, f); err != nil {
			return err
		}
	}
	for i, f := range files {
		if err := os.Rename(temporary[i], f.path); err != nil {
			return err
		}
	}
	return nil
}

// finishFile writes the data, sets the mode, which the umask would otherwise
// narrow, and closes the file.
func finishFile(file *os.File, f outputFile) error {
	_, err := file.Write(f.data)
	if err == nil {
		err = file.Chmod(f.mode)
	}
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	return err
}
