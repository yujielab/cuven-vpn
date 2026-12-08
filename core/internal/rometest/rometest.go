// Package rometest starts a loopback relay that serves Cuven Rome, for the tests of Rome clients (core/romeclient)
// and of the server: users with ROME1 links, a resumable and a 0-RTT variant, echo destinations and a hook that cuts
// the sessions' connections. It is for tests only: flows may reach loopback (AllowPrivate).
package rometest

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/rome"
)

// ServerName is the name in the relay's certificate and its links' SNI.
const ServerName = "relay.test"

// Options choose the relay's Rome settings. The zero value is a relay without resumption or 0-RTT.
type Options struct {
	// Resume keeps lost sessions for 30 s with 8 MiB resume buffers per flow (§8.2).
	Resume bool
	// EarlyData accepts ticket logins in 0-RTT data (-rome-0rtt, §8.3).
	EarlyData bool
	// TurboMaxRate is the highest turbo rate in bytes per second; 0 offers no turbo.
	TurboMaxRate uint64
	// Configure, if set, changes the server's options last.
	Configure func(*cuventransport.RomeOptions)
	// Listen, if set, gives the relay's UDP and TCP sockets (one port number) instead of loopback's, and Host is the
	// address the links then name (the recovery lab listens inside a network namespace).
	Listen func(testing.TB) (*net.UDPConn, net.Listener)
	Host   netip.Addr
}

// Relay is a running relay. Carrier Q (UDP) and carrier T (TCP) share one port number, so one link reaches both.
type Relay struct {
	// Server is the relay's Rome server.
	Server *cuventransport.RomeServer
	// Port is the relay's UDP and TCP port on 127.0.0.1.
	Port uint16
	// Roots trusts the relay's certificate, issued for ServerName and 127.0.0.1.
	Roots *x509.CertPool
	// Pin is the SHA-256 of the relay's leaf certificate, as a link carries it.
	Pin []byte

	host  netip.Addr
	mu    sync.Mutex
	users string // the users file
	lines []byte
}

// Start starts a relay serving Rome for the test's life.
func Start(t testing.TB, opts Options) *Relay {
	t.Helper()
	cert, leaf, roots := certificate(t)
	r := &Relay{Roots: roots, users: filepath.Join(t.TempDir(), "rome-users")}
	sum := sha256.Sum256(leaf)
	r.Pin = sum[:]
	if err := os.WriteFile(r.users, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ro := cuventransport.RomeOptions{UsersFile: r.users, AllowPrivate: true, EarlyData: opts.EarlyData,
		TurboMaxRate: opts.TurboMaxRate}
	if opts.Resume {
		ro.ResumeGrace, ro.ResumeBuffer = 30*time.Second, 8<<20
	}
	if opts.Configure != nil {
		opts.Configure(&ro)
	}
	server, err := cuventransport.NewRomeServer(ro)
	if err != nil {
		t.Fatal(err)
	}
	r.Server = server
	r.host = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	var udp *net.UDPConn
	var tcp net.Listener
	if opts.Listen != nil {
		udp, tcp = opts.Listen(t)
		r.host = opts.Host
	} else {
		udp, tcp = samePort(t)
	}
	r.Port = uint16(udp.LocalAddr().(*net.UDPAddr).Port)
	// The relay forwards Cuven Solomon to WireGuard; a closed socket stands in (Rome needs none).
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { upstream.Close() })
	config := &tls.Config{Certificates: []tls.Certificate{cert}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- cuventransport.ServeHTTPSRelay(ctx, udp, tcp, config, config,
			cuventransport.RelayConfig{Upstream: upstream.LocalAddr().(*net.UDPAddr).AddrPort()}, cuventransport.HTTPS3Options{Rome: server})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("the Rome test relay did not stop")
		}
	})
	return r
}

// NewUser adds a user (options as in the users file, "" for none: "turbo=N", "sessions=N", ...) and returns its link:
// 127.0.0.1 on the relay's port, SNI ServerName, the leaf pinned, both carriers.
func (r *Relay) NewUser(t testing.TB, options string) rome.Link {
	t.Helper()
	l := rome.Link{Name: "rometest", Hosts: []netip.Addr{r.host}, Port: r.Port,
		SNI: ServerName, Pin: r.Pin, Carriers: rome.CarrierQUIC | rome.CarrierTCP}
	if _, err := rand.Read(l.KeyID[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(l.Seed[:]); err != nil {
		t.Fatal(err)
	}
	line := base64.RawURLEncoding.EncodeToString(l.KeyID[:]) + " " +
		base64.RawURLEncoding.EncodeToString(l.PrivateKey().Public().(ed25519.PublicKey)) + " " + options + "\n"
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, line...)
	if err := os.WriteFile(r.users, r.lines, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Server.ReloadUsers(); err != nil {
		t.Fatal(err)
	}
	return l
}

// Cut closes the carrier connection of every live session from the relay's side, without ending the sessions;
// with Options.Resume they wait 30 s for a resume. It returns how many connections it closed.
func (r *Relay) Cut() int { return r.Server.CutConnections() }

// EchoTCP serves TCP connections on loopback that echo until the client half-closes, then close; it returns the
// address.
func EchoTCP(t testing.TB) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 64<<10)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						if _, werr := c.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// EchoUDP answers each datagram on loopback with "echo:" and the datagram; it returns the address.
func EchoUDP(t testing.TB) string {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = c.WriteToUDP(append([]byte("echo:"), buf[:n]...), addr)
		}
	}()
	return c.LocalAddr().String()
}

// samePort listens on UDP and TCP on one free port number of 127.0.0.1.
func samePort(t testing.TB) (*net.UDPConn, net.Listener) {
	t.Helper()
	for range 20 {
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		tcp, err := net.Listen("tcp4", udp.LocalAddr().String())
		if err == nil {
			return udp, tcp
		}
		udp.Close() // the TCP port is taken: another pair
	}
	t.Fatal("no port free on both UDP and TCP")
	return nil, nil
}

// certificate is a self-signed ECDSA certificate for ServerName and 127.0.0.1.
func certificate(t testing.TB) (tls.Certificate, []byte, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{ServerName}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, der, roots
}
