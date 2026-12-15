// Package romecpu measures where the Rome product client's CPU goes in a bulk transfer, in process: the relay
// (cuventransport's Rome server), an origin and the client run in one test binary, each under its own pprof label
// (side=relay, side=origin, side=device, side=client), so a CPU profile splits them. docs/research/rome-cpu.md has
// the method and the numbers.
//
// The client is measured in four shapes, from the bare protocol to the product:
//
//   - direct: romeclient.Session.OpenTCP, copied in and out by the test (no netstack);
//   - tunnel: core/tunnel's gVisor netstack over the session's relay, as the engine runs it;
//   - engine: mobile.Engine.StartRome, the product client, fed packets in batches as the TUN pump feeds it;
//   - floor: core/tunnel's netstack over plain kernel TCP to the origin (no protocol): what any full-device
//     client with a gVisor netstack pays before its protocol.
//
// The device (the phone's kernel and apps) is a second gVisor stack, tunneltest.Device, under side=device: it
// stands in for the kernel TUN and the app's TCP, which the lab's client process does not pay for.
package romecpu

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
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/pprof"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/rome"
)

// labelled runs f in a goroutine labelled side=side (its goroutines inherit the label).
func labelled(ctx context.Context, side string, f func(context.Context)) {
	go pprof.Do(ctx, pprof.Labels("side", side), f)
}

// hostAddr is a non-loopback IPv4 address of this host: the origin's address. The netstack refuses loopback
// destinations (tunnel.IsAlwaysBlocked), and the relay, with AllowPrivate, reaches a private one.
func hostAddr(t testing.TB) netip.Addr {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && !p.Addr().IsLoopback() {
			return p.Addr()
		}
	}
	t.Skip("no non-loopback IPv4 address for the origin")
	return netip.Addr{}
}

// The origin's protocol: one byte op ('D' download, 'U' upload), a uint64 size and a uint64 rate in bit/s (0: as
// fast as it goes). Download: the origin sends size bytes at the rate and closes. Upload: it reads size bytes (the
// device sends them at the rate), answers one byte and closes.
const (
	opDownload = 'D'
	opUpload   = 'U'
)

// startOrigin serves the origin on addr:0 under side=origin and returns its address.
func startOrigin(t testing.TB, addr netip.Addr) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp4", netip.AddrPortFrom(addr, 0).String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	labelled(context.Background(), "origin", func(context.Context) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveOrigin(c)
		}
	})
	return netip.MustParseAddrPort(ln.Addr().String())
}

var chunk = func() []byte {
	b := make([]byte, 256<<10)
	_, _ = rand.Read(b)
	return b
}()

func serveOrigin(c net.Conn) {
	defer c.Close()
	var hdr [17]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return
	}
	size := int64(binary.BigEndian.Uint64(hdr[1:]))
	rate := int64(binary.BigEndian.Uint64(hdr[9:]))
	switch hdr[0] {
	case opDownload:
		if send(c, size, rate) != nil {
			return
		}
	case opUpload:
		if _, err := io.CopyN(io.Discard, c, size); err != nil {
			return
		}
		_, _ = c.Write([]byte{1})
	}
}

// send writes size bytes to w at rate bit/s (0: unpaced), in 16 KiB writes when paced.
func send(w io.Writer, size, rate int64) error {
	start, sent := time.Now(), int64(0)
	for sent < size {
		n := min(size-sent, int64(len(chunk)))
		if rate > 0 {
			n = min(n, 16<<10)
			if d := time.Duration(float64(sent*8) / float64(rate) * float64(time.Second)); d > time.Since(start) {
				time.Sleep(d - time.Since(start))
			}
		}
		if _, err := w.Write(chunk[:n]); err != nil {
			return err
		}
		sent += n
	}
	return nil
}

// transfer runs one bulk transfer of size bytes at rate bit/s (0: unpaced) over conn (the device's or the
// client's connection to the origin).
func transfer(conn net.Conn, op byte, size, rate int64) error {
	var hdr [17]byte
	hdr[0] = op
	binary.BigEndian.PutUint64(hdr[1:], uint64(size))
	binary.BigEndian.PutUint64(hdr[9:], uint64(rate))
	if _, err := conn.Write(hdr[:]); err != nil {
		return err
	}
	switch op {
	case opDownload:
		n, err := io.Copy(io.Discard, conn)
		if err == nil && n != size {
			err = fmt.Errorf("download: %d of %d bytes", n, size)
		}
		return err
	default:
		if err := send(conn, size, rate); err != nil {
			return err
		}
		var ack [1]byte
		_, err := io.ReadFull(conn, ack[:])
		return err
	}
}

// relay is an in-process Rome relay on loopback UDP and TCP, and a link to it.
type relay struct {
	link rome.Link
}

// startRelay serves a Rome relay under side=relay (stopped with the test).
func startRelay(t testing.TB) *relay {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"relay.test"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	serverTLS := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}}}

	r := &relay{link: rome.Link{Name: "romecpu", Hosts: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, SNI: "relay.test",
		Carriers: rome.CarrierQUIC | rome.CarrierTCP}}
	sum := sha256.Sum256(der)
	r.link.Pin = sum[:]
	_, _ = rand.Read(r.link.KeyID[:])
	_, _ = rand.Read(r.link.Seed[:])
	users := filepath.Join(t.TempDir(), "rome-users")
	line := base64.RawURLEncoding.EncodeToString(r.link.KeyID[:]) + " " +
		base64.RawURLEncoding.EncodeToString(r.link.PrivateKey().Public().(ed25519.PublicKey)) + " # romecpu\n"
	if err := os.WriteFile(users, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	server, err := cuventransport.NewRomeServer(cuventransport.RomeOptions{UsersFile: users, AllowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	// One port number for UDP and TCP.
	var udp *net.UDPConn
	var tcp net.Listener
	for range 20 {
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		if l, err := net.Listen("tcp4", u.LocalAddr().String()); err == nil {
			udp, tcp = u, l
			break
		}
		u.Close()
	}
	if udp == nil {
		t.Fatal("no free port pair")
	}
	r.link.Port = uint16(udp.LocalAddr().(*net.UDPAddr).Port)
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	labelled(ctx, "relay", func(ctx context.Context) {
		cfg := cuventransport.RelayConfig{Upstream: netip.MustParseAddrPort(upstream.LocalAddr().String())}
		done <- cuventransport.ServeHTTPSRelay(ctx, udp, tcp, serverTLS, serverTLS, cfg,
			cuventransport.HTTPS3Options{Rome: server})
	})
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("relay did not stop")
		}
		upstream.Close()
	})
	return r
}
