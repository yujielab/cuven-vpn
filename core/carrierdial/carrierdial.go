// Package carrierdial is DESIGN15 I13's facade for chain mode (WP-CHAIN, 实验性): relay A reaches relay B as a
// Cuven client does, over one pinned, authenticated TCP carrier (TLS 1.3 with the Chrome hello, HTTP/2, the
// relay key's stream path and bearer, v3 envelopes in DATAGRAM capsules), one per client session. A then holds
// no WireGuard key: WireGuard runs end to end between the device and B. Built only from the exported carrier
// pieces (chrometls, cuventransport); nothing of the client's own carrier code moves.
package carrierdial

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"

	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"

	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// Target is relay B as relay A sees it.
type Target struct {
	Addr       netip.AddrPort
	ServerName string         // "" when only Pin authenticates
	RootCAs    *x509.CertPool // nil: the system pool (ignored with Pin)
	Pin        []byte         // SHA-256 of B's leaf DER
	RelayKey   []byte         // a relay key B accepts, A's own
}

// Conn is one carrier to B: Write sends one WireGuard frame, Read returns the next one. It is safe for one
// reader and concurrent writers.
type Conn struct {
	tls     *utls.UConn
	client  *http2.ClientConn
	body    *io.PipeWriter
	resp    *http.Response
	codec   *cuventransport.Codec
	parser  *http3.CapsuleParser
	scratch [cuventransport.MaxDatagramSize]byte
	open    [cuventransport.MaxDatagramSize]byte
	writeMu sync.Mutex
	close   sync.Once
	stop    func() bool
}

var errRejected = errors.New("carrierdial: the next relay rejected the carrier")

// Dial opens a carrier to t. A pin mismatch, a TLS failure or a refusal fails it: chain mode fails closed.
func Dial(ctx context.Context, t Target) (*Conn, error) {
	if !t.Addr.IsValid() || (len(t.Pin) == 0 && t.ServerName == "") {
		return nil, errors.New("carrierdial: the next relay needs an address and a pin or a server name")
	}
	var dialer net.Dialer
	raw, err := dialer.DialContext(ctx, "tcp", t.Addr.String())
	if err != nil {
		return nil, err
	}
	uconn, err := chrometls.Client(ctx, raw, chrometls.Options{ServerName: t.ServerName, RootCAs: t.RootCAs, Pin: t.Pin})
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*Conn, error) {
		_ = uconn.Close()
		return nil, err
	}
	session := chrometls.Session(uconn)
	codec, err := cuventransport.NewHTTPS2Codec(t.RelayKey, session)
	if err != nil {
		return fail(err)
	}
	authorization, err := cuventransport.HTTPS2Authorization(t.RelayKey, session)
	if err != nil {
		return fail(err)
	}
	// Relay to relay: no extension memory limit, so the relay's own window (lead's decision on R2's finding).
	client, err := chrometls.NewHTTP2ClientConnWindow(uconn, cuventransport.HostTCPWindow)
	if err != nil {
		return fail(err)
	}
	host := t.ServerName
	if host == "" {
		host = t.Addr.String()
	}
	reader, writer := io.Pipe()
	req, err := http.NewRequestWithContext(context.WithoutCancel(ctx), http.MethodPost,
		"https://"+host+cuventransport.StreamPathForKey(t.RelayKey), reader)
	if err != nil {
		return fail(err)
	}
	req.ContentLength = -1
	req.Header.Set("Authorization", authorization)
	req.Header.Set(http3.CapsuleProtocolHeader, cuventransport.ConnectUDPCapsuleValue)
	// A session id of its own per carrier, so B tells A's sessions apart (and never takes one over with another).
	var sid [cuventransport.SessionIDSize]byte
	if _, err := rand.Read(sid[:]); err != nil {
		return fail(err)
	}
	req.Header.Set(cuventransport.ClientHeader, cuventransport.ClientFeatures{SessionID: sid}.Header())
	type result struct {
		resp *http.Response
		err  error
	}
	done := make(chan result, 1)
	go func() {
		resp, err := client.RoundTrip(req)
		done <- result{resp, err}
	}()
	var r result
	select {
	case r = <-done:
	case <-ctx.Done():
		writer.Close()
		_ = client.Close()
		return fail(ctx.Err())
	}
	if r.err != nil || r.resp.StatusCode != http.StatusOK {
		if r.err == nil {
			r.resp.Body.Close()
		}
		writer.Close()
		_ = client.Close()
		return fail(errRejected)
	}
	c := &Conn{
		tls: uconn, client: client, body: writer, resp: r.resp, codec: codec,
		parser: http3.NewCapsuleParser(bufio.NewReaderSize(r.resp.Body, 64<<10)),
	}
	// The session's context ends the carrier, so a stalled next relay never wedges A's session goroutine.
	// The callback may run before AfterFunc returns, so it must not read c.stop.
	c.stop = context.AfterFunc(ctx, c.shut)
	return c, nil
}

// Write sends one WireGuard frame.
func (c *Conn) Write(frame []byte) (int, error) {
	envelope, err := c.codec.Seal(cuventransport.ClientToServer, cuventransport.Data, frame)
	if err != nil {
		return 0, err
	}
	capsule := quicvarint.Append(make([]byte, 0, len(envelope)+8), 0) // DATAGRAM
	capsule = quicvarint.Append(capsule, uint64(1+len(envelope)))
	capsule = append(capsule, 0) // Context ID.
	capsule = append(capsule, envelope...)
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if _, err := c.body.Write(capsule); err != nil {
		return 0, err
	}
	return len(frame), nil
}

// Read returns the next WireGuard frame from B, skipping probe answers and cover.
func (c *Conn) Read(b []byte) (int, error) {
	for {
		envelope, err := cuventransport.ReadConnectUDPCapsule(c.parser, c.scratch[:])
		if err != nil {
			return 0, err
		}
		kind, payload, err := c.codec.OpenTo(cuventransport.ServerToClient, c.open[:0], envelope)
		if err != nil || kind != cuventransport.Data {
			continue
		}
		if len(payload) > len(b) {
			continue
		}
		return copy(b, payload), nil
	}
}

// Close ends the carrier.
func (c *Conn) Close() error {
	if c.stop != nil {
		c.stop()
	}
	c.shut()
	return nil
}

// shut closes the carrier once.
func (c *Conn) shut() {
	c.close.Do(func() {
		c.body.Close()
		c.resp.Body.Close()
		_ = c.client.Close()
		_ = c.tls.Close()
	})
}
