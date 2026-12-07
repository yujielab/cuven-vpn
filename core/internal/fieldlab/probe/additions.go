//go:build fieldlab && advlab

package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"time"

	"github.com/quic-go/quic-go"

	advprobe "github.com/yujielab/cuven-vpn/core/internal/advlab/probe"
)

// DESIGN19 PROBE-6's probe-suite additions. Each is an advlab Probe (a deterministic transcript), so a cell runs
// them against a relay and against the server it means to look like, and advprobe.Diff lists where they differ.
// Durations are bucketed, so a transcript stays the same from run to run on the same server.

// FlightReplay replays a captured client first flight (a device's ClientHello and whatever followed it in the same
// flight, or a QUIC datagram) on a new connection: TCP when network is "tcp", one datagram when "udp". The
// transcript is the answer, as advlab's probes record one.
func FlightReplay(name, network string, flight []byte) advprobe.Probe {
	return advprobe.Probe{Name: name, Run: func(ctx context.Context, t advprobe.Target) advprobe.Transcript {
		addr := t.TCP
		if network == "udp" {
			addr = t.UDP
		}
		return replayTo(ctx, network, addr, flight)
	}}
}

// SecondAddressReplay replays flight to other, a second address of the same server (Origin Twin's twin address,
// another of a relay's addresses): the transcript records the answer there, so a cell can check that a hello that
// already reached the relay on one address is answered on the other as one without a token.
func SecondAddressReplay(name, network, other string, flight []byte) advprobe.Probe {
	return advprobe.Probe{Name: name, Run: func(ctx context.Context, _ advprobe.Target) advprobe.Transcript {
		return replayTo(ctx, network, other, flight)
	}}
}

func replayTo(ctx context.Context, network, addr string, flight []byte) advprobe.Transcript {
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return advprobe.Transcript{"connect": endOf(err)}
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write(flight); err != nil {
		return advprobe.Transcript{"write": endOf(err)}
	}
	buf := make([]byte, 4096)
	n, err := io.ReadAtLeast(c, buf, 1)
	return advprobe.Transcript{"answer": answerClass(buf[:n], err)}
}

// answerClass is a stable description of a server's first answer.
func answerClass(b []byte, err error) string {
	switch {
	case len(b) >= 7 && b[0] == 0x15 && b[1] == 3:
		return fmt.Sprintf("tls-alert %d %d", b[5], b[6])
	case len(b) >= 6 && b[0] == 0x16 && b[1] == 3:
		return fmt.Sprintf("tls-handshake type %d", b[5])
	case len(b) >= 5 && string(b[:5]) == "HTTP/":
		return "http"
	case len(b) > 0 && b[0]&0x80 != 0:
		return quicLong(b)
	case len(b) > 0:
		return "bytes"
	}
	if err == nil {
		return "open"
	}
	return endOf(err)
}

// quicLong names a QUIC long-header packet: version negotiation, or its type.
func quicLong(b []byte) string {
	if len(b) >= 5 && b[1]|b[2]|b[3]|b[4] == 0 {
		return "quic-version-negotiation"
	}
	return [...]string{"quic-initial", "quic-0rtt", "quic-handshake", "quic-retry"}[(b[0]>>4)&3]
}

// SlowDrip sends a ClientHello for t's name one byte every every, for at most dripFor, then the rest at once. The
// transcript says whether the server closed while the hello was still dripping (and after about how long, in
// buckets) or answered the completed hello: servers with a total handshake deadline and servers with only an idle
// timeout differ here.
func SlowDrip(every, dripFor time.Duration) advprobe.Probe {
	return advprobe.Probe{Name: "tcp.slow-drip-hello", Run: func(ctx context.Context, t advprobe.Target) advprobe.Transcript {
		hello, err := tlsHello(t.ServerName)
		if err != nil {
			return advprobe.Transcript{"hello": err.Error()}
		}
		c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", t.TCP)
		if err != nil {
			return advprobe.Transcript{"connect": endOf(err)}
		}
		defer c.Close()
		closed := make(chan error, 1)
		answer := make(chan []byte, 1)
		go func() {
			buf := make([]byte, 4096)
			n, err := c.Read(buf)
			answer <- buf[:n]
			closed <- err
		}()
		start := time.Now()
		sent := 0
		for sent < len(hello) && time.Since(start) < dripFor {
			if _, err := c.Write(hello[sent : sent+1]); err != nil {
				return advprobe.Transcript{"during-drip": "write " + endOf(err), "after": bucket(time.Since(start))}
			}
			sent++
			select {
			case b := <-answer:
				err := <-closed
				return advprobe.Transcript{"during-drip": answerClass(b, err), "after": bucket(time.Since(start))}
			case <-time.After(every):
			case <-ctx.Done():
				return advprobe.Transcript{"during-drip": "cancelled"}
			}
		}
		_, _ = c.Write(hello[sent:])
		select {
		case b := <-answer:
			return advprobe.Transcript{"during-drip": "none", "completed": answerClass(b, <-closed)}
		case <-time.After(5 * time.Second):
			return advprobe.Transcript{"during-drip": "none", "completed": "timeout"}
		}
	}}
}

// HoldDuration opens a TCP connection, sends nothing, and records how long the server keeps it open, in buckets, up
// to limit (beyond: "open"). Its answer is a duration, so it is not in advlab's default suite; buckets keep it a
// transcript.
func HoldDuration(limit time.Duration) advprobe.Probe {
	return advprobe.Probe{Name: "tcp.hold-duration", Run: func(ctx context.Context, t advprobe.Target) advprobe.Transcript {
		c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", t.TCP)
		if err != nil {
			return advprobe.Transcript{"connect": endOf(err)}
		}
		defer c.Close()
		start := time.Now()
		_ = c.SetReadDeadline(start.Add(limit))
		n, err := c.Read(make([]byte, 1))
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return advprobe.Transcript{"held": "open at " + bucket(limit)}
		}
		return advprobe.Transcript{"held": bucket(time.Since(start)), "end": answerClass(make([]byte, n), err)}
	}}
}

// bucket rounds a duration to a coarse class, so timing noise does not change a transcript.
func bucket(d time.Duration) string {
	for _, b := range []time.Duration{time.Second, 5 * time.Second, 15 * time.Second, 30 * time.Second,
		time.Minute, 2 * time.Minute, 5 * time.Minute} {
		if d <= b {
			return "≤" + b.String()
		}
	}
	return ">5m0s"
}

// QUICRetry sends a fresh client Initial for t's name and records the first packet's kind: a server that answers
// with Retry (address validation under load) differs from one that answers with its Initial.
func QUICRetry() advprobe.Probe {
	return advprobe.Probe{Name: "quic.retry", Run: func(ctx context.Context, t advprobe.Target) advprobe.Transcript {
		initial, err := quicInitialFor(ctx, t.ServerName)
		if err != nil {
			return advprobe.Transcript{"initial": err.Error()}
		}
		return replayTo(ctx, "udp", t.UDP, initial)
	}}
}

// StatelessReset sends a 1200-byte short-header packet for a connection the server never had, and records whether a
// stateless reset (RFC 9000 §10.3: a short-header packet of at least 21 bytes) comes back or nothing.
func StatelessReset() advprobe.Probe {
	return advprobe.Probe{Name: "quic.stateless-reset", Run: func(ctx context.Context, t advprobe.Target) advprobe.Transcript {
		c, err := (&net.Dialer{}).DialContext(ctx, "udp", t.UDP)
		if err != nil {
			return advprobe.Transcript{"connect": endOf(err)}
		}
		defer c.Close()
		packet := make([]byte, 1200)
		r := rand.New(rand.NewPCG(1, 2))
		for i := range packet {
			packet[i] = byte(r.Uint32())
		}
		packet[0] = 0x40 | packet[0]&0x3f
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(packet); err != nil {
			return advprobe.Transcript{"write": endOf(err)}
		}
		buf := make([]byte, 2048)
		n, err := c.Read(buf)
		switch {
		case err != nil:
			return advprobe.Transcript{"answer": endOf(err)}
		case n >= 21 && buf[0]&0xc0 == 0x40:
			return advprobe.Transcript{"answer": "stateless-reset"}
		}
		return advprobe.Transcript{"answer": answerClass(buf[:n], nil)}
	}}
}

// Additions returns the probes above that need no captured flight, with the lab's default timings (the slow drip
// and the hold take up to dripFor and holdLimit).
func Additions(dripFor, holdLimit time.Duration) []advprobe.Probe {
	return []advprobe.Probe{SlowDrip(time.Second, dripFor), HoldDuration(holdLimit), QUICRetry(), StatelessReset()}
}

// tlsHello returns a crypto/tls ClientHello record for name.
func tlsHello(name string) ([]byte, error) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go tls.Client(client, &tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}}).Handshake()
	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	header := make([]byte, 5)
	if _, err := io.ReadFull(server, header); err != nil {
		return nil, err
	}
	body := make([]byte, int(header[3])<<8|int(header[4]))
	if _, err := io.ReadFull(server, body); err != nil {
		return nil, err
	}
	return append(header, body...), nil
}

// quicInitialFor returns the first datagram quic-go sends to open a connection to name (caught on a local socket).
func quicInitialFor(ctx context.Context, name string) ([]byte, error) {
	sink, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer sink.Close()
	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	go quic.DialAddr(dialCtx, sink.LocalAddr().String(), &tls.Config{ServerName: name, InsecureSkipVerify: true,
		NextProtos: []string{"h3"}}, nil)
	_ = sink.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := sink.ReadFrom(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}
