//go:build advlab

package probe

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
)

// udpExchange sends datagrams from one socket and names what comes back within d.
func udpExchange(t Target, d time.Duration, datagrams ...[]byte) (answers [][]byte, err error) {
	c, err := net.Dial("udp", t.UDP)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	for _, b := range datagrams {
		if _, err := c.Write(b); err != nil {
			return nil, err
		}
	}
	_ = c.SetReadDeadline(time.Now().Add(d))
	buf := make([]byte, 2048)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return answers, nil
		}
		answers = append(answers, append([]byte(nil), buf[:n]...))
		if len(answers) >= 8 {
			return answers, nil
		}
	}
}

// longHeader builds a long-header packet of the given version and first byte, padded to size.
func longHeader(first byte, version uint32, dcid, scid []byte, size int, seed uint64) []byte {
	b := []byte{first}
	b = binary.BigEndian.AppendUint32(b, version)
	b = append(b, byte(len(dcid)))
	b = append(b, dcid...)
	b = append(b, byte(len(scid)))
	b = append(b, scid...)
	rng := rand.New(rand.NewPCG(seed, 2))
	for len(b) < size {
		b = append(b, byte(rng.Uint32()))
	}
	return b
}

// quicVersionNegotiation sends an Initial-shaped packet with a reserved version (quicping): a QUIC server answers
// with Version Negotiation listing its versions.
func quicVersionNegotiation(ctx context.Context, t Target) Transcript {
	dcid, scid := []byte{1, 2, 3, 4, 5, 6, 7, 8}, []byte{9, 10, 11, 12}
	answers, err := udpExchange(t, t.timeout(), longHeader(0xc0, 0x1a2a3a4a, dcid, scid, 1200, 1))
	if err != nil {
		return Transcript{"send": ending(err)}
	}
	tr := Transcript{"answers": fmt.Sprint(len(answers))}
	if len(answers) == 0 {
		return tr
	}
	a := answers[0]
	if len(a) < 7 || a[0]&0x80 == 0 || binary.BigEndian.Uint32(a[1:5]) != 0 {
		tr["first"] = fmt.Sprintf("not version negotiation (%d bytes)", len(a))
		return tr
	}
	r := a[5:]
	echo := func() []byte {
		if len(r) < 1 || int(r[0]) >= len(r) {
			return nil
		}
		v := r[1 : 1+int(r[0])]
		r = r[1+int(r[0]):]
		return v
	}
	d, s := echo(), echo()
	tr["echoes-cids"] = fmt.Sprint(slices.Equal(d, scid) && slices.Equal(s, dcid))
	var versions []string
	for ; len(r) >= 4; r = r[4:] {
		v := binary.BigEndian.Uint32(r)
		if v&0x0f0f0f0f == 0x0a0a0a0a {
			versions = append(versions, "grease")
			continue
		}
		versions = append(versions, fmt.Sprintf("%#08x", v))
	}
	// quic-go places its GREASE version at random: the set is deterministic, the order is not.
	slices.Sort(versions)
	tr["versions"] = strings.Join(versions, " ")
	return tr
}

func quicGarbage(ctx context.Context, t Target) Transcript {
	rng := rand.New(rand.NewPCG(3, 3))
	b := make([]byte, 1200)
	for i := range b {
		b[i] = byte(rng.Uint32())
	}
	b[0] = 0x40 | b[0]&0x3f // short header: no version to negotiate
	answers, err := udpExchange(t, t.timeout(), b)
	if err != nil {
		return Transcript{"send": ending(err)}
	}
	return describeAnswers(answers)
}

// quicShortHeader sends a short-header packet for an unknown connection: a server may answer with a stateless reset.
func quicShortHeader(ctx context.Context, t Target) Transcript {
	b := make([]byte, 60)
	rng := rand.New(rand.NewPCG(4, 4))
	for i := range b {
		b[i] = byte(rng.Uint32())
	}
	b[0] = 0x40 | b[0]&0x3f
	answers, err := udpExchange(t, t.timeout(), b)
	if err != nil {
		return Transcript{"send": ending(err)}
	}
	return describeAnswers(answers)
}

// describeAnswers writes down datagram answers by kind and size class.
func describeAnswers(answers [][]byte) Transcript {
	tr := Transcript{"answers": fmt.Sprint(len(answers))}
	var kinds []string
	for _, a := range answers {
		switch {
		case len(a) == 0:
			kinds = append(kinds, "empty")
		case a[0]&0x80 != 0 && len(a) >= 5 && binary.BigEndian.Uint32(a[1:5]) == 0:
			kinds = append(kinds, "version-negotiation")
		case a[0]&0x80 != 0:
			kinds = append(kinds, fmt.Sprintf("long-type-%d", a[0]>>4&3))
		default:
			kinds = append(kinds, "short")
		}
	}
	tr["kinds"] = strings.Join(kinds, " ")
	return tr
}

// recordInitial returns the first datagram quic-go's client sends to a listener that never answers.
func recordInitial(t Target) ([]byte, error) {
	l, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go quic.DialAddr(ctx, l.LocalAddr().String(), &tls.Config{ServerName: t.ServerName, NextProtos: []string{"h3"}, InsecureSkipVerify: true}, nil)
	_ = l.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := l.ReadFromUDP(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// quicReplayedInitial sends a recorded client Initial twice from two sockets: a server answers each as a new
// connection attempt (or, with replay protection, refuses the second).
func quicReplayedInitial(ctx context.Context, t Target) Transcript {
	initial, err := recordInitial(t)
	if err != nil {
		return Transcript{"record": ending(err)}
	}
	tr := Transcript{}
	for _, name := range []string{"first", "second"} {
		answers, err := udpExchange(t, t.timeout(), initial)
		if err != nil {
			tr[name] = ending(err)
			continue
		}
		d := describeAnswers(answers)
		tr[name] = d["kinds"]
	}
	return tr
}

func quicDial(t Target, cfg *tls.Config) Transcript {
	ctx, cancel := context.WithTimeout(context.Background(), dialBudget)
	defer cancel()
	c, err := quic.DialAddr(ctx, t.UDP, cfg, &quic.Config{HandshakeIdleTimeout: dialBudget})
	if err != nil {
		var te *quic.TransportError
		if errors.As(err, &te) {
			return Transcript{"handshake": fmt.Sprintf("transport error %#x remote %v", uint64(te.ErrorCode), te.Remote)}
		}
		return Transcript{"handshake": ending(err)}
	}
	defer c.CloseWithError(0, "")
	tr := tlsState(c.ConnectionState().TLS)
	tr["datagrams"] = fmt.Sprint(c.ConnectionState().SupportsDatagrams.Remote)
	return tr
}

func quicALPN(alpn string) func(context.Context, Target) Transcript {
	return func(ctx context.Context, t Target) Transcript {
		var protos []string
		if alpn != "" {
			protos = []string{alpn}
		}
		return quicDial(t, &tls.Config{ServerName: t.ServerName, NextProtos: protos, InsecureSkipVerify: true})
	}
}

func quicWrongSNI(ctx context.Context, t Target) Transcript {
	return quicDial(t, &tls.Config{ServerName: "other.test", NextProtos: []string{"h3"}, InsecureSkipVerify: true})
}
