// Command cuven-rome-labclient is a minimal Cuven Rome client for tests and the field lab (DESIGN18, DESIGN20): a
// SOCKS5 proxy (CONNECT) and UDP forwarders in front of one Rome session (ROME-v1), on carrier Q (HTTP/3), carrier T
// (HTTP/2 over TLS over TCP) or Q with T as the fallback, with key and ticket logins, 0-RTT, turbo, padding, and
// session resumption with resumable TCP flows. It is a lab tool, not the product client: it asks for no consent,
// keeps its state in a plain file and logs events for the lab.
//
// SIGUSR1 drops the current connection without a close, as a network change does; the client then attaches again
// and resumes the session.
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/yujielab/cuven-vpn/core/chrometls/persona"
	"github.com/yujielab/cuven-vpn/core/rome"
)

type udpList []string

func (u *udpList) String() string     { return strings.Join(*u, ",") }
func (u *udpList) Set(v string) error { *u = append(*u, v); return nil }

func main() {
	linkFile := flag.String("link", "", "file holding the ROME1 link")
	server := flag.String("server", "", "server host:port (default: the link's first address and its port)")
	socks := flag.String("socks", "127.0.0.1:1080", "SOCKS5 listen address (CONNECT only)")
	carrier := flag.String("carrier", "q", "q (HTTP/3), t (HTTP/2 over TCP) or auto (Q, then T after -fallback-after)")
	fallback := flag.Duration("fallback-after", time.Second, "with -carrier auto, start carrier T this long after Q")
	early := flag.Bool("0rtt", false, "log in with a stored ticket in QUIC 0-RTT data")
	resume := flag.Bool("resume", true, "resumable flows, and resume the session after a lost connection")
	ping := flag.Duration("ping", time.Second, "while a flow is active, send a ROME_PING this often (idle: a padding keepalive every random 10 to 20 s)")
	dead := flag.Duration("dead-after", 3*time.Second, "declare the connection lost after this long without a PONG (more than -ping)")
	cc := flag.String("cc", "bbrq", "the client's own QUIC sender, for uploads: bbrq (BBRv1 with QUICHE's PROBE_RTT at 0.75 of the BDP, as Rome's server sends by default), bbr (the fork's BBRv1) or newreno")
	turboUp := flag.Int("turbo-up-mbps", 0, "send uploads with the turbo controller (ROME-v1 §9.2, 极速模式) at this rate in Mbit/s, on carrier Q; 0: the -cc sender")
	turbo := flag.Int("turbo-mbps", 0, "ask for turbo (极速模式) at this rate in Mbit/s; 0: default mode")
	padding := flag.Uint64("padding", 0, "padding level to ask for: 0, 1 or 2")
	statePath := flag.String("state", "", "file for tickets and remembered SETTINGS between runs (default: memory only)")
	eventsPath := flag.String("events", "", "file for the event log (JSON lines)")
	window := flag.Int("stream-window-kb", 6144, "carrier Q's largest stream receive window, KiB (64 to 32768): at most three quarters of the server's RESUME_BUFFER keeps every flow resumable however slowly it is read (ROME-v1 §6.5); carrier T keeps HTTP/2's 4 MiB")
	personaFile := flag.String("persona", "", "carrier Q's first flight from this browser persona (JSON, as cuven-fpc compiles it, e.g. core/chrometls/persona/testdata/chromium-158-loopback.json): hello, transport parameters and Initial layout (ROME-v1 §4.4); not with -0rtt")
	pipeline := flag.Bool("pipeline", true, "at start, listen at once and send flow requests right behind the session request, before its answer (ROME-v1 §5.4); false: listen only once the session is answered")
	var udp udpList
	flag.Var(&udp, "udp", "UDP forwarder LOCAL=REMOTE, both host:port (repeatable)")
	flag.Parse()
	if *cc != "newreno" && *cc != "bbr" && *cc != "bbrq" || *ping <= 0 || *dead <= *ping || *window < 64 || *window > 32768 || *turboUp < 0 {
		log.Fatal("-cc must be bbrq, bbr or newreno, -dead-after longer than -ping, -stream-window-kb 64 to 32768 and -turbo-up-mbps at least 0")
	}
	var p *persona.Spec
	if *personaFile != "" {
		if *early {
			log.Fatal("-persona never offers 0-RTT: leave out -0rtt")
		}
		data, err := os.ReadFile(*personaFile)
		if err != nil {
			log.Fatal(err)
		}
		if p, err = persona.Parse(data); err != nil {
			log.Fatalf("-persona: %v", err)
		}
	}
	if err := run(*linkFile, *server, *socks, *carrier, *fallback, *early, *resume, *ping, *dead, *cc, *turbo,
		*padding, *statePath, *eventsPath, udp, *pipeline, *window<<10, p, uint64(*turboUp)*125_000); err != nil {
		log.Fatal(err)
	}
}

func run(linkFile, server, socks, carrier string, fallback time.Duration, early, resume bool, ping, dead time.Duration,
	cc string, turbo int, padding uint64, statePath, eventsPath string, udp []string, pipeline bool, window int,
	p *persona.Spec, turboUp uint64) error {
	text, err := os.ReadFile(linkFile)
	if err != nil {
		return err
	}
	link, err := rome.ParseLink(strings.TrimSpace(string(text)))
	if err != nil {
		return err
	}
	if server == "" {
		server = netip.AddrPortFrom(link.Hosts[0], link.Port).String()
	}
	switch carrier {
	case "q", "t", "auto":
	default:
		return errors.New("-carrier must be q, t or auto")
	}
	if padding > 2 || turbo < 0 {
		return errors.New("-padding must be 0, 1 or 2 and -turbo-mbps at least 0")
	}
	opts := options{addr: server, carrier: carrier, fallbackAfter: fallback, early: early, resume: resume,
		pingEvery: ping, deadAfter: dead, bbr: cc != "newreno", sender: cc, turboUp: turboUp, streamWindow: window,
		persona: p, turboRate: uint64(turbo) * 125_000, padding: padding, statePath: statePath}
	c := newClient(opts, &link, loadState(statePath), openEvents(eventsPath))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Without -pipeline: attach before listening, as Hysteria 2's client connects before it serves (ready means
	// connected). With it: listen first; a flow waits for the session request to be on its way, not for its answer.
	accepted := make(chan error, 1)
	serve := func() error {
		ln, err := net.Listen("tcp", socks)
		if err != nil {
			return err
		}
		go func() {
			<-ctx.Done()
			ln.Close()
		}()
		go func() {
			for {
				lc, err := ln.Accept()
				if err != nil {
					accepted <- err
					return
				}
				go c.serveSOCKS(lc)
			}
		}()
		return nil
	}
	var provisional func(*attachment)
	if pipeline {
		if err := serve(); err != nil {
			return err
		}
		provisional = c.install
	}
	var first *attachment
	for {
		first, err = c.attach(ctx, true, provisional)
		if err == nil {
			break
		}
		if pipeline {
			// The session was refused or the connection failed: flows that went ahead of the answer end here.
			c.mu.Lock()
			a := c.att
			c.att = nil
			c.mu.Unlock()
			if a != nil {
				a.kill()
			}
			c.abortFlows("session not established")
		}
		c.ev.log("attach_failed", map[string]any{"err": errString(err)})
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	go c.run(ctx, first)
	usr1 := make(chan os.Signal, 1)
	signal.Notify(usr1, syscall.SIGUSR1)
	go func() {
		for range usr1 {
			c.mu.Lock()
			a := c.att
			c.mu.Unlock()
			if a != nil {
				c.ev.log("network_change", nil)
				a.kill()
			}
		}
	}()
	for _, spec := range udp {
		if err := c.startUDP(spec); err != nil {
			return err
		}
	}
	if !pipeline {
		if err := serve(); err != nil {
			return err
		}
	}
	err = <-accepted
	c.close()
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// serveSOCKS serves one SOCKS5 CONNECT without authentication. It answers success at once, so the application's
// first bytes travel with the flow request (optimistic data, ROME-v1 §6.2); a refused flow closes the connection.
func (c *client) serveSOCKS(lc net.Conn) {
	_ = lc.SetDeadline(time.Now().Add(10 * time.Second))
	target, err := socksHandshake(lc)
	if err != nil {
		lc.Close()
		return
	}
	_ = lc.SetDeadline(time.Time{})
	if _, err := lc.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		lc.Close()
		return
	}
	if err := c.openFlow(lc, target); err != nil {
		c.ev.log("flow_open_failed", map[string]any{"err": errString(err)})
		lc.Close()
	}
}

func socksHandshake(rw io.ReadWriter) (string, error) {
	var h [2]byte
	if _, err := io.ReadFull(rw, h[:]); err != nil || h[0] != 5 {
		return "", errors.New("socks: version")
	}
	methods := make([]byte, h[1])
	if _, err := io.ReadFull(rw, methods); err != nil {
		return "", err
	}
	if _, err := rw.Write([]byte{5, 0}); err != nil {
		return "", err
	}
	var r [4]byte
	if _, err := io.ReadFull(rw, r[:]); err != nil || r[0] != 5 || r[1] != 1 {
		return "", errors.New("socks: only CONNECT")
	}
	var host string
	switch r[3] {
	case 1, 4:
		b := make([]byte, map[byte]int{1: 4, 4: 16}[r[3]])
		if _, err := io.ReadFull(rw, b); err != nil {
			return "", err
		}
		addr, _ := netip.AddrFromSlice(b)
		host = addr.Unmap().String()
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(rw, n[:]); err != nil {
			return "", err
		}
		b := make([]byte, n[0])
		if _, err := io.ReadFull(rw, b); err != nil {
			return "", err
		}
		host = string(b)
	default:
		return "", errors.New("socks: address type")
	}
	var p [2]byte
	if _, err := io.ReadFull(rw, p[:]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(p[:])))), nil
}

// udpForward relays the datagrams of one local peer to REMOTE through a UDP flow (ROME-v1 §7).
type udpForward struct {
	c      *client
	id     uint64
	remote string
	local  *net.UDPConn

	mu     sync.Mutex
	peer   *net.UDPAddr
	opened uint64       // the attachment generation the flow was opened on
	last   atomic.Int64 // when a datagram last went either way (unix nanoseconds)
}

func (c *client) startUDP(spec string) error {
	localAddr, remote, ok := strings.Cut(spec, "=")
	if !ok {
		return fmt.Errorf("-udp %q: want LOCAL=REMOTE", spec)
	}
	la, err := net.ResolveUDPAddr("udp", localAddr)
	if err != nil {
		return err
	}
	lc, err := net.ListenUDP("udp", la)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.nextFlow++
	u := &udpForward{c: c, id: c.nextFlow, remote: remote, local: lc}
	c.udp[u.id] = u
	c.mu.Unlock()
	go u.serve()
	return nil
}

func (u *udpForward) serve() {
	buf := make([]byte, 65535)
	for {
		n, peer, err := u.local.ReadFromUDP(buf)
		if err != nil {
			return
		}
		u.last.Store(time.Now().UnixNano())
		a, gen, err := u.c.current(0)
		if err != nil {
			return
		}
		u.mu.Lock()
		u.peer = peer
		open := u.opened != gen
		u.opened = gen
		u.mu.Unlock()
		if open {
			if err := a.send(rome.AppendUDPOpen(nil, rome.UDPOpen{FlowID: u.id, Authority: u.remote})); err != nil {
				continue
			}
		}
		payload := rome.AppendDatagramPayload(nil, u.id, buf[:n])
		if a.ctrl.q != nil {
			if err := a.ctrl.q.SendDatagram(payload); err == nil {
				continue
			}
		}
		_ = a.send(rome.AppendCapsule(nil, rome.CapsuleDatagram, payload))
	}
}

func (c *client) udpDown(id uint64, payload []byte) {
	c.mu.Lock()
	u := c.udp[id]
	c.mu.Unlock()
	if u == nil {
		return
	}
	u.last.Store(time.Now().UnixNano())
	u.mu.Lock()
	peer := u.peer
	u.mu.Unlock()
	if peer != nil {
		_, _ = u.local.WriteToUDP(payload, peer)
	}
}
