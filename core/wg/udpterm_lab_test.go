//go:build advlab

package wg

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
	"github.com/yujielab/cuven-vpn/core/internal/cc/solcc"
	"github.com/yujielab/cuven-vpn/core/tunnel/tunneltest"
)

// UDP-TERM's evaluation in process (session C; docs/research/SOLOMON-UDPTERM-EVAL.md): TestH3LossLab's and
// TestRTLossLab's cells with the device's UDP terminated at the relay. A Solomon client and relay (HTTPS/3, 标准,
// trm and utm granted, ufec with CUVEN_R18_UDPFEC=1) over advlab/emulate links (20 Mbit/s, 80 ms, random loss each
// way); the origin and the echo listen on this host's address behind the relay's egress, the app on the device's
// netstack (tunneltest.Device), so every inner datagram crosses the relay as a UDP-TERM datagram.
//
//	CUVEN_PERF=1 H3LAB_N=5 H3LAB_CC=bbr1 H3LAB_DOWN=losstol CUVEN_R18_UDPFEC=1 \
//	  go test -tags advlab ./wg -run '^TestUDPTerm(H3|RT)Lab$' -count=1 -timeout 0 -v
//
// H3LAB_LOSS, H3LAB_SECONDS, H3LAB_CC, H3LAB_DOWN, H3LAB_INNER and H3LAB_COVER as TestH3LossLab.

// udpTermLabStart starts the lab path with UDP-TERM on: the client in 标准 with TCP-TERM and UDP-TERM, the relay
// offering trm and utm (and ufec with the switch) and letting this host's address through its egress.
func udpTermLabStart(t *testing.T, ctrl ccController, up, down *emulate.Link, level cover.Level) (*perfEnv, *tunneltest.Device) {
	t.Helper()
	own, ok := hostAddr()
	if !ok {
		t.Skip("this host has no non-loopback IPv4 address for the device's destination")
	}
	p := ccPath(ctrl, up, down, nil)
	p.level = level
	inner := p.configure
	p.configure = func(cfg *Config, rc *cuventransport.RelayConfig) {
		if inner != nil {
			inner(cfg, rc)
		}
		cfg.TCPTermination, cfg.UDPTermination, cfg.Mode = true, true, ModeStandard
		rc.Negotiation.Offer = rc.Negotiation.Offer.With(cuventransport.NegTrm).With(cuventransport.NegUtm)
		if cuventransport.UDPTermFECOn() {
			rc.Negotiation.Offer = rc.Negotiation.Offer.With(cuventransport.NegUfec)
		}
		rc.EgressAllow = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.PrefixFrom(own, 32)}
	}
	saved := cuventransport.UDPTermWrap
	if cuventransport.UDPTermFECOn() {
		cuventransport.UDPTermWrap = cuventransport.UDPTermFECRelayWrap // the relay's -udp-termination-fec
	}
	t.Cleanup(func() { cuventransport.UDPTermWrap = saved })
	env := perfStart(t, p)
	return env, tunneltest.NewDevice(t, env.client, netip.MustParseAddr("10.0.0.2"))
}

// udpTermLabSetup applies H3LAB_DOWN and H3LAB_CC as TestH3LossLab does.
func udpTermLabSetup(t *testing.T) ccController {
	saved := cuventransport.DownlinkSwitch
	cuventransport.DownlinkSwitch = ccDownlinkSwitch
	if os.Getenv("H3LAB_DOWN") == "losstol" {
		cuventransport.DownlinkSwitch = func(conn *quic.Conn, c cuventransport.NegBit) error {
			h3LabRelayConn.Store(conn)
			if c == cuventransport.NegBB1 {
				return conn.SetCongestionControl(solcc.LossTol())
			}
			return ccDownlinkSwitch(conn, c)
		}
	}
	t.Cleanup(func() { cuventransport.DownlinkSwitch = saved })
	ctrl := ccController{name: "newreno"}
	for _, c := range ccControllers() {
		if c.name == os.Getenv("H3LAB_CC") {
			ctrl = c
		}
	}
	return ctrl
}

func udpTermLabLoss() float64 {
	if v, err := strconv.ParseFloat(os.Getenv("H3LAB_LOSS"), 64); err == nil {
		return v
	}
	return 0.10
}

// udpFECLine is the FEC counters of both sides, for a run's log line.
func udpFECLine() string {
	c, r := &cuventransport.UDPTermFECClientCounters, &cuventransport.UDPTermFECRelayCounters
	return fmt.Sprintf("fec client gate %d sent %d split %d repairs %d recovered %d resent %d; relay gate %d sent %d split %d repairs %d recovered %d resent %d",
		c.GateOns.Load(), c.Sent.Load(), c.Split.Load(), c.RepairsSent.Load(), c.Recovered.Load(), c.Retransmits.Load(),
		r.GateOns.Load(), r.Sent.Load(), r.Split.Load(), r.RepairsSent.Load(), r.Recovered.Load(), r.Retransmits.Load())
}

func udpMedian(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := slices.Clone(v)
	sort.Float64s(s)
	return s[len(s)/2]
}

// TestUDPTermH3Lab is TestH3LossLab's in-tunnel h3 cell through UDP-TERM.
func TestUDPTermH3Lab(t *testing.T) {
	perfRequire(t)
	n, loss := envInt("H3LAB_N", 5), udpTermLabLoss()
	if os.Getenv("H3LAB_LOSS") == "0" {
		loss = 0
	}
	measure := time.Duration(envInt("H3LAB_SECONDS", 10)) * time.Second
	level := cover.Balanced
	if os.Getenv("H3LAB_COVER") == "0" {
		level = cover.Off
	}
	ctrl := udpTermLabSetup(t)
	var all []float64
	collapsed := 0
	for i := range n {
		cfg := ccSymmetric(80*time.Millisecond, 20_000_000, loss)
		upLink, downLink := emulate.NewLink(cfg, uint64(2*i+101)), emulate.NewLink(cfg, uint64(2*i+102))
		var mbit float64
		var line string
		t.Run(fmt.Sprintf("run%d", i), func(t *testing.T) {
			env, device := udpTermLabStart(t, ctrl, upLink, downLink, level)
			mbit = udpTermH3Run(t, device, 3*time.Second, measure)
			terminated, fallback := udpTermFlows(env.client)
			line = fmt.Sprintf("flows terminated %d fallback %d; %s", terminated, fallback, udpFECLine())
		})
		all = append(all, mbit)
		if mbit < 1 {
			collapsed++
		}
		t.Logf("run %2d: %6.2f Mbit/s  %s", i, mbit, line)
	}
	t.Logf("SUMMARY udpterm h3 loss %.0f %%, n=%d: median %.2f Mbit/s, range %.2f–%.2f, %d collapsed (< 1)",
		loss*100, n, udpMedian(all), slices.Min(all), slices.Max(all), collapsed)
}

// udpTermH3Run serves an endless HTTP/3 body on this host and downloads it from the device through the tunnel.
func udpTermH3Run(t *testing.T, device *tunneltest.Device, warm, measure time.Duration) float64 {
	t.Helper()
	own, _ := hostAddr()
	udp, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(own, 0)))
	if err != nil {
		t.Fatal(err)
	}
	filler := make([]byte, 32<<10)
	inner := uint16(envInt("H3LAB_INNER", 1252))
	innerConf := &quic.Config{InitialPacketSize: inner, DisablePathMTUDiscovery: true}
	srv := &http3.Server{
		TLSConfig:  http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{h3LabCert(t)}}),
		QUICConfig: innerConf,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			for {
				if _, err := w.Write(filler); err != nil {
					return
				}
			}
		}),
	}
	go func() { _ = srv.Serve(udp) }()
	t.Cleanup(func() { _ = srv.Close(); udp.Close() })
	target := udp.LocalAddr().(*net.UDPAddr).AddrPort()
	pc, err := device.ListenUDP()
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: pc}
	t.Cleanup(func() { _ = tr.Close() })
	h3 := &http3.Transport{
		QUICConfig:      innerConf,
		TLSClientConfig: &tls.Config{ServerName: "origin.lab", InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}}, //nolint:gosec // lab origin
		Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			return tr.DialEarly(ctx, net.UDPAddrFromAddrPort(target), tlsCfg, cfg)
		},
	}
	t.Cleanup(func() { _ = h3.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://origin.lab/bulk", nil)
	reqCtx, reqCancel := context.WithTimeout(ctx, 20*time.Second)
	defer reqCancel()
	rsp, err := h3.RoundTrip(req.WithContext(reqCtx))
	if err != nil {
		t.Logf("h3 request: %v", err)
		return 0
	}
	defer rsp.Body.Close()
	var count atomic.Int64
	go func() {
		buf := make([]byte, 64<<10)
		for {
			k, err := rsp.Body.Read(buf)
			count.Add(int64(k))
			if err != nil {
				if err != io.EOF {
					return
				}
				return
			}
		}
	}()
	time.Sleep(warm)
	from, begin := count.Load(), time.Now()
	time.Sleep(measure)
	return float64(count.Load()-from) * 8 / time.Since(begin).Seconds() / 1e6
}

// TestUDPTermRTLab is TestRTLossLab's real-time cell through UDP-TERM.
func TestUDPTermRTLab(t *testing.T) {
	perfRequire(t)
	n, loss := envInt("H3LAB_N", 5), udpTermLabLoss()
	ctrl := udpTermLabSetup(t)
	var all [6][]float64
	for i := range n {
		cfg := ccSymmetric(80*time.Millisecond, 20_000_000, loss)
		upLink, downLink := emulate.NewLink(cfg, uint64(2*i+301)), emulate.NewLink(cfg, uint64(2*i+302))
		t.Run(fmt.Sprintf("run%d", i), func(t *testing.T) {
			_, device := udpTermLabStart(t, ctrl, upLink, downLink, cover.Balanced)
			r := udpTermRTRun(t, device, 2*time.Second, time.Duration(envInt("H3LAB_SECONDS", 10))*time.Second)
			for k := range all {
				all[k] = append(all[k], r[k])
			}
			t.Logf("run %2d: loss %5.2f %%  jitter %6.1f ms  up p50/p99 %5.1f/%6.1f ms  down p50/p99 %5.1f/%6.1f ms  %s",
				i, r[0], r[1], r[2], r[3], r[4], r[5], udpFECLine())
		})
	}
	t.Logf("SUMMARY udpterm rt loss %.0f %%, n=%d (medians): loss %.2f %%  jitter %.1f ms  up p50/p99 %.1f/%.1f  down p50/p99 %.1f/%.1f",
		loss*100, n, udpMedian(all[0]), udpMedian(all[1]), udpMedian(all[2]), udpMedian(all[3]), udpMedian(all[4]), udpMedian(all[5]))
}

// udpTermRTRun is rtRun with the echo on this host and the sender on the device's netstack.
func udpTermRTRun(t *testing.T, device *tunneltest.Device, warm, measure time.Duration) [6]float64 {
	own, _ := hostAddr()
	echo, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(own, 0)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() { // the echo: stamps its receive time
		buf := make([]byte, 2048)
		for {
			k, from, err := echo.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if k >= 20 {
				binary.BigEndian.PutUint64(buf[12:], uint64(time.Now().UnixNano()))
				_, _ = echo.WriteToUDPAddrPort(buf[:k], from)
			}
		}
	}()
	conn, err := device.DialUDP(echo.LocalAddr().(*net.UDPAddr).AddrPort())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	const rate, size = 250, 1000
	total := int((warm + measure).Seconds() * rate)
	type echoT struct{ up, down, rtt float64 }
	got := make([]*echoT, total)
	var mu sync.Mutex
	go func() {
		buf := make([]byte, 2048)
		for {
			k, err := conn.Read(buf)
			if err != nil {
				return
			}
			now := time.Now().UnixNano()
			if k < 20 {
				continue
			}
			i := int(binary.BigEndian.Uint32(buf))
			at, srv := int64(binary.BigEndian.Uint64(buf[4:])), int64(binary.BigEndian.Uint64(buf[12:]))
			mu.Lock()
			if i < total && got[i] == nil && now-at <= int64(time.Second) {
				got[i] = &echoT{up: float64(srv-at) / 1e6, down: float64(now-srv) / 1e6, rtt: float64(now-at) / 1e6}
			}
			mu.Unlock()
		}
	}()
	pkt := make([]byte, size)
	start := time.Now()
	for i := range total {
		if d := time.Until(start.Add(time.Duration(i) * time.Second / rate)); d > 0 {
			time.Sleep(d)
		}
		binary.BigEndian.PutUint32(pkt, uint32(i))
		binary.BigEndian.PutUint64(pkt[4:], uint64(time.Now().UnixNano()))
		_, _ = conn.Write(pkt)
	}
	time.Sleep(time.Second)
	mu.Lock()
	defer mu.Unlock()
	first := int(warm.Seconds() * rate)
	var up, down, rtt []float64
	lost := 0
	for i := first; i < total; i++ {
		if got[i] == nil {
			lost++
			continue
		}
		up, down, rtt = append(up, got[i].up), append(down, got[i].down), append(rtt, got[i].rtt)
	}
	q := func(v []float64, p float64) float64 {
		if len(v) == 0 {
			return 0
		}
		s := slices.Clone(v)
		slices.Sort(s)
		return s[min(len(s)-1, int(p*float64(len(s))))]
	}
	return [6]float64{100 * float64(lost) / float64(total-first), q(rtt, 0.95) - q(rtt, 0), q(up, 0.5), q(up, 0.99), q(down, 0.5), q(down, 0.99)}
}
