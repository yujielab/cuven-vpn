//go:build advlab

package probe

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math"
	mrand "math/rand/v2"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// startMirageOrigin runs Cuven's HTTPS relay with Mirage strict and origin as its Mirage origin (DESIGN19 PROBE-1),
// with the same certificate as the origin.
func startMirageOrigin(t *testing.T, cert tls.Certificate, origin Target) Target {
	udp, tcp := listenPair(t)
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { upstream.Close() })
	key := make([]byte, 32)
	rand.Read(key)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	mirageOrigin := &cuventransport.TwinOptions{Origin: origin.TCP, Domain: probeName, TLS: cfg, Roots: roots,
		AllowPrivateOrigin: true}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- cuventransport.ServeHTTPSRelay(ctx, udp, tcp, cfg, cfg, cuventransport.RelayConfig{
			Key: key, Upstream: upstream.LocalAddr().(*net.UDPAddr).AddrPort(), MaxPeersPerIP: 4,
		}, cuventransport.HTTPS3Options{Mirage: cuventransport.MirageStrict, MirageOrigin: mirageOrigin})
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return Target{TCP: tcp.Addr().String(), UDP: udp.LocalAddr().String(), ServerName: probeName, Timeout: 500 * time.Millisecond}
}

// tcpProbes is the suite's probes of the TCP port: the Mirage origin does not cover QUIC.
func tcpProbes() []Probe {
	return slices.DeleteFunc(Suite(), func(p Probe) bool {
		return strings.HasPrefix(p.Name, "h3.") || strings.HasPrefix(p.Name, "quic.")
	})
}

// TestMirageOriginProbeParity (DESIGN19 PROBE-1's pass line): a prober without a token sees the relay's TCP port
// answer every TCP probe exactly as the origin itself does. The origin here is a plain Go server (Caddy is Go's
// crypto/tls too, but was not run).
//
// It also measures the time from a ClientHello to the server's first byte, through the relay and from the origin
// directly, and compares the two with a two-sample Kolmogorov–Smirnov test. On loopback no splice can pass that test:
// the relay's extra hop (the early dial still in flight, then one more loopback crossing each way) adds a constant
// that a path without jitter shows at once, as does a bare pre-dialled TCP proxy. The test therefore logs the raw
// comparison and, for a range of path jitters (Gaussian, σ, added independently to every sample, which is what a
// real path between prober and relay does), how often KS would still tell them apart at p ≤ 0.05; it fails only
// when the relay adds more than firstByteBudget at the median.
func TestMirageOriginProbeParity(t *testing.T) {
	cert := testCertificate(t)
	origin := startReference(t, cert, site(t))
	relay := startMirageOrigin(t, cert, origin)
	suite := tcpProbes()
	if differences := Diff(Run(t.Context(), relay, suite), Run(t.Context(), origin, suite)); len(differences) > 0 {
		t.Fatalf("the relay's TCP port differs from its origin:\n%s", strings.Join(differences, "\n"))
	}
	t.Logf("%d TCP probes: identical transcripts", len(suite))

	hello := clientHello(origin)
	const samples = 300
	var viaRelay, direct []float64
	for i := range 2 * samples {
		target := origin
		if i%2 == 0 {
			target = relay
		}
		d, err := firstByte(target.TCP, hello)
		if err != nil {
			t.Fatal(err)
		}
		if i%2 == 0 {
			viaRelay = append(viaRelay, d.Seconds())
		} else {
			direct = append(direct, d.Seconds())
		}
	}
	shift := median(viaRelay) - median(direct)
	d, p := kolmogorovSmirnov(viaRelay, direct)
	t.Logf("first byte on loopback: relay median %.0f µs, origin median %.0f µs (+%.0f µs); KS D = %.3f, p = %.3g "+
		"(n = %d each)", median(viaRelay)*1e6, median(direct)*1e6, shift*1e6, d, p, samples)
	for _, sigma := range []float64{0.5e-3, 1e-3, 2e-3, 5e-3} {
		const trials = 200
		told := 0
		for trial := range trials {
			r := mrand.New(mrand.NewPCG(uint64(trial), 1))
			a, b := slices.Clone(viaRelay), slices.Clone(direct)
			for i := range a {
				a[i] += sigma * r.NormFloat64()
				b[i] += sigma * r.NormFloat64()
			}
			if _, p := kolmogorovSmirnov(a, b); p <= 0.05 {
				told++
			}
		}
		t.Logf("path jitter σ = %.1f ms: KS tells them apart (p ≤ 0.05) in %d of %d trials", sigma*1e3, told, trials)
	}
	if shift > firstByteBudget.Seconds() {
		t.Errorf("the relay adds %.0f µs to the first byte, over the %v budget", shift*1e6, firstByteBudget)
	}
}

// firstByteBudget bounds what the splice may add to the first byte at the median on loopback (measured: about
// 230 µs, of which about 90 µs is the early dial still in flight; a bare pre-dialled TCP proxy adds about 90 µs).
const firstByteBudget = 2 * time.Millisecond

// firstByte connects to addr and sends hello, timing from the hello's write to the server's first byte.
func firstByte(addr string, hello []byte) (time.Duration, error) {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(dialBudget))
	start := time.Now()
	if _, err := c.Write(hello); err != nil {
		return 0, err
	}
	if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
		return 0, err
	}
	return time.Since(start), nil
}

func median(x []float64) float64 {
	s := slices.Clone(x)
	slices.Sort(s)
	return s[len(s)/2]
}

// kolmogorovSmirnov returns the two-sample statistic D and its asymptotic p-value (the Kolmogorov distribution with
// Stephens' small-sample correction).
func kolmogorovSmirnov(a, b []float64) (d, p float64) {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		x := min(a[i], b[j])
		for i < len(a) && a[i] == x {
			i++
		}
		for j < len(b) && b[j] == x {
			j++
		}
		d = max(d, math.Abs(float64(i)/float64(len(a))-float64(j)/float64(len(b))))
	}
	n := float64(len(a)*len(b)) / float64(len(a)+len(b))
	lambda := (math.Sqrt(n) + 0.12 + 0.11/math.Sqrt(n)) * d
	if lambda < 1.18 {
		// The series in 1/λ converges where the alternating one does not.
		if lambda < 1e-3 {
			return d, 1
		}
		sum := 0.0
		for k := 1; k <= 100; k++ {
			m := float64(2*k - 1)
			sum += math.Exp(-m * m * math.Pi * math.Pi / (8 * lambda * lambda))
		}
		return d, min(max(1-math.Sqrt(2*math.Pi)/lambda*sum, 0), 1)
	}
	for k := 1; k <= 100; k++ {
		term := 2 * math.Pow(-1, float64(k-1)) * math.Exp(-2*float64(k*k)*lambda*lambda)
		p += term
		if math.Abs(term) < 1e-12 {
			break
		}
	}
	return d, min(max(p, 0), 1)
}

func TestKolmogorovSmirnov(t *testing.T) {
	same := make([]float64, 200)
	shifted := make([]float64, 200)
	for i := range same {
		same[i] = float64(i)
		shifted[i] = float64(i) + 60
	}
	if _, p := kolmogorovSmirnov(same, same); p < 0.99 {
		t.Errorf("identical samples: p = %v", p)
	}
	// D = 0.1, n = m = 200: λ ≈ 1.01, Q_KS(λ) ≈ 0.26.
	if d, p := kolmogorovSmirnov(same, shiftedBy(same, 20)); math.Abs(d-0.1) > 1e-9 || p < 0.2 || p > 0.35 {
		t.Errorf("slightly shifted samples: D = %v, p = %v", d, p)
	}
	// D = 0.3 with n = m = 200: λ ≈ 3.04, Q_KS(λ) ≈ 1.9e-8.
	if d, p := kolmogorovSmirnov(same, shifted); math.Abs(d-0.3) > 1e-9 || p > 1e-6 || p < 1e-10 {
		t.Errorf("shifted samples: D = %v, p = %v", d, p)
	}
}

func shiftedBy(x []float64, by float64) []float64 {
	out := make([]float64, len(x))
	for i, v := range x {
		out[i] = v + by
	}
	return out
}
