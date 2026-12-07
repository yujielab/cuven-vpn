//go:build advlab

package fingerprint

import (
	"crypto/rand"
	"os"
	"strconv"
	"testing"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/chrometls"
)

// stockDriverQUIC is the persona-off HTTP/3 carrier with the Mirage token: crypto/tls's hello sent through
// chrometls.StockQUICDriver with a random client_random (as a token looks without the relay key).
func stockDriverQUIC() (*quic.Config, int) {
	return &quic.Config{ClientTLSDriver: chrometls.StockQUICDriver(chrometls.QUICOptions{
		Pin: make([]byte, 32),
		ClientRandom: func([]byte) ([]byte, error) {
			r := make([]byte, 32)
			_, err := rand.Read(r)
			return r, err
		},
	})}, 0
}

// TestStockDriverOracle: the stock-shaped driver against stock quic-go (crypto/tls), per feature group and whole
// flight. Gate (hs): AUC ≈ 0.5 everywhere (≤ 0.55).
func TestStockDriverOracle(t *testing.T) {
	n := 200
	if v, err := strconv.Atoi(os.Getenv("CUVEN_ORACLE_N")); err == nil && v >= 5 {
		n = v
	}
	stock := features(recordQUIC(t, n, stockQUIC))
	driver := features(recordQUIC(t, n, stockDriverQUIC))
	for _, g := range []string{"", "hello", "transport", "initial"} {
		a, b := stock, driver
		if g != "" {
			a, b = group(stock, g), group(driver, g)
		}
		s, err := Separate(a, b, newLogistic, 5)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("stock driver vs stock quic-go, group %q: AUC %.3f [%.3f, %.3f], %d features, top %v", g, s.AUC, s.Low, s.High, s.Features, s.TopWeights)
		if s.AUC > 0.55 {
			t.Errorf("group %q: AUC %.3f > 0.55", g, s.AUC)
		}
	}
}
