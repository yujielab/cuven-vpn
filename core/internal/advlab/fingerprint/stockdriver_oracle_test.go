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
//
// n = 1000 flights per side. At 200 the AUC's standard error is about 0.029, so two indistinguishable sides
// cross 0.55 in about 5 % of runs per group (CI run 47868699132 failed "initial" at 0.588 with unchanged code;
// 1000 per side gave 0.498-0.504 in every group). At 1000 it is about 0.013: a false alarm is about 1 in 20 000
// per group, and a real AUC of 0.58 fails it in over 99 % of runs (about 85 % at 200).
func TestStockDriverOracle(t *testing.T) {
	n := 1000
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
