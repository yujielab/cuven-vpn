package solcc

import (
	"reflect"
	"testing"

	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
)

func TestParse(t *testing.T) {
	for _, c := range []struct {
		v, lq string
		want  Options
	}{
		{"", "", Options{}},
		{"drain", "", Options{Drain: true}},
		{"drain,confirm,ltmax=40", "", Options{Drain: true, Confirm: true, LTMax: 0.40}},
		{"drain+confirm", "", Options{Drain: true, Confirm: true}},
		{"ltmax=0", "", Options{}},
		{"drain,drainmax=2", "", Options{Drain: true, DrainMax: 2}},
		{"ltpolice", "", Options{LTPolice: true}},
		{"drain+confirm+ltmax=40+ltpolice+ltfast+ltbias=1", "", Options{Drain: true, Confirm: true, LTMax: 0.4, LTPolice: true, LTFast: true, LTBias: 0.01}},
		{"drainmax=0,drainmax=8", "", Options{}},
		{"ltmax=51", "", Options{}},
		{"ltmax=x,bogus", "", Options{}},
		{"", "drain=1", Options{Drain: true}},
		{"", "cwnd=1.5+drain=1", Options{Drain: true}},
		{"", "drain=0", Options{}},
	} {
		if got := Parse(c.v, c.lq); got != c.want {
			t.Errorf("Parse(%q, %q) = %+v, want %+v", c.v, c.lq, got, c.want)
		}
	}
}

// TestDefaultsUnchanged: without a switch the constructors make exactly what the callers made before.
func TestDefaultsUnchanged(t *testing.T) {
	t.Setenv("CUVEN_R18_SOLCC", "")
	t.Setenv("CUVEN_R18_BBR_LQ", "")
	Set(nil)
	if got, want := reflect.TypeOf(BBRv1()), reflect.TypeOf(congestion.BBRv1()); got != want {
		t.Fatalf("BBRv1 %v, want %v", got, want)
	}
	if !reflect.DeepEqual(BBRv1(), congestion.BBRv1()) {
		t.Fatal("BBRv1 differs from congestion.BBRv1")
	}
	lt, ok := LossTol().(*losstol.BBR1)
	ref := losstol.NewQUIC().(*losstol.BBR1)
	if !ok || !reflect.DeepEqual(lt.Inner(), ref.Inner()) {
		t.Fatalf("LossTol %T, want losstol.NewQUIC's", LossTol())
	}
}

// TestSwitches: the environment and Set reach both constructors; Set wins over the environment.
func TestSwitches(t *testing.T) {
	t.Setenv("CUVEN_R18_SOLCC", "drain,confirm")
	Set(nil)
	t.Cleanup(func() { Set(nil) })
	drained := congestion.BBRv1With(congestion.BBROptions{DrainToTarget: true, MinRTTConfirm: true})
	if !reflect.DeepEqual(BBRv1(), drained) {
		t.Fatal("BBRv1 ignores CUVEN_R18_SOLCC")
	}
	if lt := LossTol().(*losstol.BBR1); !reflect.DeepEqual(lt.Inner(), drained) {
		t.Fatal("LossTol's inner BBRv1 ignores CUVEN_R18_SOLCC")
	}
	Set(&Options{})
	if !reflect.DeepEqual(BBRv1(), congestion.BBRv1()) {
		t.Fatal("Set(&Options{}) did not override the environment")
	}
	Set(&Options{LTMax: 0.4})
	if !reflect.DeepEqual(BBRv1(), congestion.BBRv1()) {
		t.Fatal("ltmax changed BBRv1")
	}
}
