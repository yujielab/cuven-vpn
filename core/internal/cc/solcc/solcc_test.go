package solcc

import (
	"reflect"
	"testing"

	"github.com/quic-go/quic-go/congestion"

	"github.com/yujielab/cuven-vpn/core/internal/cc/losstol"
	"github.com/yujielab/cuven-vpn/core/internal/cc/qcap"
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

// TestQCapToken: "qcap" puts both constructors' controllers under the queue cap (target m/12, or m/N with
// qcap=N in 4..32), around whatever the other switches made; without the token nothing is wrapped. The wrapper
// keeps what callers look for through it: Inner, self-pacing, careful resume and the loss-tolerant controller's
// ambient loss.
func TestQCapToken(t *testing.T) {
	for _, c := range []struct {
		in   string
		want int
	}{{"qcap", QCapDivisor}, {"drain+confirm+qcap", QCapDivisor}, {"qcap=8", 8}, {"qcap=32", 32}, {"qcap=3", 0},
		{"qcap=33", 0}, {"qcap=x", 0}, {"drain", 0}} {
		if got := Parse(c.in, "").QCap; got != c.want {
			t.Errorf("Parse(%q).QCap = %d, want %d", c.in, got, c.want)
		}
	}
	t.Setenv("CUVEN_R18_SOLCC", "")
	t.Setenv("CUVEN_R18_BBR_LQ", "")
	t.Cleanup(func() { Set(nil) })

	o := Parse("drain+confirm+ltmax=40+qcap", "")
	Set(&o)
	plain := o
	plain.QCap = 0
	for name, made := range map[string]congestion.Controller{"BBRv1": BBRv1(), "LossTol": LossTol()} {
		capped, ok := made.(*qcap.Controller)
		if !ok {
			t.Fatalf("%s with qcap is %T, want the queue cap", name, made)
		}
		if _, ok := made.(congestion.SelfPacing); !ok {
			t.Errorf("%s under the cap does not pace itself", name)
		}
		if _, ok := made.(congestion.Resumer); !ok {
			t.Errorf("%s under the cap drops careful resume", name)
		}
		Set(&plain)
		want := map[string]congestion.Controller{"BBRv1": BBRv1(), "LossTol": LossTol()}[name]
		Set(&o)
		if reflect.TypeOf(capped.Inner()) != reflect.TypeOf(want) {
			t.Errorf("%s under the cap wraps %T, want %T (what the other switches make)", name, capped.Inner(), want)
		}
	}
	lt := LossTol()
	setter, ok := lt.(losstol.AmbientLossSetter)
	if !ok {
		t.Fatal("the capped loss-tolerant controller is no AmbientLossSetter")
	}
	setter.SetAmbientLoss(0.1)
	if inner := lt.(*qcap.Controller).Inner().(losstol.AmbientLossSetter); inner == nil {
		t.Fatal("no loss-tolerant controller under the cap")
	}

	Set(&plain)
	if _, wrapped := BBRv1().(*qcap.Controller); wrapped {
		t.Fatal("BBRv1 is capped without the token")
	}
	if _, wrapped := LossTol().(*qcap.Controller); wrapped {
		t.Fatal("LossTol is capped without the token")
	}
	Set(&Options{QCap: 8})
	if c, ok := LossTol().(*qcap.Controller); !ok {
		t.Fatal("qcap alone does not wrap losstol.NewQUIC")
	} else if _, ok := c.Inner().(*losstol.BBR1); !ok {
		t.Fatalf("qcap alone wraps %T, want losstol.NewQUIC's", c.Inner())
	}
}
