package mobile

import (
	"slices"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// UDP 加速's row: off by default, never a 对比测试 arm, gated like TCP 加速, and its copy says what the relay sees.
func TestUDPTermClaims(t *testing.T) {
	var row experiment
	for _, e := range experiments {
		if e.ID == experimentUDPTerm {
			row = e
		}
	}
	if row.ID == "" {
		t.Fatal("no UDP 加速 row")
	}
	for _, want := range []string{"目标地址、端口和数据报", "高安全模式下所有流量仍保持端到端", "DNS、ICMP 仍经 WireGuard",
		"不用于优先 TCP", "尚未经过实验室或实地测试。"} {
		if !strings.Contains(row.Info, want) {
			t.Errorf("info lacks %q", want)
		}
	}
	for _, wrong := range []string{"更快", "不会看到", "看不到", "无隐私代价"} {
		if strings.Contains(row.Info+row.Detail+row.Memory, wrong) {
			t.Errorf("claims %q", wrong)
		}
	}
	if !row.DefaultOn || row.Comparable || row.RelayBit != int(cuventransport.NegUtm) ||
		!slices.Contains(row.Excludes, experimentHighSecurity) || !slices.Contains(row.Excludes, experimentNeedsSmart) ||
		!slices.Contains(row.Requires, experimentNeedsHTTPS3) || !slices.Contains(row.Requires, experimentNeedsCuven) {
		t.Errorf("row gates: %+v", row)
	}
}

// udpTermConfig: only with TCP 加速 in effect, never 优先 TCP, and only with the switch or the lab's env.
func TestUDPTermConfigGate(t *testing.T) {
	saved := udpTermination.Load()
	t.Cleanup(func() { udpTermination.Store(saved) })
	t.Setenv(wg.UDPTermEnv, "")
	udpTermination.Store(false)
	if udpTermConfig(true, transportAuto) {
		t.Fatal("on with the switch off")
	}
	udpTermination.Store(true)
	for _, tc := range []struct {
		termOn     bool
		preference int64
		want       bool
	}{{true, transportAuto, true}, {true, transportHTTPS3Only, true}, {true, transportPreferTCP, false}, {false, transportAuto, false}} {
		if got := udpTermConfig(tc.termOn, tc.preference); got != tc.want {
			t.Errorf("termOn %v preference %d: %v, want %v", tc.termOn, tc.preference, got, tc.want)
		}
	}
	// 高安全 and 智能: tcpTermConfig turns TCP 加速 off there, and UDP 加速 follows it.
	if on, _ := tcpTermConfig(true, true); udpTermConfig(on, transportAuto) {
		t.Fatal("on in 高安全")
	}
	udpTermination.Store(false)
	t.Setenv(wg.UDPTermEnv, "1")
	if !udpTermConfig(true, transportAuto) {
		t.Fatal("the lab's env did not take the switch's path")
	}
}

// The app's 智能 start (ExperimentalSet with "cuven,https3,smart" and StartWireGuard's highSecurity = profile.strict)
// gives the engine no TCP or UDP termination and no push loss features, even with both switches saved and the lab's
// env set: what the fieldlab's 智能 row (matrix smart:1) runs.
func TestSmartStartTerminatesNothing(t *testing.T) {
	savedTCP, savedUDP := tcpTermination.Load(), udpTermination.Load()
	t.Cleanup(func() {
		tcpTermination.Store(savedTCP)
		udpTermination.Store(savedUDP)
		ExperimentalSet("", "", "")
	})
	t.Setenv(wg.UDPTermEnv, "1")
	ExperimentalSet("tcp-term,udp-term", "", "cuven,https3,smart")
	for _, highSecurity := range []bool{true, false} { // the app passes true; false checks the smart condition alone
		termOn, mode := tcpTermConfig(true, highSecurity)
		if termOn || mode == wg.ModeStandard {
			t.Fatalf("highSecurity %v: TCP 加速 on in 智能", highSecurity)
		}
		if udpTermConfig(termOn, transportAuto) {
			t.Fatalf("highSecurity %v: UDP 加速 on in 智能", highSecurity)
		}
		if repair, dup := pushLossFeatures(true, highSecurity); repair || dup {
			t.Fatalf("highSecurity %v: push loss features in 智能", highSecurity)
		}
	}
}
