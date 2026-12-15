package mobile

import (
	"errors"
	"strings"

	"github.com/yujielab/cuven-vpn/core/wg"
)

// 备用服务器地址 (the IP-block cell; core/wg alternates.go). Codes carry no alternates (security review M6): the
// relay sends its alternate addresses inside the tunnel after a connect (NEG alt), and the core uses them in that
// session at once. The app reads them after a start (LearnedAlternateEndpoints), stores them with the saved server,
// and gives them back before the next start (SetAlternateEndpoints), so a device that has connected once can fail
// over even when it starts while the primary address is blocked. Every connect refreshes them. They are dialed only
// after a real failure of the primary (M7), one at a time in a random order, with resumption state kept per address
// (H2).

const experimentAltRelay = "alt-relay"

var setAltRelay func(on bool) = wg.EnableAlternateRelays

// errNotLearned: no carrier has been authorized yet in this session, so the relay has not said.
var errNotLearned = errors.New("the server has not sent its alternate addresses yet")

// LearnedAlternateEndpoints returns the alternate relay endpoints the running session's server sent inside the
// tunnel, as "host:port" separated by commas, for the app to store with the saved server and give back with
// SetAlternateEndpoints before the next start. An empty string means the server has none (the app then clears what it
// stored). It returns an error while no carrier is connected yet, or with 备用服务器地址 off: the app then keeps what
// it stored.
func (e *Engine) LearnedAlternateEndpoints() (string, error) {
	quiet()
	live := e.current()
	if live == nil {
		return "", errNotLearned
	}
	type learner interface {
		LearnedAlternates() ([]string, bool)
	}
	for _, v := range []any{live.transport, live.tunnel} {
		if l, ok := v.(learner); ok && l != nil {
			if list, known := l.LearnedAlternates(); known {
				return strings.Join(list, ","), nil
			}
		}
	}
	return "", errNotLearned
}

func init() {
	registerExperiment(experiment{
		ID:     experimentAltRelay,
		Title:  "备用服务器地址",
		Detail: "服务器地址被封锁时换到服务器的备用地址",
		Info: "服务器有备用地址（同一服务器的第二个 IP，或共享密钥的第二台服务器）时，连接成功后由服务器在隧道内告诉本机，" +
			"配置码里不带备用地址，泄露的配置码不会暴露它们。主地址真正失败（连接中断或连接尝试失败）之后仍没有回应时，" +
			"按随机顺序逐个尝试备用地址，并把连接移过去；隧道内的地址不变。对每个地址单独保存会话票据和地址令牌，" +
			"所以连往备用地址的第一个数据包不带主地址发出的任何票据或令牌。代价：从未连接成功过的设备只有主地址；" +
			"所有地址使用同一证书和服务器名称，扫描证书仍能把它们联系起来。下次连接时生效。",
		Memory:     "备用地址由 App 随服务器保存，每次连接时由服务器刷新；内存里只记录上次尝试的时间。",
		Section:    experimentSectionConnection,
		Requires:   []string{experimentNeedsCuven, experimentNeedsHTTPS3},
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		// On in every mode (solomon-failover, SGT 12/9): the security review's H2, M6 and M7 are fixed and pinned
		// by tests (core/wg alternates_link_test.go, alternates_gate_test.go, alternates_learn_test.go).
		DefaultOn: true,
		order:     91,
		apply:     &setAltRelay,
	})
}
