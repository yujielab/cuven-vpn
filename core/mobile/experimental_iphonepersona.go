package mobile

// iPhone 握手外观 (DESIGN19 FP-3 / §2.3, r17-domainfp): the TCP carrier, enrollment and the speed test send their TLS
// ClientHello with the iPhone built-in persona (Safari on iOS's extension and cipher order, its HTTP/2 SETTINGS)
// instead of the desktop-Chrome one. Off by default: the persona grammar cannot express all of Safari's values, so
// the hello is closer to Safari but matches no real client exactly (a hello of its own), while the desktop one is
// byte-identical to Chrome 133. It becomes the default only if FP-0's captures show it wins. A persona installed by
// the fingerprint module overrides both.

import "github.com/yujielab/cuven-vpn/core/chrometls"

const experimentIPhonePersona = "iphone-persona"

// setIPhonePersona is the switch, process-wide and in memory only.
var setIPhonePersona = chrometls.SetIPhonePersona

func init() {
	registerExperiment(experiment{
		ID:     experimentIPhonePersona,
		Title:  "iPhone 握手外观",
		Detail: "TLS 握手按 iPhone Safari 的顺序发出",
		Info: "让 TCP 通道、注册和测速的 TLS 握手按 iPhone 上 Safari 的扩展和加密套件顺序发出（默认是桌面 Chrome 的样子）。" +
			"部分旧式取值（旧加密套件、TLS 1.0/1.1）不在允许范围内，所以只是更接近，不与任何真实客户端完全一致，" +
			"尚未与真实采集比对，可能比默认更容易区分；只用于测试。不影响加密强度：两种外观都只协商 TLS 1.3。",
		Memory:     "不保留任何内容。",
		Section:    experimentSectionConnection,
		Requires:   []string{experimentNeedsCuven},
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		order:      98,
		apply:      &setIPhonePersona,
	})
}
