package mobile

// 桌面浏览器握手外观 (DESIGN19 FP-3 / §2.3, r17-domainfp): the TCP carrier, enrollment and the speed test send their
// TLS ClientHello with the iPhone built-in persona (Safari on iOS's extension and cipher order, its HTTP/2 SETTINGS)
// by default, since the client is an iPhone. This row, off by default, brings back the desktop-Chrome hello every
// release before FP-3 sent. A persona installed by the fingerprint module overrides both.

import "github.com/yujielab/cuven-vpn/core/chrometls"

const experimentDesktopPersona = "desktop-persona"

// setDesktopPersona is the switch, process-wide and in memory only.
var setDesktopPersona = func(on bool) { chrometls.SetIPhonePersona(!on) }

func init() {
	// The default before any ExperimentalSet (enrollment can dial first): the iPhone persona.
	chrometls.SetIPhonePersona(true)
	registerExperiment(experiment{
		ID:     experimentDesktopPersona,
		Title:  "桌面浏览器握手外观",
		Detail: "TLS 握手改回桌面 Chrome 的样子（默认按 iPhone）",
		Info: "默认情况下，TCP 通道、注册和测速的 TLS 握手按 iPhone 上 Safari 的扩展和加密套件顺序发出，与 iPhone 上常见的流量更一致；" +
			"部分旧式取值（旧加密套件、TLS 1.0/1.1）不在允许范围内，所以只是更接近，不是完全一致，尚未与真实采集比对。" +
			"开启本项改回以前的桌面 Chrome 握手。不影响加密强度：两种外观都只协商 TLS 1.3。",
		Memory:     "不保留任何内容。",
		Section:    experimentSectionConnection,
		Requires:   []string{experimentNeedsCuven},
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		order:      98,
		apply:      &setDesktopPersona,
	})
}
