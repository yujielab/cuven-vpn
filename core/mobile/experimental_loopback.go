package mobile

// 本机回环（模拟定位）: the tunnel extension reflects the device's own TCP connections to 10.7.0.1 back into the
// device instead of sending them to the relay, so a separate location-simulation tool (wloc, CatLoc and the like, in
// their 代理应用／回环 mode) can reach this device's developer services — remote pairing, RSD, the DVT location
// service — over Cuven's tunnel, the one VPN iOS allows at a time. 10.7.0.1 is the LocalDevVPN/StosVPN convention the
// idevice clients dial; see docs/research/location-simulation.md.
//
// The reflection is done in Swift (ios/Shared/LoopbackReflector.swift, PacketTunnelProvider.schedulePacketRead): the
// core never carries these packets. This entry only lists the switch on 实验性功能 and carries its id through
// ExperimentalSet, which the extension reads from the result — hence an engine flag, not a core seam. Narrower than
// those tools, which reflect every packet of a loopback-only tunnel: Cuven's tunnel carries all of the device's
// traffic, so only TCP to 10.7.0.1 is reflected and the lockdown service port (62078) never is. Off by default; the
// reflection also stands down when 10.7.0.1 is a real on-link address or the tunnel's own address.

const experimentLoopbackReflect = "loopback-reflect"

// loopbackReflectInExtension: the provider honours the switch (ios/Tunnel/PacketTunnelProvider.swift).
var loopbackReflectInExtension = true

func init() {
	registerExperiment(experiment{
		ID:     experimentLoopbackReflect,
		Title:  "本机回环（模拟定位）",
		Detail: "把发往 10.7.0.1 的 TCP 连接在设备内部回环，供模拟定位工具使用",
		Info: "开启后，设备发往 10.7.0.1 的 TCP 连接不再经隧道送往服务器，而是在设备内部回环，" +
			"让模拟定位一类的工具（在其「代理应用／回环」模式下）通过本机的开发者服务工作——iOS 同时只允许一条 VPN，" +
			"所以回环必须做在 Cuven 的隧道里。配合这类工具使用时，把它们的回环地址设为 10.7.0.1。" +
			"代价：开启期间，设备上任意应用都能通过 10.7.0.1 访问本机的开发者服务；10.7.0.1 是固定地址，可能被识别。" +
			"Cuven 本身不注入定位、不请求定位权限、不收集任何数据；只转发 TCP，且从不转发锁定服务端口（62078）。" +
			"下次连接时生效；关闭同样在下次连接时生效，断开 VPN 会立即停止回环。",
		Memory:   "不保留任何数据。",
		Section:  experimentSectionPrivacy,
		Requires: []string{},
		RelayBit: experimentNoRelayBit,
		// Not an A/B performance feature: it changes local routing and device-service exposure, so 对比测试 never
		// offers it, and it is never on by default.
		Comparable: false,
		DefaultOn:  false,
		order:      150,
		engine:     &loopbackReflectInExtension,
	})
}
