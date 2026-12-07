package mobile

// 提前安装隧道设置 (DESIGN19 REL-5): the extension installs the tunnel's routes and DNS while the carrier dials,
// instead of after the dial returns. Only for a configuration with one fixed server profile (no automatic fallback,
// no smart pair), only on a session's first attempt, after the server name is resolved. Traffic is held inside the
// tunnel from the install on, so nothing leaves outside it; a first attempt that fails ends the start exactly as
// today. The extension reads the switch from ExperimentalSet's result.

const experimentEarlySettings = "early-settings"

// earlySettingsInExtension: the provider honours the switch (ios/Tunnel/PacketTunnelProvider.swift).
var earlySettingsInExtension = true

func init() {
	registerExperiment(experiment{
		ID:     experimentEarlySettings,
		Title:  "提前安装隧道设置",
		Detail: "拨号的同时安装路由和 DNS，连接可能更快建立",
		Info: "连接时，在连上服务器之前就安装隧道的路由和 DNS，省去连上后再安装的等待。从安装起，流量就留在隧道里等待，" +
			"不会从隧道外发出，所以连接建立前（以及连接失败前）网络暂时不可用。首次连接失败时和现在一样处理" +
			"（始终开启时保持阻断并重试）。只用于单一服务器的配置（没有自动切换、不是智能模式的配对）。" +
			"只在实验室测过，尚未经过实地测试。下次连接时生效。",
		Memory:     "不保留任何数据。",
		Section:    experimentSectionConnection,
		Requires:   []string{},
		Excludes:   []string{experimentFallback, experimentNeedsSmart},
		Locked:     "开启自动切换或智能模式时不可用：备用服务器可能使用不同的路由和 DNS。",
		RelayBit:   experimentNoRelayBit,
		Comparable: true,
		// REL-5, on by default in the Solomon push (lead 2026-12-07); its fallback and 智能 exclusions still hold.
		DefaultOn: true,
		order:     80,
		engine:    &earlySettingsInExtension,
	})
}
