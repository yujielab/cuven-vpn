//go:build fieldlab

package privacy

import (
	"fmt"
	"slices"
	"strings"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
)

// Table renders the measured rows (both levels of each protocol) as the §2.3 Markdown table: what each server and
// client logs at its default and debug levels, what it writes to disk, and what its traffic shows (SNI, post-quantum
// key shares, bytes repeated across sessions, idle traffic).
func Table(rows []*Measured) string {
	byProto := map[configs.Protocol]map[string]*Measured{}
	var order []configs.Protocol
	for _, m := range rows {
		if byProto[m.Protocol] == nil {
			byProto[m.Protocol] = map[string]*Measured{}
			order = append(order, m.Protocol)
		}
		byProto[m.Protocol][m.LogLevel] = m
	}
	var b strings.Builder
	b.WriteString("| 协议 | 服务端日志（默认 / debug） | 客户端日志（默认 / debug） | 写入磁盘 | 明文 SNI | 后量子密钥交换 | 跨会话不变的首包字节 | 连接后 60 秒的报文（含两次小请求） | 连接 60 秒后、空闲 60 秒的报文 |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|\n")
	for _, p := range order {
		d, g := byProto[p]["default"], byProto[p]["debug"]
		if d == nil {
			continue
		}
		serverDebug, clientDebug := "无 debug 级别", "无 debug 级别"
		if g != nil {
			serverDebug, clientDebug = logCell(g.ServerLogs), logCell(g.ClientLogs)
		}
		clientLogs, files := logCell(d.ClientLogs)+" / "+clientDebug, filesCell(d, g)
		if d.EngineOnly {
			clientLogs += "（仅引擎，iOS 应用的日志和存储不在此测量）"
			files += "（仅引擎，iOS 应用的日志和存储不在此测量）"
		}
		fmt.Fprintf(&b, "| %s | %s / %s | %s | %s | %s | %s | %s | %s | %s |\n", p,
			logCell(d.ServerLogs), serverDebug, clientLogs,
			files, sniCell(d), pqCell(d), stableCell(d), connectCell(d), idleCell(d))
	}
	for _, p := range order {
		if d := byProto[p]["default"]; d != nil && len(d.Notes) > 0 {
			fmt.Fprintf(&b, "\n- %s：%s", p, strings.Join(d.Notes, "；"))
		}
	}
	b.WriteString("\n\n日志一栏：「地址」= 记录了客户端地址，「去向」= 记录了目标地址，「路径」= 记录了请求路径，「—」= 三者都没有；括号内为输出字节数。" +
		"首包字节：两次会话的第一个客户端报文中取值相同的字节数 / 相同前缀长度 / 报文长度。\n")
	return b.String()
}

func logCell(l LogFindings) string {
	var held []string
	if l.ClientAddress {
		held = append(held, "地址")
	}
	if l.Destination {
		held = append(held, "去向")
	}
	if l.URLPath {
		held = append(held, "路径")
	}
	if len(held) == 0 {
		return fmt.Sprintf("—（%d B）", l.Bytes)
	}
	return fmt.Sprintf("%s（%d B）", strings.Join(held, "、"), l.Bytes)
}

// environmentWriters are files the lab machine itself writes while a run lasts (the Go toolchain's telemetry
// counters, the container's environment manager), not the competitors: they are left out of the table.
var environmentWriters = []string{"/root/.config/go/", "/tmp/env-manager", "/tmp/environment-manager"}

func filesCell(d, g *Measured) string {
	var files []string
	for _, m := range []*Measured{d, g} {
		if m == nil {
			continue
		}
	next:
		for _, f := range m.FilesWritten {
			for _, w := range environmentWriters {
				if strings.HasPrefix(f, w) {
					continue next
				}
			}
			files = append(files, f)
		}
	}
	slices.Sort(files)
	files = slices.Compact(files)
	if len(files) == 0 {
		return "无"
	}
	return strings.Join(files, "<br>")
}

func sniCell(d *Measured) string {
	if len(d.Hellos) == 0 {
		return "无 TLS 握手"
	}
	var names []string
	for _, h := range d.Hellos {
		if h.SNI == "" && d.SNIMode != "" {
			names = append(names, "无（"+d.SNIMode+"）")
		} else if h.SNI == "" {
			names = append(names, "（无）")
		} else {
			names = append(names, h.SNI)
		}
	}
	slices.Sort(names)
	return strings.Join(slices.Compact(names), "、")
}

func pqCell(d *Measured) string {
	if len(d.Hellos) == 0 {
		return "—（见文档行）"
	}
	pq, all := 0, len(d.Hellos)
	var groups []string
	for _, h := range d.Hellos {
		if h.PostQuantum {
			pq++
		}
		for _, g := range h.KeyShares {
			groups = append(groups, groupName(g))
		}
	}
	slices.Sort(groups)
	cell := fmt.Sprintf("%d/%d 次握手提供（%s）", pq, all, strings.Join(slices.Compact(groups), "、"))
	if len(d.ServerGroups) > 0 {
		chosen := 0
		var names []string
		for _, g := range d.ServerGroups {
			if pqGroups[g] {
				chosen++
			}
			names = append(names, groupName(g))
		}
		slices.Sort(names)
		cell += fmt.Sprintf("；服务端选定 %d/%d（%s）", chosen, len(d.ServerGroups), strings.Join(slices.Compact(names), "、"))
	}
	return cell
}

func groupName(g uint16) string {
	switch g {
	case 0x11ec:
		return "X25519MLKEM768"
	case 0x11eb:
		return "SecP256r1MLKEM768"
	case 0x11ed:
		return "SecP384r1MLKEM1024"
	case 0x6399:
		return "X25519Kyber768Draft00"
	case 0x001d:
		return "X25519"
	case 0x0017:
		return "P-256"
	case 0x0018:
		return "P-384"
	}
	if g&0x0f0f == 0x0a0a {
		return "GREASE"
	}
	return fmt.Sprintf("0x%04x", g)
}

func stableCell(d *Measured) string {
	if len(d.FirstSize) < 2 {
		return "—"
	}
	return fmt.Sprintf("%d / %d / %d B", d.StableSame, d.StablePrefix, d.FirstSize[0])
}

func idleCell(d *Measured) string {
	if d.IdleSeconds == 0 {
		return "—"
	}
	if d.IdlePackets == 0 {
		return "0"
	}
	cell := fmt.Sprintf("%d 个，%d 次交换", d.IdlePackets, d.IdleExchanges)
	if d.KeepaliveMedianMs > 0 {
		cell += fmt.Sprintf("，间隔中位数 %.1f 秒", float64(d.KeepaliveMedianMs)/1000)
	}
	return cell
}

// Binaries renders the runs' commits and executed binaries for a table header.
func Binaries(runs []*Results) string {
	var b strings.Builder
	for _, r := range runs {
		commit := r.Commit
		if commit == "" {
			commit = "unrecorded"
		}
		fmt.Fprintf(&b, "Run at commit %s; executed binaries (SHA-256):\n\n", commit)
		names := make([]string, 0, len(r.Binaries))
		for n := range r.Binaries {
			names = append(names, n)
		}
		slices.Sort(names)
		if len(names) == 0 {
			b.WriteString("- unrecorded (this run predates hash recording)\n")
		}
		for _, n := range names {
			fmt.Fprintf(&b, "- %s `%s`\n", n, r.Binaries[n])
		}
		b.WriteString("\n")
	}
	return b.String()
}

func connectCell(d *Measured) string {
	if d.ConnectSeconds == 0 {
		return "—"
	}
	return fmt.Sprintf("%d 个，%d 次交换", d.ConnectPackets, d.ConnectExchanges)
}
