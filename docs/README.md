# 文档索引

项目概览和使用手册在根目录的 [README.md](../README.md)。这里按目录列出其余文档。文件名、章节编号和代码注释里的引用都依赖现有路径，所以文档按写作时的目录保存，不再挪动。

## 从这里开始

- [branches/SOLOMON.md](branches/SOLOMON.md)、[branches/ROME.md](branches/ROME.md)：每个协议分支的代码范围、测试命令、当前测量结果和下一步。在 `solomon` 或 `rome` 分支上工作时先读对应的一份。
- [roadmap/handoff/2026-12-08/](roadmap/handoff/2026-12-08/)：2026-12-08 暂停时的快照。
  - `RESUME-PLAN.md`：恢复工作的顺序和控制用量的规则。
  - `STATUS-2026-12-08.md`：每条工作线的状态。
  - `SCOREBOARD.md`、`COPY-BAR.md`、`RIVAL-DATA.md`：记分表、宣传文案的达标条件和已有的对手数据。
  - `LEDGER.md`：负责人的决定记录。

## 目录

| 目录 | 内容 |
| --- | --- |
| [branches/](branches/) | 每个协议分支的范围说明，内容随分支更新 |
| [protocol/](protocol/) | 线上格式规范：[ROME-v1.md](protocol/ROME-v1.md)（Cuven Rome 第 1 版） |
| [design/](design/) | 单项设计：[UDP-TERM.md](design/UDP-TERM.md)（中继在「标准」模式终结 UDP） |
| [roadmap/](roadmap/) | 设计文档、规格和路线图，见下表 |
| [roadmap/handoff/](roadmap/handoff/) | 各工作线交给应用线和负责人的交接说明，每条线一份；`patches/` 是 tlab 线交接时附带的补丁，`tlab.md` 说明怎么应用 |
| [research/](research/) | 2026-12-08 之后的测量和审查记录（`solomon-*.md`、`rome-*.md`、`SOLOMON-*.md`）、暂停时的交接（`HANDOFF-*.md`）和最终测量的操作手册；`r18-rome-wip/` 是 R18 Rome 线未合并的四个原型补丁，`HANDOFF-rome.md` 和 `branches/ROME.md` 说明怎么应用 |

### roadmap/

| 文件 | 内容 |
| --- | --- |
| `PRINCIPLES.md`、`DECISIONS.md` | 所有者的长期原则和 ROADMAP16 的决定 |
| `ROADMAP16.md`、`SESSIONS.md`、`BRIEF8.md`、`REVIEWERS.md` | DESIGN12–15 的实施路线图、并行会话的分工、实现代理的规则和独立审查会话 |
| `DESIGN12-neural.md` – `DESIGN15-protocols.md` | 神经网络组件、隐私套件、抗检测和协议设计（v2） |
| `DESIGN17-accelerator.md`、`DESIGN18-field.md`、`DESIGN19-dominance.md` | 借鉴 Proton VPN Accelerator、与其他协议对照、全面领先计划 |
| `DESIGN20-rome.md`、`ROME-CLIENT.md` | Cuven Rome 的设计取舍和 core 中的客户端 |
| `ENVELOPE-V4.md`、`TCP-TERM.md`、`FQ-TUNNEL.md` | 封装 v4、中继终结 TCP、隧道内按流公平排队 |
| `SPEC10-speedtest.md`、`SPEC11-app.md`、`VISUAL11.md` | 应用的测速页、三页结构与设置、视觉规范 |
| `SECURITY-TUNNELCRACK.md`、`SPIKE-P9-native-quic.md`、`RESEARCH-R1-bootstrap.md` | 安全分析和技术调研 |
| `LEDGER-2026-12-W1.md` | 2026-11-30 至 12-07 一周的工作账本 |

## 其他目录里的说明

- [core/REGISTRY.md](../core/REGISTRY.md)：协商位、报文类型、补丁编号、标签和模块编号的登记表，`core/internal/registry` 的测试检查它与代码一致。
- [modules/README.md](../modules/README.md)：可更新模块的发布和签名密钥轮换。
- [scripts/lab/README.md](../scripts/lab/README.md)：对照测量矩阵。
- [core/shaping/README.md](../core/shaping/README.md)：报文大小整形的模型和训练。
- [core/testdata/personas/README.md](../core/testdata/personas/README.md)：浏览器指纹人格的验证状态。
- [tools/swiftcheck/README.md](../tools/swiftcheck/README.md)：在 Linux 上检查 Swift 代码。
- `core/internal/fieldlab/**/results/*/README.md`：每次实验室测量的结果说明。
