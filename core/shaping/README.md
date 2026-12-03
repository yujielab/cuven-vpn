# 实验性神经网络包长整形（shaping）

`core/shaping` 为 Cuven Solomon 的 v3 封装提供一个**实验性**的 `cuventransport.SizePolicy`：用一个很小的多层感知机为每个封装选择填充后的总长度。默认关闭，只在 Cuven Solomon 协议的智能模式里由用户单独开启。

## 填充下限（ROADMAP16 W1，DESIGN12 U1 之前的过渡方案）

隧道中的 `Neural` 不再按真实长度询问网络：

1. 先按默认桶填充抽出这个封装的大小：能装下它的最小桶，或以 1/4 的概率取下一个装得下的桶。范围内没有桶时直接填到上限，而不是像默认策略那样随机加 0–32 字节（那会随真实长度变化）。
2. 再把网络当作「恰好是这个大小的 Data 封装、在长时间空闲之后发出」来询问，结果限制在 [抽出的大小, 上限] 内。

真实长度只进入第 1 步，封装类型和时钟完全不进入，所以报文大小只是默认桶填充结果（以及观察者本来就看得到的方向和报文上限）的随机函数：它透露的长度信息不会多于默认桶填充，最多就是确定的桶（`BucketFloor`）；任何报文都不会小于抽出的大小。`TestFloorExactLeak` 用精确分布检验这一上界，`TestFloorIsolation` 对所有长度穷举，`TestFloorProperty` 抽样 10^7 次。

代价是填充更多：在训练工具的合成 WireGuard 负载上（600 万个包，种子 1 和 5），上行填充占未填充字节的 57–59%，桶填充为 27–28%，原来的网络为 18.5%；由报文大小推断真实长度的条件熵从 1.21–1.22 比特（桶填充）升到 1.35–1.36 比特。按实际部署（只整形上行，下行仍为桶填充），在种子 1–6 的六组合成数据上，下文两种判别器中较强一种的准确率为 0.987–1.000（种子 1 为 0.987），不带下限的网络为 0.978–0.995，桶填充为 0.989–1.000（`train.TestFloorDeployedAccuracy`）：三者同样容易区分，下限换来的是长度信息的上界，不是更难识别。`Simulator.FlooredSize` 重放隧道中的策略；`Simulator.TargetSize` 仍是不带下限的网络本身，训练工具和模块用例用它评估模型。

## 它做什么，不做什么

- 只决定填充长度。加密、认证、防重放和线上格式都不依赖它；模型出错最多浪费带宽。结果始终落在 `[BucketFloor(minWire, maxWire), maxWire]` 内，且不超过 1452 字节；网络输出非有限值时直接用第 1 步抽出的大小。
- 不改变时序、包数和流量总量，这些仍由隧道内的 WireGuard 流量决定。
- 填充只能变长不能变短。比 Cuven 封装还小的目标包（WireGuard keepalive 封装为 79 字节，隧道内 IPv4 TCP ACK 为 127 字节）无法模仿。
- **对真实审查系统的效果未经验证。** 训练工具只衡量两种简单的、只看包长的判别器能否区分目标流量与整形后的流量。判别准确率降低不代表真实分类器（可能使用时序、流统计或主动探测）会被骗过。

## 内置模型是合成演示模型

`model/default.json` 由 `cmd/cuven-shaper-train` 在工具内置的**合成** QUIC 风格目标流量（为本工具编写的生成模型，不是任何应用的录制）和内置的合成 WireGuard 负载上训练。它不模仿任何真实应用；要做真实模仿，必须用你自己抓取的目标流量训练。

在 `core` 目录下可逐字节复现：

```sh
go run ./cmd/cuven-shaper-train -synthetic-target -seed 1 -out shaping/model/default.json
CUVEN_SHAPER_REPRODUCE=1 go test -run TestShippedModelIsReproducible ./cmd/cuven-shaper-train
```

该命令在留出数据（36,202 个目标包、36,286 个负载包、每类 750 个 32 包窗口）上的报告（不带下限的网络、两个方向都整形）：

| 策略 | 留出准确率 | 线性 | MLP | 平均填充 | 相对开销 |
| --- | --- | --- | --- | --- | --- |
| neural | 0.6847 | 0.6847 | 0.6653 | 74.76 B | 7.97% |
| bucket（默认桶填充） | 0.9993 | 0.9993 | 0.9987 | 37.13 B | 3.96% |
| none（不填充） | 1.0000 | 1.0000 | 1.0000 | 0 B | 0% |

留出准确率取两种判别器中较高者，0.5 表示无法区分。在这个合成目标上，神经策略比桶填充更难区分，开销约为后者两倍。合成目标的 ACK 刻意设在填充后的 WireGuard ACK 能达到的长度；真实 QUIC 的 ACK 常为 40–60 字节，用真实抓包时差距会更小。

## 用自己的抓包训练

目标流量可以是 CSV（`t_ms,dir,size`，`dir` 为 `up`（客户端到服务器）或 `down`，`size` 为 UDP 负载长度），也可以是经典 libpcap 文件（不支持 pcapng，先用 `editcap -F pcap` 转换），按服务器 UDP 端口区分方向。只需要包头，建议用小的抓包长度，例如：

```sh
tcpdump -i en0 -s 96 -w target.pcap udp port 443
go run ./cmd/cuven-shaper-train -target-pcap target.pcap -port 443 -seed 1 -out my-model.json
```

负载默认是内置的合成 WireGuard 流量，也可以用 `-workload-csv` 提供 Cuven 负载长度（`t_ms,dir,size[,kind]`，`kind` 为 `data`、`probe` 或 `probeack`）。相同的种子和输入得到相同的模型。模型文件只记录影响模型的参数，文件路径记为 `<file>`，不保存抓包中的地址；但模型本身反映了你流量的包长统计。

## 模型格式

JSON，`format` 为 `cuven-shaper-mlp`，`version` 为 1：`bins` 是 2–64 个包长区间的上界（最后一个为 1452），`layers` 是 1–4 个全连接层（隐藏层 tanh，输出层线性，每层至多 256 个单元，参数绝对值不超过 1000）。输入为最小封装长度所在区间（独热）、方向、封装类型、同方向前四个所选区间及到达间隔类别；隧道中的下限方案固定类型为 Data、到达间隔为最后一类，并以抽出的桶代替最小封装长度。`LoadModel` 拒绝未知字段、尾随数据和超过 1 MiB 的文件。

推理与训练共用输入编码和采样代码，并使用不含融合乘加的可移植 exp、log、tanh 实现，因此训练评估与线上推理对同一模型给出一致的结果。训练输出按设计在各架构上一致，目前只在 linux/amd64 上验证。

## 测试

```sh
cd core
go test -race ./shaping/... ./cmd/cuven-shaper-train/
go test -run '^$' -bench Neural ./shaping/
go test -run '^$' -fuzz FuzzReadPCAP -fuzztime 60s ./shaping/train/
```
