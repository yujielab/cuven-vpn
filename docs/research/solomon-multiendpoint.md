# Solomon multi-endpoint (备用服务器地址), SGT 2026-12-09

The cell is "relay IP blocked". Before this work Solomon had one relay endpoint, so blocking the relay's IP killed the
tunnel. The best rival is a sing-box urltest group over two servers.

## What it does

The code lives in core/wg/alternates.go, behind `wg.EnableAlternateRelays` (mobile experiment `alt-relay`, off by
default). A profile may carry one or two alternate relay endpoints. The link field is `ha`. Each alternate has the
same relay identity and keys as the primary at another address: a second IP on the same server, or a second server
that shares the key.

- **Detection.** The alternates join a reconnect race only when the primary gets no answer on any carrier. That
  means every primary address fails phase 1, or none wins phase 1 within max(800 ms, 10·SRTT), jittered ±25 %. A
  QUIC-only block is answered by TCP inside that window, so the session stays on the primary.
- **Probe rate.** At most one race dials the alternates in any ~10 s window. The window is taken only when the gate
  opens.
- **The move.** The WireGuard session and the inner addresses are kept.
- **No flapping.** A session never leaves a working carrier.
- **The return.** When the alternate in use fails, the next race tries it first and the primary right behind it. A
  new start always begins on the primary.
- **Raw UDP.** Alternates are not used with the raw UDP carrier, because its phase 1 gives no answer to watch.

## Result (in process, n=10)

The relay listens on 127.0.0.1 and 127.0.0.2, on one port, each address behind a UDP forwarder that can blackhole it.
The primary is blackholed mid-session. The measure is the time to the first inner response via the alternate.

| Row | Median | Range |
|---|---|---|
| solomon-all (备用服务器地址 + 封锁快速切换) | 2.42 s | 2.20–2.52 s |
| solomon (备用服务器地址 alone) | 3.08 s | 2.84–3.16 s |
| sing-box urltest, 2 servers (reused from archive 22c48cd8) | ~97 s (block at a random phase) | bound ~187 s |

Each block cost one alternate probe. Most of Solomon's time is the existing stall detection (about 3 s, or 0.5 s
floor with 封锁快速切换), then the 0.8 s detection window. The move itself takes about 2 ms. To reproduce:
`scripts/lab/final-ipblock.sh OUT`.

## Field check still needed

The second-IP case must be checked on a real host with two IPs. UDP replies must leave from the secondary IP that the
client dialed.

- The relay listens on the wildcard address (`-listen :PORT`).
- quic-go replies from a packet's destination address through IP_PKTINFO, on an OOB-capable conn. The Mirage QUIC
  wrapper implements ReadMsgUDP, so this should hold.
- The lab never exercises it: the in-process cell uses forwarders on loopback.

How to check:
1. Add the second IP to the NIC.
2. Install with `--extra-address`.
3. From a client, connect to the second IP while the first is blocked (for example, with an nftables drop rule on the
   client side).
4. Confirm with `tcpdump -ni any udp port PORT` on the server that the replies' source is the second IP.

Run the same check for TCP. TCP is per connection, so it should hold.

## Deployment

- **Owner:** supplies the second addresses and re-issues the codes (`--extra-address`, then `cuvenctl code show` or
  `add-client`).
- **iOS:** the app parses `ha` and passes it to the engine (`setAlternateEndpoints`). An app built before `ha` rejects
  any code that carries it, so codes with `ha` go out only after the app that reads them ships.
