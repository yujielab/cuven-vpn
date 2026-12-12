# Location simulation (模拟定位): what wloc does, what Cuven can take, and a plan (SGT 2026-12-12)

Design only; nothing is built. The owner asked to add the simulated-location feature of
[ios151/wloc-ios-source](https://github.com/ios151/wloc-ios-source) "to give users more privacy". Read for this:
wloc 1.3 at `28f35ec`, go-ios at `ce32dae` (2026-11-20), Cuven at `db18835`. The decisions are in §8.

## 1. Short answer

- **What it protects.** The VPN changes only the IP address that apps and sites see. Apps with location permission
  read the device's position from Core Location (GPS, Wi-Fi, cell) whatever the VPN does. Location simulation makes
  Core Location report a chosen point to every app.
- **wloc's code cannot come in.** wloc is AGPL-3.0, with GPL-3.0 and StosVPN-licensed parts (§2.1).
- **wloc's no-pairing path never comes in**, in any form: it works by bundling Apple MFi accessory credentials into
  the app (§2.3).
- **Its pairing path can be rebuilt from MIT sources.** It has three parts: a one-time pairing, a loopback and a live
  developer session (§2.2). iOS runs one VPN at a time, so the loopback has to come from Cuven's own tunnel.
- **Recommended:** phase 0, a small opt-in loopback inside Cuven's tunnel. wloc's 「代理应用」 mode, made for proxy
  apps like Egern and ClashMi, then works while Cuven stays connected. Phase 1 (Cuven's own 模拟定位, run by the tunnel
  extension) is not being built: Claude declined it on 2026-12-12 (§6).

## 2. What wloc is

### 2.1 Licences

| Part | Licence | Origin |
|---|---|---|
| wloc as a whole (`LICENSE`) | AGPL-3.0 | |
| Base project | MIT | Roam Control |
| Virtual-accessory location injection | AGPL-3.0 | Reloc |
| NMEA sentences | GPL-3.0 | accessory-location |
| Loopback tunnel (`WlocTunnel/PacketTunnelProvider.swift`) | StosVPN License: MIT text, plus a prominent attribution, a "based on" statement, and no republishing of the whole project under a similar name | LocalDevVPN |
| Rust bridge `Native/RoamPairingFFI` | MIT (its `Cargo.toml`) | built on idevice `=0.1.68` (MIT) |

The licence ledger (`core/cmd/cuven-licenses/datasources.go`) says the project may not ship GPL, AGPL, LGPL,
share-alike or non-commercial material. Its test enforces that for data files. Code outside `core/vendor` (Swift,
Objective-C, Rust) isn't scanned at all, so there the rule rests on review. Either way, wloc's files stay out: copying
them would put the iOS app under AGPL-3.0, with its whole source owed to every user.

The same rule excludes porting from pymobiledevice3 (GPL-3.0) and libimobiledevice (LGPL-2.1). MIT sources are fine
with their notice: idevice, Roam Control upstream and go-ios (§5). The session that builds this works from those and
from observed protocol behaviour, not from wloc's files.

### 2.2 The pairing path (配对方案)

1. **Pairing, once.** The app plays a Mac. It listens on a TCP port and advertises `_remotepairing-pairable-host._tcp`
   with its host identity. The user turns on 开发者模式 (设置 › 隐私与安全性 › 开发者模式) and pairs from iOS Settings,
   and the iPhone connects to the app. Pair-setup takes a six-digit code that the app shows. On iOS 27 and later it can
   instead be a confirmation in Settings (「无码配对」). In that mode wloc accepts only connections from the device
   itself and stops listening after about 180 s. The result is a remote-pairing record.
2. **A loopback.** An app cannot connect to the device's own developer-service ports directly (wloc: 「iOS
   不允许应用直连本机的调试服务端口」). A packet tunnel routes one peer address, `10.7.0.1/32`. That is LocalDevVPN's
   convention, and wloc notes that StikDebug and other tools use the same address. The tunnel writes every packet back
   with the IPv4 source and destination swapped. Neither checksum changes, because both are one's-complement sums over
   the same 16-bit words. The device then sees a connection from `10.7.0.1` arriving on the tunnel interface.
3. **A live session.** The session runs these steps in order:
   - Browse `_remotepairing._tcp` for the device's port. The TXT `authTag`, an HMAC-SHA256 of `identifier` under an
     IRK from the record, ties the advertisement to the record.
   - Connect through `10.7.0.1`, pair-verify, and ask for a tunnel listener (`createListener`).
   - Open the TLS-PSK tunnel and run a userspace TCP over IPv6 inside it.
   - Do the RSD handshake, open DVT (instruments), and use its LocationSimulation channel: `set(lat, lon)` is sent
     again on every change and every 4 s, and `clear` on stop.

The simulated location holds only while that connection lives. When the app is suspended the connection stalls and the
location reverts. wloc keeps itself running with a `CLLocationManager` that never stops (3 km accuracy, background
updates, `UIBackgroundModes` `location`). It asks for 始终 permission so that iOS hides the background indicator. With
使用期间 it works too, with the blue bar.

wloc can take its loopback from three places:
- its own tunnel (「本机隧道」);
- LocalDevVPN, which it opens by URL scheme;
- a 「代理应用」: 「Egern、ClashMi 一类的代理应用本来就常驻运行」, set up with 「把 10.7.0.1 配成回环地址」.

Only in the last mode does it never open another app. iOS runs one VPN at a time, so the first two disconnect Cuven.

### 2.3 The no-pairing path (不配对方案): never

It presents the app to iOS as an MFi-authenticated iAP2 accessory that supplies NMEA positions (a fixed point only).
The app bundle must hold `certificate.p7b` (an Apple MFi certificate chain) and `identity.pk8` (its P-256 private
key), 「injected by CI, not committed」. The app signs iOS's MFi challenges with them. Apple issues those credentials to
licensed accessory makers, sealed in authentication chips. An app that ships them passes Apple's accessory
authentication with credentials that aren't ours to use. Cuven does not build this path in any phase.

## 3. What it means for users

**What they need:**
- 开发者模式;
- one pairing, on Wi-Fi (whether cellular alone works is open, §7);
- a recent iOS (the minimum version is open, §7). Cuven's deployment target is iOS 17.0, so the feature is gated by
  version.

**What the switch's ⓘ must say:**
- The point applies to the whole device: every app, Maps, 查找, and location shared with family.
- Nobody knows yet whether the location sent with an emergency call follows the simulation (§7). Until that is known,
  the text says it may, and stopping takes one tap.
- Some apps forbid simulated location (games, ride-hailing, clock-in) and may close accounts. The feature is for
  keeping one's own position private on one's own device.
- 开发者模式 lowers some of iOS's protections, and iOS warns about this when it is turned on.

**The pairing record is a credential.** It is what a paired Mac holds. A host with it, on the same network as the
iPhone, can use the developer services that a paired Mac uses over the network while 开发者模式 is on; location is
only one of them. So the record stays in the keychain, on this device only, and never goes into a backup or an
export. wloc exports it as `.mobiledevicepairing`, as `.plist` or as clipboard text; Cuven does not. 删除配置和密钥
deletes it.

## 4. Fitting it into Cuven

Facts the design rests on:
- **One VPN at a time.** The loopback must come from Cuven's tunnel, which is exactly what wloc's 「代理应用」 mode expects.
- **The packet path.** `schedulePacketRead` in `ios/Tunnel/PacketTunnelProvider.swift` hands what it reads to the
  例外网络 layer (`writeToBypass`) or to the engine (`writeToCore`). The shield and the 例外网络 layer already write
  synthesized packets back with `packetFlow.writePackets`. A step placed before that branch works whether or not the
  engine is attached. An engine restart leaves the routes installed (`readFromCore`), so it also survives relay
  reconnects.
- **Routes.** `TunnelNetworkPlan` keeps both default routes in the tunnel: a family without a tunnel address gets a
  random placeholder. So `10.7.0.1` enters the tunnel with no new route, unless it is excluded as local
  (`LocalNetworkGuard`).
- **Addresses are random per plan,** so a fixed address doesn't identify Cuven. Placeholders come from
  198.18.0.0/16; 198.19.0.0/16 belongs to the 例外网络 layer.
- **The extension isn't suspended while connected; the app is.** The extension's own sockets bypass its own tunnel.
- **Memory.** The packet tunnel extension has a 50 MB limit (README, DESIGN18 §2.4). 诊断 › 扩展资源 shows the
  footprint, the peak, the distance to the limit and the Go heap.
- **Messages.** `AppMessageRoute` carries the app's messages to the extension: ping, capture, exemptionSettings,
  notification, stats, activeTransport, privacy and switchProtocol. A new message lets a switch apply without
  reconnecting.
- **实验性功能** lists features under test, most of them off by default. Each one's ⓘ states the cost, what it can't
  do and what it keeps in memory.

Three designs:

**C. Loopback only (phase 0).** Cuven reflects `10.7.0.1` as wloc's 「代理应用」 mode expects, and the user runs wloc
(or a similar tool) as a separate app. Nothing of wloc's enters Cuven. wloc keeps its own costs, including its
location permission and its keep-alive.

**A. The app runs the session (wloc's split).** Cuven reflects as in C, and Cuven's app does the pairing and the
session. To keep the location while the user is in other apps, Cuven's app needs location permission and
`UIBackgroundModes` `location`. That means Cuven's first location permission, background location around the clock
(battery), and new privacy text.

**B. The extension runs the session.** The extension stays alive while connected, so the location holds whatever the
app does, with no location permission. Its own sockets bypass the tunnel, so it doesn't reflect: it is the peer.
- A userspace TCP/IP endpoint in the Go core (gVisor, already vendored) sits at a random reserved address and writes
  its packets to `packetFlow`.
- Packets for that address are diverted to it, the way the shield's packets go.
- The kernel sees what it sees with reflection: a peer on the tunnel interface.
- The session itself runs in the Go core.

| | C (phase 0) | A | B (phase 1) |
|---|---|---|---|
| Cuven code | about 150 lines of Swift, plus tests | large, plus a background-location keep-alive | largest: Go port, endpoint, app screens |
| Location permission in Cuven | none | 使用期间 or 始终, with background location | none |
| Location holds while Cuven's app is suspended | yes (wloc keeps itself alive) | only with background location | yes |
| Other apps can reach the device's services through Cuven | yes, while the switch is on | yes, during a session | no: nothing is reflected |
| Fixed address (a tell) | `10.7.0.1`, while on | yes | no: random per plan |
| Extension memory | no change | no change | to measure |
| Depends on a third-party app | yes | no | no |

**C's exposure, and what bounds it.** While reflection is on, any app on the device can reach the device's own
services at `10.7.0.1`, including the ones that refuse direct local connections. The address is routed, not on-link,
so this likely needs no 本地网络 permission. What those services answer without pairing is open (§7). Bounds:
- off by default;
- TCP only;
- never port 62078 (lockdownd). wloc's pairing path doesn't use it; tools that need lockdownd then don't work;
- reflection stands down when `10.7.0.1` is on-link or inside the plan's tunnel addresses.

## 5. Library for B

**go-ios** (MIT, `github.com/danielpaulus/go-ios`) has most of the chain in Go:
- the host side of remote pairing: pair-setup (SRP), pair-verify and `createListener` with the TCP or QUIC transport;
- the TLS-PSK tunnel (`ios/tunnel/tlspsk`, standard library only) and a gVisor userspace tunnel;
- RSD, XPC over HTTP/2, DTX, NSKeyedArchiver and `ios/instruments/location_simulation.go`.

Those packages come to about 10.3k lines without tests:

| Package | Lines |
|---|---|
| tunnel | 3579 |
| instruments | 1545 |
| dtx_codec | 1581 |
| nskeyedarchiver | 1478 |
| xpc | 857 |
| http and rsd.go | 706 |
| tlspsk | 469 |
| opack | 90 |

A port needs only part of them: the TCP/TLS-PSK transport (not QUIC), and only the location channel of instruments.
go-ios lacks the pairable-host role, where the iPhone pairs from its own Settings. That is new code, with idevice (MIT)
as the reference. The spike checks whether go-ios's pair-verify works unchanged against `_remotepairing._tcp` with a
record from that flow.

Port, don't import. go-ios's tunnel package also pulls in:
- quic-go v0.59.1, while Cuven replaces quic-go v0.66.0 with its fork in `core/third_party`;
- songgao/water, netlink, wintun and `x/sys/windows`;
- a gVisor pinned at 2024-04, while Cuven's is from 2026-09.

Ported files carry the MIT notice. Modules that come with them (the SRP package from tadglines/go-pkgs,
howett.net/plist, pierrec/lz4, google/uuid, Masterminds/semver) are vendored only after their licences are checked.
`scripts/gen-licenses.sh` then lists them on the licence page.

**idevice** (Rust, MIT) is what wloc uses, with `dvt`, `location_simulation`, `remote_pairing`, `rsd`, `rustcrypto`,
`tcp` and `tunnel_tcp_stack`. It is complete, the pairable host included, and wloc ships it for current iOS, iOS 27's
pinless pairing included. In Cuven it would add:
- a Rust toolchain and a second xcframework to CI;
- a second async runtime to the process;
- a licence pipeline for crates, since `cuven-licenses` reads only Go.

In the extension it would also need streams bridged from the Go netstack. It fits A better than B.

Recommendation: go-ios, ported, for B.

## 6. Plan

### Phase 0: a loopback for wloc's 「代理应用」 mode

- **`ios/Shared/LoopbackReflector.swift`** (new, pure). It reflects a packet only when all of these hold:
  - it is IPv4 with a well-formed header (IHL ≥ 5, total length within the buffer);
  - its destination is `10.7.0.1`;
  - it is TCP;
  - its destination port is not 62078.

  Reflecting swaps bytes 12–15 with 16–19 and changes nothing else.
- **`PacketTunnelProvider.schedulePacketRead`:** split those packets off before the 例外网络/engine branch, write them
  back (`AF_INET`), and count them for 诊断.
- **Standing down:** no reflection when `10.7.0.1` is in an on-link prefix (`LocalNetworkGuard`) or in the plan's
  tunnel addresses.
- **The switch:** in 「设置 › 通用 › 实验性功能」, off by default. It is a core-catalogue switch
  (`core/mobile/experimental_loopback.go`, id `loopback-reflect`), because that catalogue drives the page; it is
  implemented in the extension (an `engine` row the extension reads from `ExperimentalSet`'s result), saved in the
  profile's `experiments`, and takes effect on the next connection, like every other experiment. (Not a live
  `AppMessageRoute` toggle: that was the first sketch, but the page is core-driven and every other row is
  reconnect-to-apply; disconnecting the VPN stops the reflection at once.) Its ⓘ says:
  - what it does;
  - that while it is on, every app on the device can reach the device's own services at `10.7.0.1`, and the address
    is a tell;
  - how to use it with wloc's 「代理应用」 mode;
  - the location-simulation notes of §3.
- **Implemented as:** `ios/Shared/LoopbackReflector.swift` (the pure reflect/stand-down logic),
  `LocalNetworkGuard.Prefix.contains`, `ExperimentalStart.loopbackReflect`, the gate and hook in
  `PacketTunnelProvider` (`Session.loopbackReflect`, `schedulePacketRead`), `core/mobile/experimental_loopback.go`,
  and the README 实验性功能 entry. CI compiles and runs the iOS tests; the Go catalogue test and README sync run here.
- **Tests** (`ios/Tests`):
  - only the addresses change, and both checksums stay valid (the test recomputes them);
  - IPv6, other destinations, UDP, port 62078 and malformed headers pass through untouched;
  - the stand-down cases.
- **README:** an 实验性功能 entry. Cuven's 隐私说明 doesn't change: there is no permission, and nothing is collected.
- **Branch:** `ios/` is shared code (CLAUDE.md), so this goes on a branch from main and merges to main, and the commit
  message says so.
- **Device test** (on the owner's iPhone; CI can't run it).
  - Setup: Cuven connected in 标准 and in 高安全, each with and without 例外网络 and 阻止局域网访问; the switch on;
    wloc set to 「代理应用」. Pair, then start a session.
  - Pass:
    - the location holds across a relay reconnect and a change between Wi-Fi and cellular;
    - it stops when the switch goes off;
    - a connection to `10.7.0.1:62078` gets no answer.
  - Also check whether wloc's Bonjour discovery still finds the device with Cuven's routes, in particular with
    阻止局域网访问 on.

Exit: if the device test passes, the switch ships in the next IPA. Otherwise phase 0 stops there.

### Phase 1: Cuven's own 模拟定位 (design B), not being built

**Status (2026-12-12):** Claude declined to write Cuven's own location-simulation client, so no session should
start these steps. They stay as the record of what was weighed; only phase 0 is built.

1. **Spike on a device.** Build a throwaway version: the endpoint, plus a TLS-PSK and DVT session in the extension.
   - Read the footprint in 诊断 › 扩展资源. The bar: headroom no more than a few MB below today's; the owner sets the
     number.
   - Check that the device accepts a connection that the endpoint originates.
   - Check that the extension can advertise `_remotepairing-pairable-host._tcp` and accept the Settings connection.
     If it can, pairing needs no background-task workaround.
2. **`core/locsim`** (name open): the go-ios port of §5, plus the pairable host. Go tests use recorded exchanges,
   since CI has no device.
3. **Binding** in `core/mobile`: pair, start, update, stop and status, held by the extension.
4. **Tunnel:** the endpoint sits at a random host in 198.18.0.0/16 other than the interface placeholder, never
   on-link. Its packets are diverted the way the shield's are.
5. **App:** a 模拟定位 screen with:
   - a point picked on a map (MapKit). The map doesn't need the user's position, so there is no Core Location
     permission;
   - favourites, start and stop;
   - pairing, with 开发者模式 guidance, and deleting the pairing.
6. **Privacy:**
   - `NSBonjourServices` gains `_remotepairing-pairable-host._tcp` and `_remotepairing._tcp`, and
     `NSLocalNetworkUsageDescription` is reworded to cover pairing;
   - no location keys;
   - the privacy manifests don't change: coordinates never leave the device, though MapKit search goes to Apple, as
     in Maps;
   - `scripts/privacy-gate.sh` and 隐私说明 are updated.
7. **Licences:** the MIT notice for ported files; new modules go through `scripts/gen-licenses.sh`.

Size: roughly 5–8k lines of Go (port, host role, tests) and 1–2k of Swift, over several CI rounds. iOS builds only in
CI's macOS jobs, and pull requests run CI.

If the spike fails on memory, the fallback is design A, with the go-ios port in the app through gomobile (not Rust).
It needs the owner's explicit approval of background location.

## 7. Open, to check on a device

- The minimum iOS for pairing from the device's own Settings with a six-digit code (wloc: pinless from iOS 27).
- Whether 开发者模式 appears in Settings for a re-signed install that isn't development-signed.
- What lockdownd and remotepairingd answer an unpaired peer at the reflected address. This bounds C's exposure.
- Whether the location sent with an emergency call follows the simulation.
- Whether discovery works on cellular alone (wloc: 「5G 下没有本地链路，发现只会空转到超时」).

## 8. For the owner

1. **Phase 0** (an opt-in loopback for wloc's 「代理应用」 mode): build it? Recommended: yes. It is small, and it adds
   no licence, no permission and no data. Its cost is in its ⓘ: while it is on, other apps can reach the device's
   services, and the address is fixed.
2. **Phase 1** (Cuven's own 模拟定位 in the extension): not being built. Claude declined it on 2026-12-12 (§6).
3. **Not open:** wloc's code, which would put the iOS app under AGPL-3.0 against the licence rule, and the MFi path.
