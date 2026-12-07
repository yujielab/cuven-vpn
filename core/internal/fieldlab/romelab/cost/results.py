#!/usr/bin/env python3
"""Builds the two results files of package E from the cells' raw JSON."""
import json, os, re, statistics, math

S = '/tmp/claude-0/s/159764942732/scratchpad/'
OUT = S + 'out/'
RES = '/home/user/cuven-vpn/core/internal/fieldlab/romelab/results/'
os.makedirs(RES, exist_ok=True)


def load(name, base=OUT):
    try:
        return json.load(open(base + name))
    except FileNotFoundError:
        return None


T = [0, 12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228]


def ci(v, d=2):
    if not v:
        return '—'
    m = statistics.mean(v)
    if len(v) == 1:
        return f'{m:.{d}f} (n=1)'
    h = T[len(v) - 1] * statistics.stdev(v) / math.sqrt(len(v))
    return f'{m:.{d}f} [{m-h:.{d}f}, {m+h:.{d}f}]'


def ansi(s):
    return re.sub(r'\x1b\[[0-9;]*m', '', s)


header = open(OUT + 'header.md').read()
rows_text = header.split('Rows:\n\n')[1].split('\nCommit ')[0]
commit = 'Commit ' + header.split('\nCommit ')[1].replace('+dirty', ' (the lead\'s commit; the cells\' code is this package, committed on top of it)')
# The shared Config() text names the lab flag for every Rome row; the egress-policy row runs without it.
rows_text = rows_text.replace(
    "- **rome-bbr-egress-policy**: Cuven Rome", "- **rome-bbr-egress-policy** (as rome-bbr but WITHOUT -rome-lab-allow-private, whatever the generated text below says: Rome's egress policy is on, as in production): Cuven Rome")
commit = commit.replace('romelab.test (origin and driver roles)', 'cost.test (this package: origin, driver and helper roles; final build)')


def row_lines(names):
    out = []
    for line in rows_text.strip().split('\n'):
        m = re.match(r'- \*\*([^*]+)\*\*', line)
        if m and m.group(1) in names:
            out.append(line)
    return '\n'.join(out)


# ---------------------------------------------------------------- behaviors
logs, egress, udp, idle, limits = load('logs.json'), load('egress.json'), load('udp.json'), load('idle.json'), load('limits.json')
egress_fix = load('egress.json', S + 'out-fix/')
b = []
w = b.append


def quote(text):
    return '```\n' + ansi(text).strip() + '\n```\n'


w(open(S + 'behaviors-summary.md').read())

w('## 1. Server logs at default settings\n')
w('One TCP flow (a request to the lab origin at `10.201.0.2:18000`) and one UDP flow (5 datagrams of 100 bytes to an echo at '
  '`10.201.0.2:9999`, all echoed through both proxies) from the client at `10.201.0.1`; then the server was stopped and its whole '
  'output read. Neither server was given any log option: the Rome relay ran with the flags in the row description, Hysteria 2 with '
  'the configuration below (its default level is `info`).\n')
w('| What the log holds | Rome relay | Hysteria 2 server |\n|---|---|---|\n'
  '| The client\'s address | no | **yes**: `"addr": "10.201.0.1:49164"` on connect, on disconnect and on every logged error |\n'
  '| The user or credential | no | the auth id: `"id": "user"` (password auth gives every client the id `user`; with `userpass` it is the user\'s name). The password itself is not logged |\n'
  '| The destination of the TCP flow that worked | no | no |\n'
  '| The destination of the UDP flow that worked | no | no |\n'
  '| The destination of a request that failed | no (five refused TCP flows and three refused UDP flows in cell 2 left no line) | **yes**, with the client\'s address: `"reqAddr": "api.hy2.io:443"` |\n')
for r in logs:
    w(f"**{r['Row']}**, the server's whole log:\n")
    w(quote(r['ServerLog']))
w('The Rome relay printed its six start-up lines and nothing else: no line per connection, session or flow. The same holds for the '
  'relay\'s logs in cell 2 (refused destinations) and cell 6 (a refused session, a disabled user, a reload): the only further lines '
  'there are the reload\'s own, which carry a count of users and the file\'s digest (quoted in cell 6).\n')
w('The Hysteria 2 line with a destination is not one of the test\'s flows: the official client asks `api.hy2.io:443` for updates '
  'through its own tunnel when it starts (the update check is on unless `disableUpdateCheck` is set). The lab has no DNS, so the '
  'server could not resolve the name and logged the failure at `WARN` with the client\'s address and the destination. On a real '
  'server that request would succeed and leave no line; any request that fails would leave one like it. Successful requests are '
  'logged only at the `debug` level, which was not on.\n')

w('## 2. Default egress\n')
w('In the server namespace: listeners on TCP 7001 and 80 and a UDP echo on 9999, on every address; a second interface `prv0` with '
  '`192.168.77.1/24` and a third `md0` with `169.254.169.254/32` (TUN devices; this kernel has no `dummy` type). Each destination '
  'was asked for once through each proxy, by SOCKS5 CONNECT (TCP) or by 3 datagrams of 64 bytes (UDP). A listener answers '
  '`reached <its address> from <the peer>`; "reached" below means that line (or an echo) came back through the proxy.\n')
w('| Destination | Rome, egress policy on (the default) | Rome with the lab flag `-rome-lab-allow-private` (control) | Hysteria 2, default configuration |\n|---|---|---|---|\n')
for i, p in enumerate(egress[0]['Probes']):
    cells = []
    for r in egress:
        q = r['Probes'][i]
        if q['Reached']:
            cells.append('**reached**' + (f" ({q['Data']})" if 'datagrams' in q['Data'] else ''))
        else:
            ev = json.loads(q['Event']) if q.get('Event') else {}
            if 'reason' in ev:
                cells.append('refused: `' + ev['reason'].replace('flow: ', '') + '`')
            elif 'status' in ev:
                cells.append(f"refused: `ROME_UDP_STATUS` status {ev['status']}, error {ev['error']} (`destination_ip_prohibited`); {q['Data']}")
            else:
                cells.append(f"not reached: SOCKS5 reply {q['SOCKSReply']} {q['Err']}")
    w(f"| {p['Target']} `{p['Addr']}` | " + ' | '.join(cells) + ' |\n')
w('\nRome with its policy on refused all eight: every TCP flow got HTTP status **403** with `Proxy-Status: rome; '
  'error=destination_ip_prohibited` (the lab client logs the status and the header in its `flow_failed` event; its SOCKS5 side had '
  'already answered success, as it always does, and then closed the connection), and every UDP flow got `ROME_UDP_STATUS` 403 with '
  'error 2. `localhost` was refused after the server resolved it. Hysteria 2 with its default configuration (no ACL, no outbound '
  'rules) reached all eight: a client of that server can talk to services on the server\'s loopback, on its private network and '
  'to the metadata address. Hysteria 2 has an ACL feature that can block these; it is not on by default and tlab\'s configuration, '
  'taken from the getting-started documentation, does not set it. That was not measured here.\n')
w('The control row shows the listeners were reachable and that the lab flag is what the other Rome rows of this lab run with. In it, '
  'one of the three datagrams to `192.168.77.1` was not echoed, in both runs of the cell (2 of 3; the other UDP destinations 3 of '
  '3, Hysteria 2 3 of 3). Not investigated.\n')
w('**A defect found here, fixed in its own commit.** In the control row the relay answered a UDP flow that opened with '
  '`ROME_UDP_STATUS` status 200 and error **7** (`destination_unavailable`); ROME-v1 §7.1 says 200 goes with error 0. '
  '`romeUDPError("")` fell through to its default. The fix (`cuventransport/rome_egress.go`, test '
  '`TestRomeUDPErrorCodes`) makes it 0. Before: `' + json.dumps(json.loads(egress[1]['Probes'][5]['Event']), sort_keys=True) + '`. After, the same cell with '
  'the fixed relay (SHA-256 `833116bcd19c5166c2b344576ea6144f589f4e8e0ae87881eafca90ae2c46eb6`): `'
  + json.dumps(json.loads(egress_fix[1]['Probes'][5]['Event']), sort_keys=True) + '`; the eight refusals and the reached '
  'destinations were the same. The lab client only logs the code, so no measurement here depends on it; every other cell ran the '
  'relay built by `setup.sh` at the lead\'s commit.\n')

w('## 4. UDP per-packet overhead\n')
w('200 datagrams of each size, 10 ms apart, from the client namespace to the UDP echo at `10.201.0.2:9999` (Rome: the lab '
  'client\'s `-udp` forwarder; Hysteria 2: SOCKS5 UDP ASSOCIATE on its client), on the clean 20 Mbit/s 80 ms path, after a 6 s '
  'settle. The bridge recorded the IP length of every client-to-server packet. "Carrier packets" are the packets long enough to '
  'hold the payload (payload + 28 or more); the overhead is their IP length minus the payload, so it **includes the 28 bytes of '
  'IP and UDP headers** that any UDP packet has.\n')
w('| Row | payload | echoed | carrier packets: IP length × count | overhead per datagram (IP length − payload) | of which above IP+UDP | all client packets in the series (with acknowledgements and pings) |\n|---|---|---|---|---|---|---|\n')
for r in udp:
    for s in r['Series']:
        sizes = ', '.join(f"{k} × {v}" for k, v in sorted(s['CarrierSizes'].items(), key=lambda kv: -kv[1]))
        w(f"| {r['Row']} | {s['Size']} | {s['Got']}/{s['Sent']} | {sizes} | {s['Overhead']} | {s['Overhead']-28} | {s['UpPackets']} packets, {s['UpBytes']} bytes |\n")
w('\n| Row | largest payload carried in one packet | the next byte | 1472 | 2000 | 4000 |\n|---|---|---|---|---|---|\n')
for r in udp:
    lg = r['Large']
    f = lambda p: f"{p['Got']}/{p['Sent']} echoed, {p['OnePacket']} in one packet"
    w(f"| {r['Row']} | **{r['MaxOnePacket']}** | {lg[0]['Size']}: {f(lg[0])} | {f(lg[1])} | {f(lg[2])} | {f(lg[3])} |\n")
w('\nRome adds 26 bytes to a datagram on top of IP and UDP (54 in all), the same at every size. Hysteria 2 adds 47 (75 in all) at 64 '
  'and 512 bytes. At 1200 bytes Hysteria 2\'s packets were 1302 bytes for 195 of the 200 datagrams (overhead 102) and 1248 for '
  'five (which cannot hold 1200 bytes plus the 47 of the smaller sizes, so part of those datagrams travelled in another packet). '
  'This is consistent with Hysteria 2 splitting a 1200-byte message into two fragments, each with its own header, and QUIC putting '
  'both in one packet most of the time; the split itself was not decoded here.\n')
w('Largest payload in one packet: Rome 1441 bytes (a 1495-byte IP packet on the 1500-byte path), Hysteria 2 1365 bytes. Both are '
  'after path-MTU discovery had finished (the 6 s settle and the series before); earlier in a connection the limit is lower, '
  'which was not measured. Neither proxy drops a larger datagram: both delivered 1472, 2000 and 4000 bytes, in more than one '
  'packet (Rome sends a datagram that does not fit as a capsule on the session stream, so it is then delivered reliably and in '
  'order; Hysteria 2 fragments). Three stray long packets in Hysteria 2\'s 64-byte series (1429, 1454 and 1467 bytes, once each) '
  'are counted as carriers by the rule above and are not datagrams of the test; they look like path-MTU probes.\n')

w('## 5. Idle packets\n')
w('A session on the clean 20 Mbit/s 80 ms path, one request to the origin to prove it works, 5 s of pause, then every packet on '
  'the bridge counted for 60 s; one more request afterwards to prove the session was still alive (all were). n = 2 per row (seeds '
  '6000 and 6001), all ten sessions at the same time.\n')
w('| Row | packets up (client → server), per run | packets down | bytes up (IP) | bytes down | still alive after |\n|---|---|---|---|---|---|\n')
labels = {'hysteria2-bbr': 'Hysteria 2 (defaults)', 'rome-bbr': 'Rome, lab client defaults (`-ping 1s -dead-after 3s`)',
          'rome-bbr-ping10s': 'Rome, `-ping 10s -dead-after 25s`', 'rome-bbr-pad2': 'Rome, padding 2, `-ping 1s`',
          'rome-bbr-pad2-ping10s': 'Rome, padding 2, `-ping 10s -dead-after 25s`'}
for name, label in labels.items():
    rs = sorted([r for r in idle if r['Row'] == name], key=lambda r: r['Run'])
    j = lambda k: ', '.join(str(r[k]) for r in rs)
    ok = 'yes' if all(not r.get('Err') for r in rs) else '; '.join(r.get('Err', '') for r in rs)
    w(f"| {label} | {j('UpPackets')} | {j('DownPackets')} | {j('UpBytes')} | {j('DownBytes')} | {ok} |\n")
w('\nWith the lab client\'s default of one ping a second Rome is the chattiest: about 120 packets up and 61 down a minute (a ping '
  'up, a pong down and an acknowledgement up, each second), against Hysteria 2\'s 12 to 14 up and 9 to 10 down (QUIC keep-alives '
  'about every 10 s). With `-ping 10s -dead-after 25s` Rome sends 16 to 18 up and 14 to 16 down: a little more than Hysteria 2, '
  'not less. The ping interval is the client\'s choice, and it is also how fast the client notices a dead path (`-dead-after`), '
  'which package C measures; the product client\'s interval is not decided here. Bytes are similar in all rows (4 to 8 kB a minute '
  'each way) because a few long packets (path-MTU probes, by their size and timing; not decoded) fall inside the minute in every '
  'row. Padding level 2 roughly doubled Rome\'s downlink bytes with 1 s pings (4.0 → 8.1 kB) and added 3 to 5 % with 10 s pings; it '
  'did not add packets.\n')

if limits:
    w('## 6. Rome\'s per-user limits\n')
    w('Row `rome-bbr` on the clean 20 Mbit/s 80 ms path. The limits are options on the user\'s line of the `-rome-users` file; the '
      'cell rewrites the line and sends the relay SIGHUP.\n')
    w('### `rate=` (the user\'s downlink in bytes per second)\n')
    w('A fresh session after the reload, then a download measured for 20 s after 5 s of warm-up (the stock bulk job, inner sender '
      'cubic). n = 3 per rate (seeds 7000–7002).\n')
    w('| `rate=` | the limit in Mbit/s | measured goodput Mbit/s, mean [95 % CI] | runs | measured / limit |\n|---|---|---|---|---|\n')
    rates = []
    for r in limits['Rate']:
        if r['RateBytesPerSecond'] not in rates:
            rates.append(r['RateBytesPerSecond'])
    for rate in rates:
        rs = [r for r in limits['Rate'] if r['RateBytesPerSecond'] == rate]
        good = [r['Mbit'] for r in rs if not r.get('Err')]
        errs = [r['Err'] for r in rs if r.get('Err')]
        ratio = f"{statistics.mean(good)/(rate*8/1e6):.3f}" if rate and good else '—'
        w(f"| {'none' if rate == 0 else rate} | {'—' if rate == 0 else f'{rate*8/1e6:g}'} | {ci(good, 2)} | "
          f"{', '.join(f'{x:.2f}' for x in good)}{'; failed: ' + '; '.join(errs) if errs else ''} | {ratio} |\n")
    w('\nThe goodput sat 0.1 to 0.7 % under the stated rate at 10, 5 and 1 Mbit/s. The limit counts bytes the relay writes to the '
      'user, so goodput a little under it is what the framing predicts.\n')
    w('### A user disabled or removed while downloading\n')
    w('A download runs for 8 s; then the user\'s line gets `disabled`, or the line is removed, and the relay gets SIGHUP. Time is from '
      'sending the signal to the last byte the download received in the client namespace (the path adds 40 ms one way).\n')
    w('| Change | SIGHUP → last downloaded byte, ms, per run | mean [95 % CI] | the download | a new request on the same client afterwards | what the client then gets when it reconnects |\n|---|---|---|---|---|---|\n')
    for how in ['disabled', 'removed']:
        rs = [r for r in limits['End'] if r['How'] == how]
        ms = [r['DownloadEndsMs'] for r in rs if r['DownloadEndsMs']]
        ended = all('of 1073741824 bytes' in r['DownloadErr'] or 'reset' in r['DownloadErr'] or 'EOF' in r['DownloadErr'] for r in rs)
        newflow = 'fails (no answer within 40 s)' if all(r['NewFlow'].startswith('fails') for r in rs) else '; '.join(sorted(set(r['NewFlow'] for r in rs)))
        ev = sorted(set(json.loads(l).get('err', l) for r in rs for l in r['Events'].split('\n') if 'attach_failed' in l))
        w(f"| user {how} | {', '.join(f'{x:.0f}' for x in ms)} | {ci(ms, 0)} | {'ended early in every run' if ended else '; '.join(('ended early' if r['DownloadEndsMs'] else '**' + r['DownloadErr'] + '**') for r in rs)} | {newflow} | {'; '.join('`'+e.strip()+'`' for e in ev)} |\n")
    w('\nIn 5 of the 6 runs the download ended at the reload: its last byte arrived about 0.1 s after the signal, of which 0.04 s '
      'is the path. **In the first `removed` run the download had not ended 60 s after the signal.** The follow-up cell below '
      'shows what that was: the relay had ended the session, and the lab client was holding the driver\'s connection open. '
      'The lab client then tried to log in again about every 0.7 s and was refused each time with the answer an '
      'unauthenticated request gets (HTTP 405 from the decoy site, no `Proxy-Status`). The cell\'s second figure, the last long '
      'server-to-client packet (`LastDownPacketMs` in the JSON), is not a measure of the flow\'s end: the handshakes of those '
      'refused logins also carry long packets, so it tracks the retries. It is in the JSON and not used.\n')
    rb, ra = load('removed.json'), load('removed.json', S + 'out-lc/')
    w('### The removal repeated: relay or client? (follow-up)\n')
    w('The removal was repeated 10 times (seeds 7100–7109) with two more readings per run: the relay\'s reload line, and the IP '
      'bytes the server sent between 2 s and 10 s after the signal (a 20 Mbit/s download would be about 20 MB in that window). '
      'Then the same 10 runs with a fixed lab client.\n')
    w('| Lab client | runs | reload applied (`reloaded … 0 Rome user(s)`) | server bytes in the 8 s window, min–max | driver\'s download ended | SIGHUP → last byte ms, mean [95 % CI] | driver\'s connection still open after 15 s |\n|---|---|---|---|---|---|---|\n')
    for label, rs in [('as built by `setup.sh` at the lead\'s commit', rb), ('with the fix (SHA-256 `de34e77c62f958741cd451b7dcfb73aa0786fe01c1760d3805a3e2d73397f2d8`)', ra)]:
        ended = [r for r in rs if r['DriverEnded']]
        by = [r['DownBytes2to10s'] for r in rs]
        w(f"| {label} | {len(rs)} | {sum('0 Rome user(s)' in r['Reload'] for r in rs)} of {len(rs)} | {min(by)}–{max(by)} | {len(ended)} of {len(rs)} | {ci([r['DownloadEndsMs'] for r in ended], 0)} | **{len(rs)-len(ended)} of {len(rs)}** |\n")
    w('\n**The relay ended the session in 20 of 20 runs.** Every reload applied, and in every run the server sent 26 to 27 kB in the '
      '8 s window, which is the handshakes of the client\'s refused logins (about 12 of them), not a download. What was "still '
      'running" in 3 of 10 runs (and in 1 of 3 above) was only the lab client\'s local connection to the download driver: no bytes '
      'arrived on it. The cause is in the lab client: a resumable flow that sees its session lost before its own stream error waits '
      'for the session to resume, and when every new login is refused it waits for ever (in those runs the client logged `lost` and '
      'no `flow_failed`). So this is not a defect of the relay\'s `ApplyUsers` or `close`, and it is not the cell\'s doing either '
      '(no reload failed).\n')
    w('**Fixed in its own commit** (`cmd/cuven-rome-labclient/session.go`): when the server answers a login with a refusal, the '
      'client ends the flows that were waiting for a resume. With it the download ended in 10 of 10 runs. The lab client has no '
      'unit-test harness; `TestRemoved` in this package is the test (3 of 10 left open before, 0 of 10 after). All other cells of '
      'this file ran the unfixed lab client; none of them depends on this path. The product client needs the same rule.\n')
    w('### `sessions=N`\n')
    w('The row\'s client holds one session. With `sessions=N` set and reloaded, two more lab clients with the same key were started '
      'one after the other, each given 3 s, then one request through each.\n')
    for s in limits['Sessions']:
        w(f"**`sessions={s['Limit']}`**\n")
        for c in s['Clients']:
            w('- ' + ansi(c).replace('\n', ' ') + '\n')
        w('')
    w('The relay\'s whole log of the `sessions=1` run (start-up and reload lines only; no address, user or destination):\n')
    w(quote(limits['Sessions'][0]['RelayLog']))
else:
    w('## 6. Rome\'s per-user limits\n\nNot in this file yet: the cell is running.\n')

w(open(S + 'behaviors-method.md').read())
w('## Rows, commit, binaries\n')
w(row_lines(['rome-bbr', 'rome-bbr-egress-policy', 'rome-bbr-pad2', 'rome-bbr-ping10s', 'rome-bbr-pad2-ping10s', 'hysteria2-bbr']) + '\n')
w(commit)
open(RES + '2026-12-06-behaviors.md', 'w').write(re.sub(r'\|\n\n(?=\|)', '|\n', '\n'.join(b)))
raw = {'removed_repeat_before_fix': load('removed.json'), 'removed_repeat_after_labclient_fix': load('removed.json', S + 'out-lc/'), 'logs': logs, 'egress': egress, 'egress_after_udp_status_fix': egress_fix, 'udp': udp, 'idle': idle, 'limits': limits}
for r in raw['egress'] + (raw['egress_after_udp_status_fix'] or []):
    r['ServerLog'] = ansi(r['ServerLog'])
json.dump(raw, open(RES + '2026-12-06-behaviors.md.json', 'w'), indent=1, ensure_ascii=False)

# ---------------------------------------------------------------- cost
cpu, pad = load('cpu.json'), load('padding.json')
pad_hy = load('padding.json', S + 'out-hy/')
if pad_hy:
    pad = [dict(r, Row='hysteria2-bbr (first pass, beside other cells)') if r['Row'] == 'hysteria2-bbr' else r for r in pad] + [dict(r, Row='hysteria2-bbr') for r in pad_hy]
cpu1, pad1 = load('cpu.json', S + 'pass1/'), load('padding.json', S + 'pass1/')
cpu_turbo = load('cpu.json', S + 'out-turbo/')
if cpu_turbo:
    i = max(k for k, r in enumerate(cpu) if r['Row'] == 'rome-turbo') + 1
    cpu = [dict(r, Row='rome-turbo (first try: 2 of 5 void)') if r['Row'] == 'rome-turbo' else r for r in cpu]
    cpu = cpu[:i] + [dict(r, Row='rome-turbo (rerun of the row)') for r in cpu_turbo] + cpu[i:]
c = []
w = c.append
w(open(S + 'cost-summary.md').read())


def good(rs):
    return [r for r in rs if not r.get('Err') and not r.get('Void')]


def bad(rs):
    out = [f"run {r['Run']}: {(r.get('Err') or '') + (r.get('Void') or '')}".strip() for r in rs if r.get('Err') or r.get('Void')]
    return '; '.join(out) if out else 'none'


def names(data):
    out = []
    for r in data:
        if r['Row'] not in out:
            out.append(r['Row'])
    return out


if cpu:
    w('## 3. CPU and memory\n')
    done = len(cpu)
    w(f'Clean 100 Mbit/s 20 ms path; each run is one download of 250 000 000 bytes from the lab origin through the proxy (inner '
      f'sender cubic), on a fresh bridge, origin and session; seeds 5000–5004; nothing else running on the machine. CPU is utime + '
      f'stime of the process (all threads) from `/proc/<pid>/stat`, read just before the download and just after, divided by the '
      f'bytes downloaded in GB (10⁹ bytes). Peak RSS is `VmHWM` at the end. {done} runs are in this file' + ('.' if done >= 25 else ' (**the cell is still running**: rows missing below have not run yet).') + '\n')
    w('**Linux lab figures on a 4-CPU cloud VM, not a phone\'s. "Client" for Rome is the lab client, not the product client.**\n')
    w('| Row | n | goodput Mbit/s | server CPU s/GB | client CPU s/GB | server peak RSS MiB | client peak RSS MiB | failed or void runs |\n|---|---|---|---|---|---|---|---|\n')
    for name in names(cpu):
        rs = [r for r in cpu if r['Row'] == name]
        g = good(rs)
        col = lambda k, d: ci([r[k] for r in g], d)
        w(f"| {name} | {len(g)} | {col('Mbit',1)} | {col('ServerCPUPerGB',1)} | {col('ClientCPUPerGB',1)} | {col('ServerPeakRSSMiB',1)} | {col('ClientPeakRSSMiB',1)} | {bad(rs)} |\n")
    w('\nMean [95 % CI, Student\'s t]. A void run is one where the bridge itself delivered late (the harness\'s rule: p99 lag over 500 µs, or '
      'more than 0.1 % of packets over 5 ms late); it is listed, not counted. The turbo row was run again whole because two of its '
      'five runs were void; both sets are shown and the summary quotes the rerun.\n')
    w('The same runs, the wire side (every IP packet either end put on the bridge during the download):\n')
    w('| Row | wire bytes down / payload bytes | wire bytes both ways / payload bytes | packets up per packet down |\n|---|---|---|---|\n')
    for name in names(cpu):
        g = good([r for r in cpu if r['Row'] == name])
        w(f"| {name} | {ci([r['DownOverhead'] for r in g],4)} | {ci([r['TotalOverhead'] for r in g],4)} | "
          f"{ci([r['Wire']['UpPackets']/r['Wire']['DownPackets'] for r in g],3)} |\n")
    w('')
if pad:
    w('### CPU at 20 Mbit/s (from cell 7\'s runs)\n')
    w('Cell 7\'s downloads (75 000 000 bytes on the clean 20 Mbit/s 80 ms path, n = 3) were read the same way. The three Rome rows '
      'ran while the limits cell ran beside them; Hysteria 2\'s kept runs ran alone. CPU time is per process, so the neighbour '
      'matters less than for goodput, but the rows were not run under the same load: read the difference between the protocols '
      'here as indicative.\n')
    w('| Row | n | server CPU s/GB | client CPU s/GB | server peak RSS MiB | client peak RSS MiB |\n|---|---|---|---|---|---|\n')
    for name in names(pad):
        g = good([r for r in pad if r['Row'] == name])
        if g:
            col = lambda k, d: ci([r[k] for r in g], d)
            w(f"| {name} | {len(g)} | {col('ServerCPUPerGB',1)} | {col('ClientCPUPerGB',1)} | {col('ServerPeakRSSMiB',1)} | {col('ClientPeakRSSMiB',1)} |\n")
    w('')
    w('## 7. Wire overhead of a download\n')
    w('Clean 20 Mbit/s 80 ms path; each run is one download of 75 000 000 bytes (about 31 s), fresh bridge, origin and session; '
      'seeds 5000–5002; n = 3. Wire bytes are the IP lengths of every packet each end put on the bridge from just before the '
      'download to just after (data, acknowledgements, pings, retransmissions and padding; a packet the bottleneck queue later '
      'dropped still counts, it was sent). Payload is the 75 000 000 bytes the client received.\n')
    w('| Row | n | goodput Mbit/s | wire bytes down / payload | wire bytes both ways / payload | overhead both ways | packets up per packet down | failed or void runs |\n|---|---|---|---|---|---|---|---|\n')
    for name in names(pad):
        rs = [r for r in pad if r['Row'] == name]
        g = good(rs)
        tot = [r['TotalOverhead'] for r in g]
        label = {'rome-bbr': 'rome-bbr (padding 0)', 'rome-bbr-pad1': 'rome-bbr, padding 1', 'rome-bbr-pad2': 'rome-bbr, padding 2'}.get(name, name)
        w(f"| {label} | {len(g)} | {ci([r['Mbit'] for r in g],2)} | {ci([r['DownOverhead'] for r in g],4)} | {ci(tot,4)} | "
          f"{(statistics.mean(tot)-1)*100:.2f} % | {ci([r['Wire']['UpPackets']/r['Wire']['DownPackets'] for r in g],3)} | {bad(rs)} |\n" if g else
          f"| {label} | 0 | — | — | — | — | — | {bad(rs)} |\n")
    w('')
w(open(S + 'cost-method.md').read())
if cpu1:
    w('### The first pass, stopped\n')
    w('(A second pass was cut off after 4 runs by a restart of the session\'s worker; it is in the JSON as `cpu_interrupted_pass`. The figures above are the third pass, complete and alone.) '
      'The first pass of cell 3 ran while cells 4, 5, 6 and 7 ran beside it on the same four CPUs. The bridge lagged, runs went void, '
      'and the pass was stopped after 17 runs; cell 7\'s first three runs were all void for the same reason. The figures above are '
      'from the second pass, run alone. The first pass\'s runs are in the JSON under `cpu_first_pass_concurrent` and '
      '`padding_first_pass_concurrent`, for the record:\n')
    w('| Row | runs | void or failed | server CPU s/GB (kept runs) | client CPU s/GB (kept runs) |\n|---|---|---|---|---|\n')
    for name in names(cpu1):
        rs = [r for r in cpu1 if r['Row'] == name]
        g = good(rs)
        w(f"| {name} | {len(rs)} | {len(rs)-len(g)} | {ci([r['ServerCPUPerGB'] for r in g],1)} | {ci([r['ClientCPUPerGB'] for r in g],1)} |\n")
    w('')
w('## Rows, commit, binaries\n')
w(row_lines(['rome-newreno', 'rome-bbr', 'rome-turbo', 'rome-bbr-pad1', 'rome-bbr-pad2', 'hysteria2-bbr', 'hysteria2-brutal']) + '\n')
w('(The Hysteria 2 Brutal row states the path rate of the cell it runs in: 100 Mbit/s in cell 3. The text above is the generic '
  'label, which shows 20.)\n')
w(commit)
open(RES + '2026-12-06-cost.md', 'w').write(re.sub(r'\|\n\n(?=\|)', '|\n', '\n'.join(c)))
json.dump({'cpu': cpu, 'padding': pad, 'cpu_interrupted_pass': load('cpu-interrupted.json', S + 'pass1/'), 'cpu_first_pass_concurrent': cpu1, 'padding_first_pass_concurrent': pad1},
          open(RES + '2026-12-06-cost.md.json', 'w'), indent=1)
print('written')
