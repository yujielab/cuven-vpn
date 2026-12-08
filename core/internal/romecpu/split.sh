#!/bin/sh
# split.sh PROFILE [SIDE]: a profile of TestCPUPerGB split by layer, for one side (default client). The flat time of
# each function is put in the first matching layer, in this order.
set -eu
profile=$1
side=${2:-client}
go tool pprof -top -flat -nodecount=100000 -nodefraction=0 -edgefraction=0 -tagfocus="side=$side" "$profile" 2>/dev/null | awk '
/^ *[0-9.]+(ms|s|us|min|h) / {
	v = $1; u = v; sub(/[0-9.]+/, "", u); sub(/[a-z]+$/, "", v)
	if (u == "ms") v /= 1000; else if (u == "us") v /= 1e6; else if (u == "min") v *= 60; else if (u == "h") v *= 3600
	f = $0; sub(/^.*%[ ]+[0-9.]+[a-z]+[ ]+[0-9.]+%[ ]+/, "", f)
	if (f ~ /crypto|aes|gcm|chacha|poly1305|sha256|ghash|xor/) c = "crypto (AEAD, header protection)"
	else if (f ~ /^runtime\.(memmove|memclr)/) c = "copies (memmove, memclr)"
	else if (f ~ /^gvisor\.dev/) c = "netstack (gVisor)"
	else if (f ~ /cuven-vpn\/core\/tunnel/) c = "tunnel glue (core/tunnel)"
	else if (f ~ /cuven-vpn\/core\/mobile/) c = "engine (core/mobile)"
	else if (f ~ /cuven-vpn\/core\/(romeclient|rome)\./) c = "Rome (romeclient, rome)"
	else if (f ~ /quic-go\/http3/) c = "HTTP/3 streams (http3)"
	else if (f ~ /quic-go/) c = "QUIC (quic-go)"
	else if (f ~ /^(syscall|internal\/poll|net\.|os\.|internal\/runtime\/syscall|golang.org\/x\/sys)/) c = "syscalls (UDP socket)"
	else if (f ~ /^runtime\.(mallocgc|gcDrain|scanobject|gcBgMark|markBits|greyobject|findObject|heapBits|nextFreeFast|mallocgc|memclrNoHeap|sweep|wbBuf|bulkBarrier|gcWriteBarrier|scanblock|spanOf|typePointers)/) c = "allocation and GC"
	else if (f ~ /^(runtime|sync|internal\/sync|time\.)/) c = "scheduler, timers, locks"
	else c = "other"
	sum[c] += v; total += v
}
END {
	for (c in sum) printf "%7.2fs %5.1f%%  %s\n", sum[c], 100 * sum[c] / total, c
	printf "%7.2fs total (side=%s)\n", total, "'"$side"'"
}' | sort -rn
