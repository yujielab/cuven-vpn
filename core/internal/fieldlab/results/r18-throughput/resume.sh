#!/bin/bash
# R18 throughput: the runs still owed at the pause (root; set S to a scratch directory). See docs/research/HANDOFF-throughput.md.
set -e
cd "$(dirname "$0")/../../../.."   # core
: "${S:?set S to a scratch directory}"
mkdir -p $S/bin
go build -tags 'fieldlab advlab tcpterm' -o $S/bin/cuven-matrix ./internal/fieldlab/cmd/cuven-matrix   # rivals: scripts/lab/build-rivals.sh
STD='标准=obf:1,transport:0,cc:0,ref:1'; LQ='LQ1-drain=obf:1,transport:0,cc:0,env:CUVEN_R18_BBR_LQ=drain=1'
N="$S/bin/cuven-matrix -n 10 -maxruns 16 -window 10s -outage 10s -pages 5 -bin $HOME/.cache/cuven-fieldlab/bin"
Q="$S/bin/cuven-matrix -quick -bin $HOME/.cache/cuven-fieldlab/bin"
$N -out $S/n-rpm-bloated -paths bloated -measures rpmup,rpm -solomon "$STD;$LQ" -rivals hysteria2-bbr,hysteria2-brutal,tuic-v5,wireguard
$N -out $S/n-rpm-clean -paths clean -measures rpmup,rpm -solomon "$STD;$LQ" -rivals hysteria2-bbr,tuic-v5
$N -out $S/n-resume -paths clean -measures resume,reconnect -rivals hysteria2-bbr,hysteria2-brutal,tuic-v5,wireguard -solomon \
  "$STD;标准+kick=obf:1,transport:0,cc:0,env:CUVEN_QUIC_OUTAGE_EXIT=0;标准+kick+cap1s=obf:1,transport:0,cc:0,env:CUVEN_QUIC_OUTAGE_EXIT=1000;标准+kick+cap2s=obf:1,transport:0,cc:0,env:CUVEN_QUIC_OUTAGE_EXIT=2000"
$Q -out $S/hs -paths bloated -measures rpmup,rpm,up,down -rivals "" -solomon "高安全=obf:1,transport:0,hs:1,ref:1;高安全+cc3+LQ=obf:1,transport:0,hs:1,cc:3,env:CUVEN_R18_BBR_LQ=drain=1"
$Q -out $S/d-share -paths clean -measures share -rivals "" -solomon "$STD;D2=obf:1,transport:0,cc:0,env:CUVEN_R18_BBR_LQ=drain=1+drainmax=2"
$Q -out $S/dl-20 -paths loss20 -measures down -rivals hysteria2-brutal -solomon "$STD;DL=obf:1,transport:0,cc:0,env:CUVEN_R18_DOWN_LOSSTOL=1"
$Q -out $S/pr -paths rtt300 -measures page -rivals tuic-v5 -solomon "$STD;PR=obf:1,transport:0,cc:0,env:CUVEN_R18_PRERAISE=1"
