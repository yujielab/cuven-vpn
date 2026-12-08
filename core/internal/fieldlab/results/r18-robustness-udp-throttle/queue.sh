#!/bin/bash
# The n=10 queue: each step skips rows already saved; exits 3 when a step hit -stop-after.
S=/tmp/claude-0/s/908642131570/scratchpad
cd /home/user/cuven-vpn/core
T0=$(date +%s)
run() { left=$(( 4200 - ($(date +%s) - T0) )); [ $left -gt 60 ] || exit 3; $S/ctl-final -bin ~/.cache/cuven-fieldlab/bin -relay $S/relay-final -out $S/final -n 10 -stop-after ${left}s "$@" >> $S/final.log 2>&1; rc=$?; [ $rc -eq 0 ] || exit $rc; }
FAST="fast=obf:1,transport:0,cc:0,env:CUVEN_R18_THROTTLE_FAST=1"
run -cells mid1,start1,mid2,start2 -solomon "$FAST"
run -cells mid1,start1,mid2,start2 -solomon none -rivals vless-reality-vision
run -cells start1,mid2,start2 -solomon "标准=obf:1,transport:0,cc:0,ref:1"
run -cells ctl-clean,ctl-loss1,ctl-loss3,ctl-bloat,ctl-slow2,ctl-slow2-shallow -solomon "$FAST"
run -cells mid1,start1,mid2,start2 -solomon none -rivals hysteria2-brutal,hysteria2-bbr,tuic-v5,wireguard
run -cells mid1,start1 -solomon "fast-noterm=obf:1,transport:0,cc:0,exp:no-tcp-term,env:CUVEN_R18_THROTTLE_FAST=1"
run -cells ctl-clean,ctl-loss1,ctl-loss3,ctl-bloat,ctl-slow2,ctl-slow2-shallow -solomon "标准=obf:1,transport:0,cc:0,ref:1"
run -cells mid1 -solomon "arm=obf:1,transport:0,cc:0,env:CUVEN_R18_THROTTLE_ARM=1"
echo QUEUE-DONE >> $S/final.log
