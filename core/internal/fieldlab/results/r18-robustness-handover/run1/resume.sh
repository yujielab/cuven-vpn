#!/bin/bash
cd /home/user/cuven-vpn/core
exec /tmp/claude-0/s/911051825348/scratchpad/cuven-handover -relay /tmp/claude-0/s/911051825348/scratchpad/relay-base -out internal/fieldlab/results/r18-robustness-handover/run1 -n 10 -stop-after 95m \
  -solomon "标准=obf:1,transport:0,ref:1;标准+fix=obf:1,transport:0,env:CUVEN_STALL_YIELD=1,env:CUVEN_ORDERED_RETRANSMIT=1,relay:-ordered-retransmit;标准+fix+warm=obf:1,transport:0,env:CUVEN_STALL_YIELD=1,env:CUVEN_ORDERED_RETRANSMIT=1,relay:-ordered-retransmit,env:CUVEN_WARM_STANDBY=1;标准+fix+warm-always=obf:1,transport:0,env:CUVEN_STALL_YIELD=1,env:CUVEN_ORDERED_RETRANSMIT=1,relay:-ordered-retransmit,env:CUVEN_WARM_STANDBY=2;高安全=obf:1,transport:0,hs:1;优先TCP=obf:1,transport:1" \
  -rivals hysteria2-bbr,hysteria2-brutal,tuic-v5,wireguard,wireguard+bump,vless-reality-vision >> /tmp/claude-0/s/911051825348/scratchpad/run1.log 2>&1
