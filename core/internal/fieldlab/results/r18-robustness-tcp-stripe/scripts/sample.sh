#!/bin/bash
# sample.sh OUT SECONDS: ss -tin in both lab namespaces every 2 s
out=$1; end=$(( $(date +%s) + $2 ))
while [ $(date +%s) -lt $end ]; do
  for n in $(ip netns list 2>/dev/null | awk '/^fl-/{print $1}'); do
    echo "## $(date +%T) $n" >> $out
    ip netns exec $n ss -tin 2>/dev/null | grep -A1 ESTAB >> $out
  done
  sleep 2
done
