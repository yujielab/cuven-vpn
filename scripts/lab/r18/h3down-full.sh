#!/bin/bash
# Full non-diagnostic h3-down run: 4 passes of n=5 with fresh seeds; each pass = main (all paths) + three workload arms.
S=${R18_SCRATCH:?set R18_SCRATCH to a scratch directory holding speedrows.test and labbin/hysteria}
cd "$(git rev-parse --show-toplevel)"/core/internal/fieldlab/configs/speedrows
one() { # name seedbase paths env...
  name=$1; seed=$2; paths=$3; shift 3
  out=$S/full/$name; mkdir -p $out/stats
  echo "$(date -u +%FT%TZ) start $name" >> $S/full/progress.log
  env "$@" CUVEN_FIELDLAB=1 FIELDLAB_BIN=$S/labbin CUVEN_FIELDLAB_UDP_CLEANPATHS=1 CUVEN_FIELDLAB_UDP_GE=1 CUVEN_FIELDLAB_UDP_SHIPPED=1 \
    CUVEN_FIELDLAB_PATHS="$paths" CUVEN_FIELDLAB_CELLS=h3 CUVEN_FIELDLAB_RUNS=5 CUVEN_FIELDLAB_SECONDS=30 CUVEN_FIELDLAB_SENDERS=cubic \
    CUVEN_FIELDLAB_SEED_BASE=$seed CUVEN_FIELDLAB_OUT=$out FIELDLAB_SPEED_STATS=$out/stats \
    timeout 14400 $S/speedrows.test -test.run '^TestUDPCells$' -test.count=1 -test.v -test.timeout 4h > $out/log.txt 2>&1
  echo "$(date -u +%FT%TZ) done $name rc=$?" >> $S/full/progress.log
}
for pass in 1 2 3 4; do
  base=$((${R18_SEED_BASE:-0x18000000} + pass * 0x10000))
  one main-p$pass $base "0 % loss|1 % loss|3 % loss|GE"
  one bbr-p$pass $((base + 0x1000)) "0 % loss, 80ms" CUVEN_H3_ORIGIN_BBR=1
  one cap-p$pass $((base + 0x2000)) "0 % loss, 80ms" CUVEN_H3_CAP1200=1
  one bbrcap-p$pass $((base + 0x3000)) "0 % loss, 80ms" CUVEN_H3_ORIGIN_BBR=1 CUVEN_H3_CAP1200=1
done
echo "$(date -u +%FT%TZ) ALL DONE" >> $S/full/progress.log
