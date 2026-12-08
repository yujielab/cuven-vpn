#!/bin/bash
# final.sh STEP: one part of the n=10 measurement; each ends on its own (-stop-after) and resumes when rerun.
#   up      lossy uploads: Solomon rows + VLESS (lab default Reno), with idle-priority spinners (spin.sh)
#   down    lossy downloads and cost, same rows          clean   clean path, up/down/cost
#   bup/bdown/bclean   VLESS with the Xray server on BBR (FIELDLAB_VLESS_SERVER_CC)
#   cup/cdown          the iPhone stand-in at 3 % loss: client carrier sockets and the Xray client on CUBIC
set -u
S=${STRIPE_OUT:-/tmp/tcp-stripe}
cd /home/user/cuven-vpn
T="obf:1,transport:1"
A() { echo "$T,relay:-tcp-stripe=$1,env:CUVEN_TCP_STRIPE=$1,env:CUVEN_TCP_STRIPE_ADAPTIVE=1,env:CUVEN_TCP_STRIPE_LOG=$S/final-$2-a$1.log"; }
ROWS() { echo "优先TCP=$T,ref:1;条带A6=$(A 6 $1);条带A12=$(A 12 $1)"; }
LOSSY=loss3,loss1,loss10
run() { out=$1; shift; MATRIX_COST=0 scripts/lab/matrix.sh $S/$out -stop-after 75m "$@" >> $S/$out.log 2>&1; echo "exit $?"; }
case "$1" in
up)     $S/spin.sh start; run final-up -paths $LOSSY -measures up -rivals vless-reality-vision -solomon "$(ROWS up)"; $S/spin.sh stop ;;
down)   run final-down -paths $LOSSY -measures down,cost -rivals vless-reality-vision -solomon "$(ROWS down)" ;;
clean)  run final-clean -paths clean -measures up,down,cost -rivals vless-reality-vision -solomon "优先TCP=$T,ref:1;条带A6=$(A 6 clean)" ;;
bup)    $S/spin.sh start; FIELDLAB_VLESS_SERVER_CC=bbr run final-bup -paths $LOSSY -measures up -rivals vless-reality-vision -solomon none; $S/spin.sh stop ;;
bdown)  FIELDLAB_VLESS_SERVER_CC=bbr run final-bdown -paths $LOSSY -measures down,cost -rivals vless-reality-vision -solomon none ;;
bclean) FIELDLAB_VLESS_SERVER_CC=bbr run final-bclean -paths clean -measures up,down,cost -rivals vless-reality-vision -solomon none ;;
cup)    $S/spin.sh start; FIELDLAB_VLESS_CLIENT_CC=cubic run final-cup -paths loss3 -measures up -rivals vless-reality-vision \
          -solomon "优先TCP=$T,ref:1,env:CUVEN_TCP_CLIENT_CC=cubic;条带A6=$(A 6 cup),env:CUVEN_TCP_CLIENT_CC=cubic"; $S/spin.sh stop ;;
cdown)  FIELDLAB_VLESS_CLIENT_CC=cubic run final-cdown -paths loss3 -measures down -rivals vless-reality-vision \
          -solomon "优先TCP=$T,ref:1,env:CUVEN_TCP_CLIENT_CC=cubic;条带A6=$(A 6 cdown),env:CUVEN_TCP_CLIENT_CC=cubic" ;;
esac
