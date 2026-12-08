#!/bin/bash
# spin.sh start|stop: SCHED_IDLE busy loops on every CPU, so the VM's vCPUs never halt and a timer wake-up does not
# wait for the hypervisor (the lab bridge's delivery lag p99 was 0.6–1 ms on an idle guest; its bound is 0.5 ms).
# They run only when nothing else wants the CPU.
case "$1" in
start) for c in 0 1 2 3; do taskset -c $c chrt -i 0 bash -c 'while :; do :; done' & echo $! >> ${STRIPE_OUT:-/tmp/tcp-stripe}/spin.pids; done ;;
stop) [ -f ${STRIPE_OUT:-/tmp/tcp-stripe}/spin.pids ] && kill $(cat ${STRIPE_OUT:-/tmp/tcp-stripe}/spin.pids) 2>/dev/null; rm -f ${STRIPE_OUT:-/tmp/tcp-stripe}/spin.pids ;;
esac
