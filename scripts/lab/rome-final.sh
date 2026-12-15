#!/usr/bin/env bash
# The final run now covers both protocols: scripts/lab/final.sh (same commands: check, plan, run, socks, merge).
exec "$(dirname "$0")/final.sh" "$@"
