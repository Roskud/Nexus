#!/usr/bin/env bash
# Сравнительный прогон SFU (этап 2). SFU закреплён на ядре 0 (имитация 1 vCPU), генератор — на ядрах 1..3.
# Использование: ./run.sh [out.jsonl] [sfu...]
set -u
cd "$(dirname "$0")"
OUT=${1:-results/run.jsonl}; shift || true
SFUS=${*:-"str0m webrtcrs mediasoup"}
R=target/release
mkdir -p "$(dirname "$OUT")"
SIG=127.0.0.1:7000

start_sfu() {
  case $1 in
    str0m)     taskset -c 0 $R/sfu-str0m $SIG 127.0.0.1:7001 2>/dev/null & ;;
    webrtcrs)  taskset -c 0 $R/sfu-webrtcrs $SIG 127.0.0.1 2>/dev/null & ;;
    mediasoup) taskset -c 0 $R/sfu-mediasoup $SIG 127.0.0.1:7001 2>/dev/null & ;;
  esac
  SP=$!
  sleep 1
}

scenario() { # sfu label args...
  local sfu=$1 label=$2; shift 2
  start_sfu "$sfu"
  local line
  line=$(timeout 600 taskset -c 1-3 $R/loadgen --pid "$SP" --label "$label" "$@" 2>/dev/null | tail -1)
  kill "$SP" 2>/dev/null; wait "$SP" 2>/dev/null
  echo "{\"sfu\":\"$sfu\",${line#\{}" | tee -a "$OUT"
  sleep 1
}

for sfu in $SFUS; do
  for rep in 1 2 3; do
    scenario $sfu A        --rooms 8,5,3 --talkers 3,2,1 --duration 30
    scenario $sfu A-all    --rooms 8,5,3 --talkers 8,5,3 --duration 30
    scenario $sfu B-32all  --rooms 32 --talkers 32 --duration 30
    scenario $sfu C-video  --rooms 8,5,3 --talkers 5,2,1 --big 1:2:455:1100 --duration 30
  done
  scenario $sfu E-loss5    --rooms 8,5,3 --talkers 3,2,1 --loss 5 --duration 30
  scenario $sfu F-burst32  --rooms 32 --talkers 2 --stagger-ms 0 --warmup 1 --duration 5
  scenario $sfu D-soak300  --rooms 8,5,3 --talkers 3,2,1 --duration 300
done
