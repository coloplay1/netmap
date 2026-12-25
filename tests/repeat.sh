#!/usr/bin/env bash
# 重複跑整套測試，檢查是否穩定（同一份程式連跑 N 次都要通過）。
# 用法：bash tests/repeat.sh [次數，預設 3] [同時佔用 CPU 的忙碌行程數，預設 0]
#   bash tests/repeat.sh 5        連跑 5 次
#   bash tests/repeat.sh 3 6      一邊用 6 個忙碌行程吃滿 CPU，一邊跑 3 次（模擬很慢的 CI 機器）
# 需要已安裝 CI 的相依套件（見 AGENTS.md「測試」）。紀錄寫在 tests/.repeat/。
set -u
cd "$(dirname "$0")/.."
N=${1:-3}; BUSY=${2:-0}; OUT=tests/.repeat; mkdir -p "$OUT" tools/netmap-snmp/web
PY=${PYTHON:-$(command -v python3 || command -v python)}
cp index.html tools/netmap-snmp/web/index.html
pass=0
for i in $(seq 1 "$N"); do
  pids=(); for k in $(seq 1 "$BUSY"); do ( while :; do :; done ) & pids+=($!); done
  t0=$(date +%s)
  (cd tools/netmap-snmp && "$PY" selftest_ops.py) > "$OUT/self_$i.log" 2>&1; se=$?
  "$PY" tests/run_server.py --serve > "$OUT/server_$i.log" 2>&1 & sp=$!
  for k in $(seq 1 60); do grep -q "server ready" "$OUT/server_$i.log" && break; sleep 1; done
  node tests/smoke.js http://127.0.0.1:18799/ > "$OUT/smoke_$i.log" 2>&1; be=$?
  kill "$sp" "${pids[@]}" 2>/dev/null; wait 2>/dev/null
  okc=$(grep -c '✓' "$OUT/smoke_$i.log"); bad=$(grep -c '✗' "$OUT/smoke_$i.log")
  echo "第 $i 次：服務自我測試 $([ $se = 0 ] && echo 通過 || echo 失敗)，瀏覽器測試 ${okc} 項通過、${bad} 項失敗，$(( $(date +%s)-t0 )) 秒"
  grep '✗' "$OUT/smoke_$i.log" | cut -c1-200 | sed 's/^/    /'
  [ $se = 0 ] && [ $be = 0 ] && pass=$((pass+1))
done
echo "共 $N 次，$pass 次全部通過"
[ "$pass" = "$N" ]
