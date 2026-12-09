#!/bin/bash
# run-until-done.sh: runs convert-codec.sh in rounds, in the background, until every index is converted, then stops by itself.
#
#   cd /opt/wazuh-best-compression/scripts
#   export INDEXER_URL=https://<node>:9200 INDEXER_PASS=...      (or INDEXER_PASS_FILE=/path)
#   nohup ./run-until-done.sh > run-until-done.out 2>&1 &
#
# Each round is one convert-codec.sh apply run (it skips what is already converted, so every round continues where the last stopped).
#   COMPLETE  a round ended without a safety stop: nothing is left to convert -> stops (exit 0)
#   PAUSED    a round hit a safety stop (write rejections, CPU, ingestion lag, heap, snapshot still running): waits PAUSE_MIN
#             minutes (default 30) and starts the next round
#             (also when indices were skipped for disk headroom: they are retried until they fit, or GAVE UP)
#   HALTED    a FAILED step or a configuration error -> stops (exit 2) and names the log to read
#   STOPPED   the stop file convert-codec.stop exists (create it to stop; the current index finishes first) -> stops (exit 0)
#   GAVE UP   MAX_IDLE_ROUNDS rounds in a row (default 48, 24 h with 30-minute pauses) converted nothing -> stops (exit 4)
# Only one instance runs at a time (lock file). Logs: ./logs/round-<n>-<time>.log, one line per round in this script's output.
# All convert-codec.sh settings can be exported before starting; the defaults below are the production ones.
set -u
cd "$(dirname "$0")" || exit 1
export MODE=apply
export REQUIRE_SNAPSHOT_IN=${REQUIRE_SNAPSHOT_IN-all}   # only an explicit empty value turns the snapshot check off (then convert-codec.sh refuses unless CONFIRM_NO_SNAPSHOT=yes)
export ISM_OK=${ISM_OK:-yes}
export ORDER=${ORDER:-size_asc}
export SKIP_RECENT_DAYS=${SKIP_RECENT_DAYS:-2}
export SNAPSHOT_WAIT_MIN=${SNAPSHOT_WAIT_MIN:-180}
export STOP_FILE=${STOP_FILE:-$PWD/convert-codec.stop}
PAUSE_MIN=${PAUSE_MIN:-30}; PAUSE_SEC=${PAUSE_SEC:-$((PAUSE_MIN*60))}
MAX_IDLE_ROUNDS=${MAX_IDLE_ROUNDS:-48}
CONVERT=${CONVERT_SCRIPT:-./convert-codec.sh}
mkdir -p logs
say(){ echo "$(date '+%F %T') $*"; }

exec 9>"logs/run-until-done.lock"
flock -n 9 || { say "another run-until-done.sh is already running here; not starting a second one"; exit 1; }
[ -z "${INDEXER_PASS:-}" ] && [ -z "${INDEXER_PASS_FILE:-}" ] && { say "set INDEXER_PASS or INDEXER_PASS_FILE first"; exit 1; }
[ -f "$STOP_FILE" ] && { say "the stop file $STOP_FILE exists; delete it first"; exit 1; }

say "started: url=${INDEXER_URL:-https://localhost:9200} order=$ORDER skip_recent_days=$SKIP_RECENT_DAYS snapshot_check=$REQUIRE_SNAPSHOT_IN pause=${PAUSE_SEC}s"
ROUND=0; IDLE=0; TOTAL=0
while :; do
  ROUND=$((ROUND+1))
  F=logs/round-$ROUND-$(date +%Y%m%d-%H%M%S).log
  LOG=$F bash "$CONVERT" > /dev/null 2>&1
  RC=$?
  N=$(grep -c "DONE  " "$F" 2>/dev/null); N=${N:-0}; TOTAL=$((TOTAL+N))
  REL=$(grep " SUMMARY " "$F" 2>/dev/null | tail -1 | sed -n 's/.*released_gb=\([0-9.]*\).*/\1/p')
  STOPL=$(grep -E " STOP |stopping: MAX_INDICES" "$F" 2>/dev/null | tail -1 | sed 's/^[^ ]* [^ ]* //' | cut -c1-200)
  if [ "$RC" -eq 1 ] || [ "$RC" -eq 2 ] || grep -q " FAILED " "$F" 2>/dev/null; then
    say "HALTED in round $ROUND (exit $RC): $(grep -E ' FAILED |Refusing|STOP ' "$F" | tail -1 | sed 's/^[^ ]* [^ ]* //' | cut -c1-200). Read $F; nothing else was started"
    say "total: $TOTAL index(es) converted"; exit 2
  fi
  if grep -q "stop file" "$F" 2>/dev/null; then say "STOPPED by the stop file in round $ROUND ($N converted in this round, ${REL:-0} GB released)"; say "total: $TOTAL index(es) converted"; exit 0; fi
  # indices skipped for disk headroom are not finished: the space freed by this round (or by retention) may let them fit next round
  NDISK=$(grep -c "not enough disk headroom" "$F" 2>/dev/null); NDISK=${NDISK:-0}
  [ -z "$STOPL" ] && [ "$NDISK" -gt 0 ] && STOPL="$NDISK index(es) still waiting for disk headroom"
  if [ "$RC" -eq 0 ] && [ -z "$STOPL" ] && grep -q " SUMMARY " "$F" 2>/dev/null; then
    say "COMPLETE in round $ROUND: nothing left to convert ($N converted in this round, ${REL:-0} GB released). $(grep ' SUMMARY ' "$F" | tail -1 | grep -o 'already_compressed=[0-9]* other_skipped=[0-9]*')"
    say "total: $TOTAL index(es) converted over $ROUND round(s). Check: grep -h SKIP logs/round-$ROUND-*.log"; exit 0
  fi
  if [ "$N" -gt 0 ]; then IDLE=0; else IDLE=$((IDLE+1)); fi
  if [ "$IDLE" -ge "$MAX_IDLE_ROUNDS" ]; then say "GAVE UP: $IDLE rounds in a row converted nothing (last reason: ${STOPL:-exit $RC}). Read $F"; say "total: $TOTAL index(es) converted"; exit 4; fi
  say "PAUSED after round $ROUND ($N converted, ${REL:-0} GB released): ${STOPL:-exit $RC, no summary}. Next round in $( [ "$PAUSE_SEC" -ge 60 ] && echo "$((PAUSE_SEC/60)) min" || echo "${PAUSE_SEC} s" )"
  sleep "$PAUSE_SEC"
  [ -f "$STOP_FILE" ] && { say "STOPPED by the stop file during the pause"; say "total: $TOTAL index(es) converted"; exit 0; }
done
