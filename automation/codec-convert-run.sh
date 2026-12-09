#!/bin/bash
# codec-convert-run.sh <cluster-name> [--backlog]
# Job wrapper for ONE cluster. Reads /etc/codec-convert/<cluster-name>.env, runs convert-codec.sh,
# prevents overlapping runs, and writes the outcome to syslog (tag codec-convert) so the SOC can alert on it.
#
# Without a flag (weekly timer): one run; a WARNING if anything had to be converted (the template should prevent that).
# --backlog (backlog timer, every 30 min after the previous run ended): converts the existing backlog hands-off.
#   paused   a safety stop (write rejections, CPU, ingestion lag, heap, snapshot window, disk, stop file): the next run continues
#   COMPLETE nothing left to convert: writes <STATEDIR>/<name>.backlog-done and every later backlog run exits at once
#   HALTED   a FAILED step or a configuration error: writes <STATEDIR>/<name>.backlog-halted and stops until a person removes it
# Install: /usr/local/sbin/codec-convert-run.sh ; convert-codec.sh in /usr/local/lib/codec-convert/
set -u
NAME=${1:?usage: codec-convert-run.sh <cluster-name> [--backlog]}
KIND=${2:-weekly}
CONF=/etc/codec-convert/$NAME.env
[ -r "$CONF" ] || { echo "missing or unreadable $CONF"; exit 1; }
set -a; . "$CONF"; set +a
LIBDIR=${LIBDIR:-/usr/local/lib/codec-convert}
LOGDIR=${LOGDIR:-/var/log/codec-convert}
STATEDIR=${STATEDIR:-/var/lib/codec-convert}
mkdir -p "$LOGDIR" "$STATEDIR" 2>/dev/null
DONEF=$STATEDIR/$NAME.backlog-done; HALTF=$STATEDIR/$NAME.backlog-halted
if [ "$KIND" = "--backlog" ]; then
  [ -f "$DONEF" ] && exit 0          # finished earlier (delete the file to run a new backlog)
  [ -f "$HALTF" ] && exit 0          # halted after a failure, waiting for a person (delete the file to resume)
  if [ "${MODE:-dry-run}" != "apply" ]; then
    logger -t codec-convert -p user.err "[$NAME] backlog needs MODE=apply in $CONF; nothing done"; echo "backlog needs MODE=apply"; exit 1
  fi
fi

# one run at a time per cluster (weekly and backlog share the lock)
exec 9>"$LOGDIR/$NAME.lock"
if ! flock -n 9; then
  logger -t codec-convert -p user.info "[$NAME] previous run still in progress, skipping this run"
  echo "previous run still in progress, skipping"; exit 0
fi

export MODE=${MODE:-dry-run}                       # dry-run unless the env file says apply
export LOG="$LOGDIR/$NAME-$(date +%Y%m%d-%H%M%S).log"
export STOP_FILE=${STOP_FILE:-/etc/codec-convert/$NAME.stop}
export SKIP_RECENT_DAYS=${SKIP_RECENT_DAYS:-2}

bash "$LIBDIR/convert-codec.sh"
RC=$?

SUM=$(grep " SUMMARY " "$LOG" 2>/dev/null | tail -1 | sed 's/^[^ ]* [^ ]* SUMMARY //')
FAILED=$(grep -c " FAILED " "$LOG" 2>/dev/null)
CONV=$(echo "$SUM" | sed -n 's/.*converted=\([0-9]*\).*/\1/p')
STOPLINE=$(grep -E " STOP |stopping: MAX_INDICES" "$LOG" 2>/dev/null | tail -1 | sed 's/^[^ ]* [^ ]* //' | cut -c1-220)

if [ "$KIND" = "--backlog" ]; then
  if [ "${FAILED:-0}" -gt 0 ] || [ "$RC" -eq 2 ] || [ "$RC" -eq 1 ]; then
    echo "$(date '+%F %T') exit=$RC log=$LOG" > "$HALTF"
    logger -t codec-convert -p user.err "[$NAME] backlog HALTED exit=$RC: $(grep -E ' FAILED |Refusing|STOP ' "$LOG" | tail -2 | tr '\n' ' ' | cut -c1-300) log=$LOG. Check it, then delete $HALTF to resume"
  elif [ "$RC" -ne 0 ] || [ -n "$STOPLINE" ] || [ -z "$SUM" ]; then
    logger -t codec-convert -p user.notice "[$NAME] backlog paused (exit=$RC): ${STOPLINE:-run ended without a summary}. The next run continues. $SUM"
  else
    echo "$(date '+%F %T') $SUM" > "$DONEF"
    logger -t codec-convert -p user.notice "[$NAME] backlog COMPLETE: no index left to convert ($SUM). Later backlog runs do nothing; the weekly check keeps watching"
  fi
else
  if [ "$RC" -ne 0 ] || [ "${FAILED:-0}" -gt 0 ]; then
    logger -t codec-convert -p user.err "[$NAME] FAILED exit=$RC: $(grep -E ' FAILED | STOP ' "$LOG" | tail -3 | tr '\n' ' ') log=$LOG"
  elif [ "$MODE" = "apply" ] && [ "${CONV:-0}" -gt 0 ]; then
    logger -t codec-convert -p user.warning "[$NAME] $CONV index(es) were NOT compressed and have been converted now. New indices should already be compressed, so check the wazuh-bestcompression template (an upgrade may have removed it). $SUM"
  else
    logger -t codec-convert -p user.info "[$NAME] ok: $SUM"
  fi
fi
find "$LOGDIR" -name "$NAME-*.log" -mtime +90 -delete 2>/dev/null
[ "$KIND" = "--backlog" ] && [ "$RC" -eq 3 ] && exit 0    # a pause is not a service failure
exit $RC
