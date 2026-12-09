#!/bin/bash
# convert-codec.sh: switch EXISTING daily indices to best_compression, safely, one at a time.
# A single API call cannot do this: the codec can only change on a CLOSED index, and the old segments
# are only rewritten by a force-merge that has a second segment to merge. This script runs the whole
# sequence for every matching index, with safety checks, and can be re-run (finished indices are skipped).
#
# Default is a DRY RUN that only prints the plan. Nothing changes until MODE=apply.
#
#   INDEXER_PASS=...  INDEXER_URL=https://localhost:9200  bash convert-codec.sh                 # plan only
#   INDEXER_PASS=...  MODE=apply SNAPSHOT_REPO=s3-wazuh-my  bash convert-codec.sh               # convert
#
# Settings (environment variables):
#   INDEXER_URL, INDEXER_USER, INDEXER_PASS   connection (user default admin)
#   PATTERN            default wazuh-alerts-4.x-*,wazuh-archives-4.x-*
#   MODE               dry-run (default) or apply
#   SKIP_RECENT_DAYS   skip indices dated within this many days of today, counted in UTC like the index names (default 2: today's
#                      index is still written, yesterday's may still receive late events and gets its snapshot just after midnight UTC)
#   MAX_AGE_DAYS       skip indices older than this many days (default 0 = no limit). Normally not needed any more: the ISM race
#                      guard reads each index's own policy and skips only indices it will close or delete within ISM_MARGIN_DAYS
#                      (default 2), or is already due to (ISM_RACE_OK=yes turns the guard off)
#   INCLUDE_CLOSED=yes also convert CLOSED indices: each is opened, converted, then closed again (default: closed indices are skipped)
#   DISK CHECK         per node: the node's shards of the index are added to its used disk (x MERGE_PEAK_FACTOR, default 1.0, the
#                      worst case of the merge peak); the index is skipped if any node would go above the cluster's LOW disk watermark
#                      (default 85%; read from the cluster; DISK_MAX_PCT=<percent> overrides). Protects against relocation (high
#                      watermark) and the read-only block that stops ingestion (flood stage)
#   FREE_FACTOR        only for VERIFY_SNAPSHOT=count: free disk needed for the temporary restore (default 1.3)
#   END_BY=HH:MM       server clock: never start an index that would not finish before this time (duration from the speed measured
#                      in the run, or RATE_GBH, default 30 GB/h, before the first index is done). The dry run prints the total time
#   RATE_GBH           expected conversion speed in GB/h for END_BY and the dry-run time estimate (the apply run prints the real one)
#   REJECT_STOP        yes (default): stop between indices if the write thread pool rejected requests since the previous index
#   WRITE_GUARD        yes (default): never convert an index that is still receiving documents: its newest document must be older
#                      than WRITE_QUIET_MIN (60) minutes, and in apply mode its write counter must not move for WRITE_PROBE_SEC (15)
#                      seconds right before it is closed (a closed index rejects writes and Filebeat drops those events)
#   CPU_STOP_PCT       stop before the next index when any node's CPU is at or above this percent (default 90; 0 = off)
#   FRESHNESS_STOP_SEC stop before the next index when the newest alert is older than this (default 0 = off; 900 on busy clusters)
#   SHRINK_MAX_SHARD_GB  METHOD=shrink converts indices bigger than this (default 40) in place instead of making one huge shard
#   WAIT_TIMEOUT       seconds to wait for an index to be green/yellow after open, shrink or clone (default 1800)
#   MAX_INDICES        stop after this many conversions (default 0 = all)
#   ORDER              size_desc (default, biggest first), size_asc (smallest first, to measure the speed safely) or name_asc
#   SNAPSHOT_REPO      if set, snapshot each index first and refuse to continue if that fails
#   CONFIRM_NO_SNAPSHOT=yes   required in apply mode when SNAPSHOT_REPO is empty
#   ISM_OK=yes         also convert indices that are managed by an ISM policy (default: skipped)
#   ESTIMATE=sample    dry-run estimate measured on a sample of your own documents (SAMPLE_DOCS, default 100000) instead of the
#                      fixed 35%. Creates two temporary indices codec-sample-default / codec-sample-best (names outside the
#                      dashboard pattern, so the copied documents never show twice in Discover) and deletes them again.
#   RATIO              the fixed saving ratio used when ESTIMATE is not set (default 0.35)
#   LOG                log file (default codec-convert-<time>.log)
#   INDEXER_PASS_FILE  file holding the password (use this instead of INDEXER_PASS for scheduled runs)
#   MAX_RUNTIME_MIN    stop starting new indices after this many minutes (default 0 = no limit); the next run continues
#   REQUIRE_SNAPSHOT_IN=<repo>  only convert an index when a SUCCESS snapshot of it already exists in that repository.
#                      Several repositories: a comma-separated list (repo1,repo2,repo3) or the word all (every registered repository).
#                      The dry run shows which snapshot covers each index.
#   SNAPSHOT_WAIT_MIN  before each index, wait up to this many minutes (default 30) for a running snapshot to finish, then stop the run
#   MAX_GB_PER_RUN     stop after converting this many GB of index data in one run (default 0 = no cap). Each converted index is
#                      re-uploaded by its next snapshot, so a cap keeps that upload (and the repository growth) manageable
#   SNAPSHOT_MIN_AGE_HOURS  with REQUIRE_SNAPSHOT_IN, a snapshot only counts if it started at least this many hours (default 24,
#                      which is the end of the index's UTC day; a per-index snapshot taken at 00:05 the next day passes)
#                      after the start of the date in the index name, so an index is never converted on the strength of a snapshot
#                      taken while it was still being written
#   VERIFY_SNAPSHOT   with REQUIRE_SNAPSHOT_IN, checks that the snapshot really holds everything the live index holds:
#                      size  (default) compares the snapshot size with the live index size (cheap; catches large gaps, dry run too)
#                      count (apply mode only) restores the snapshot into a temporary index, compares document counts, deletes it
#                            (exact, but downloads the whole snapshot of each index and needs about the index size in free disk)
#                      off   no check
#                      An index whose snapshot is smaller/older than the live data is SKIPPED, never converted.
#   SNAP_SIZE_TOL_PCT  size check tolerance in percent (default 3): live bigger than the snapshot by more than this is skipped
#   METHOD            merge (default): convert in place (close, set codec, open, force-merge). Keeps the shard count, the index, its
#                      creation date and its ISM policy untouched.
#                      shrink needs CONFIRM_SHRINK=yes in apply mode (it is never the default).
#                      shrink: for a cluster with exactly ONE data node (refused otherwise). Each index with more than one shard is
#                      rewritten as ONE shard with best_compression, under its original name (dashboards keep working):
#                      write-block, _shrink to codec-shrink-tmp-<index>, force-merge to 1 segment, check doc counts, delete the original,
#                      _clone the temporary index back to the original name, check again, delete the temporary index.
#                      The original is deleted only after the merged copy and the snapshot checks passed; if anything fails after that
#                      point, the temporary index is KEPT and a rerun restores the original name from it. The recreated index is a NEW
#                      index: an ISM template that matches its name attaches the policy again (seen live: new creation date, so age-based
#                      snapshot/close/delete clocks restart). ISM_AFTER_SHRINK=remove detaches the policy after each shrink.
#                      A brief gap of seconds exists between the delete and the clone. Indices that already have 1 shard use the normal merge method.
#   STOP_FILE          path of a file that, when it exists, stops the run before the next index (default ./convert-codec.stop)
# Apply mode also refuses to start when the cluster is red or shards are relocating/initializing.
# The last log line is a SUMMARY line (converted, already_compressed, other_skipped) that monitoring can read.
# Needs: bash, curl, python3. Stops at the first failure and leaves a clear log.
set -u
U=${INDEXER_URL:-https://localhost:9200}
USR=${INDEXER_USER:-admin}
if [ -z "${INDEXER_PASS:-}" ] && [ -n "${INDEXER_PASS_FILE:-}" ]; then INDEXER_PASS=$(tr -d '\r\n' < "$INDEXER_PASS_FILE"); fi
[ -z "${INDEXER_PASS:-}" ] && { echo "set INDEXER_PASS or INDEXER_PASS_FILE"; exit 1; }
# the password goes into a private temporary curl config, so it never shows up in the process list
CURLCFG=$(mktemp); chmod 600 "$CURLCFG"
PWESC=${INDEXER_PASS//\\/\\\\}; PWESC=${PWESC//\"/\\\"}
printf 'user = "%s:%s"\n' "$USR" "$PWESC" > "$CURLCFG"
VERIFY_TMP=""
trap '[ -n "$VERIFY_TMP" ] && curl -sk -K "$CURLCFG" -XDELETE "$U/$VERIFY_TMP" >/dev/null 2>&1; rm -f "$CURLCFG" "${SNAPFILE:-}" "${VOUT:-}"; rm -rf "${SNAPDIR:-}"' EXIT
METHOD=${METHOD:-merge}
WAIT_TIMEOUT=${WAIT_TIMEOUT:-1800}   # seconds to wait for an index to become green/yellow after open, shrink or clone (big indices)
VERIFY_SNAPSHOT=${VERIFY_SNAPSHOT:-size}
SNAP_SIZE_TOL_PCT=${SNAP_SIZE_TOL_PCT:-3}
PATTERN=${PATTERN:-wazuh-alerts-4.x-*,wazuh-archives-4.x-*}
MODE=${MODE:-dry-run}
SKIP_RECENT_DAYS=${SKIP_RECENT_DAYS:-2}
MAX_AGE_DAYS=${MAX_AGE_DAYS:-0}
INCLUDE_CLOSED=${INCLUDE_CLOSED:-no}
FREE_FACTOR=${FREE_FACTOR:-1.3}
MAX_INDICES=${MAX_INDICES:-0}
ORDER=${ORDER:-size_desc}
SNAPSHOT_REPO=${SNAPSHOT_REPO:-}
CONFIRM_NO_SNAPSHOT=${CONFIRM_NO_SNAPSHOT:-no}
ISM_OK=${ISM_OK:-no}
MAX_RUNTIME_MIN=${MAX_RUNTIME_MIN:-0}        # stop starting new indices after this many minutes (0 = no limit)
REQUIRE_SNAPSHOT_IN=${REQUIRE_SNAPSHOT_IN:-} # only convert an index if a SUCCESS snapshot of it already exists in this repository
SNAPSHOT_WAIT_MIN=${SNAPSHOT_WAIT_MIN:-30}   # before each index, wait up to this long for a running snapshot to finish, then stop the run
MAX_GB_PER_RUN=${MAX_GB_PER_RUN:-0}          # stop after converting this many GB of index data in one run (0 = no cap); keeps the next snapshot upload manageable
LOG=${LOG:-codec-convert-$(date +%Y%m%d-%H%M%S).log}
# every API call has a time limit, so a hung request can never stall the run forever (health waits use WAIT_TIMEOUT, so stay above it);
# the long operations (force-merge, snapshot, restore) use cl() with 24 hours
CURL_MAX_TIME=${CURL_MAX_TIME:-$(( WAIT_TIMEOUT > 3540 ? WAIT_TIMEOUT + 60 : 3600 ))}
c(){ curl -sk --max-time "$CURL_MAX_TIME" -K "$CURLCFG" -H 'Content-Type: application/json' "$@"; }
cl(){ curl -sk --max-time 86400 -K "$CURLCFG" -H 'Content-Type: application/json' "$@"; }
log(){ echo "$(date '+%F %T') $*" | tee -a "$LOG"; }

if [ "$MODE" = "apply" ] && [ -z "$SNAPSHOT_REPO" ] && [ -z "$REQUIRE_SNAPSHOT_IN" ] && [ "$CONFIRM_NO_SNAPSHOT" != "yes" ]; then
  echo "Refusing to apply without a snapshot step. Set SNAPSHOT_REPO=<repository> (takes one), REQUIRE_SNAPSHOT_IN=<repository> (needs an existing one), or CONFIRM_NO_SNAPSHOT=yes on a test environment."; exit 1
fi

# segments summary for one index: "<segments> <bytes> <modes>"
seginfo(){
  c "$U/$1/_segments" | python3 -c "
import sys,json
d=json.load(sys.stdin); tot=0; n=0; modes=set()
for idx,v in d.get('indices',{}).items():
    for sh,lst in v['shards'].items():
        # size and segment count from the primary only, the modes from EVERY copy: a replica merges on its own node
        for k0,s in enumerate(sorted(lst,key=lambda x: not x.get('routing',{}).get('primary',False))):
            for name,seg in s['segments'].items():
                if k0==0: tot+=seg['size_in_bytes']; n+=1
                modes|={x for k,x in seg.get('attributes',{}).items() if 'StoredFieldsFormat.mode' in k}
print(n,tot,','.join(sorted(modes)) or 'unknown')
"
}
doccount(){ c "$U/$1/_count" | python3 -c "import sys,json;print(json.load(sys.stdin).get('count',-1))"; }
health(){ c "$U/_cluster/health" | python3 -c "import sys,json;print(json.load(sys.stdin).get('status','unknown'))"; }
minfree(){ c "$U/_cat/allocation?h=disk.avail&bytes=b" | awk 'NF && $1+0>0 {print $1}' | sort -n | head -1; }
flag(){ c "$U/$1/_settings?flat_settings=true" | python3 -c "
import sys,json
s=list(json.load(sys.stdin).values())[0]['settings']
print(s.get('$2','false'))"; }
ism_policy(){ c "$U/_plugins/_ism/explain/$1" 2>/dev/null | python3 -c "
import sys,json
try:
    d=json.load(sys.stdin); v=d.get('$1',{})
    print(v.get('index.plugins.index_state_management.policy_id') or '-')
except Exception: print('-')"; }

# fail loudly if the cluster cannot be read (wrong URL, password or TLS), so a scheduled run never reports a false "ok"
if ! c "$U/_cluster/health" | grep -q '"status":"'; then
  log "STOP  cannot read the cluster health at $U (wrong URL, password or TLS, or the node is rejecting requests); nothing done"; exit 3
fi
# a node whose JVM heap is nearly full answers with 429 "circuit_breaking_exception"; every later read would then fail
# or look empty (no repositories, no settings), so the run would be meaningless. Stop and say so.
HEAP_STOP_PCT=${HEAP_STOP_PCT:-90}
heap_check(){ c "$U/_nodes/stats/jvm?filter_path=nodes.*.name,nodes.*.jvm.mem.heap_used_percent" | python3 -c "
import sys,json
try:
    d=json.load(sys.stdin)['nodes']
except Exception:
    print('could not read the node heap usage (the node may be rejecting requests)'); sys.exit(1)
bad=['%s %s%%' % (n.get('name','?'),n['jvm']['mem']['heap_used_percent']) for n in d.values() if n['jvm']['mem']['heap_used_percent']>=float('$HEAP_STOP_PCT')]
if bad: print('JVM heap at or above $HEAP_STOP_PCT% on: '+', '.join(bad)); sys.exit(1)"; }
# EXPECT_DATA_NODES=<n>: refuse to start, or to go on to the next index, when fewer data nodes are in the cluster (a node is down)
nodes_check(){ [ -z "${EXPECT_DATA_NODES:-}" ] && return 0
  local N; N=$(c "$U/_cluster/health" | python3 -c "import sys,json;print(json.load(sys.stdin)['number_of_data_nodes'])" 2>/dev/null)
  [ "${N:-0}" -ge "$EXPECT_DATA_NODES" ] && return 0
  echo "only ${N:-0} of $EXPECT_DATA_NODES data nodes are in the cluster"; return 1; }
# Delete the script's own marker documents by exact id and PROVE they are gone. Up to 5 tries, alternating delete-by-query and bulk
# delete; every failed try logs the server's answer. $1 index, $2 comma-separated quoted ids. Returns 1 if any is left.
marker_count(){ c "$U/$1/_search?size=0&track_total_hits=true" -d "{\"query\":{\"ids\":{\"values\":[$2]}}}" | python3 -c "
import sys,json
d=json.load(sys.stdin); assert d['_shards']['failed']==0; print(d['hits']['total']['value'])" 2>/dev/null; }
del_markers(){
  local t R N=""
  for t in 1 2 3 4 5; do
    if [ $((t%2)) = 1 ]; then
      R=$(c -XPOST "$U/$1/_delete_by_query?refresh=true&conflicts=proceed&scroll=30s" -d "{\"query\":{\"ids\":{\"values\":[$2]}}}")
    else
      # bulk delete of only the ids that really exist, so no empty tombstones are written
      R=$(c "$U/$1/_search?size=300&_source=false" -d "{\"query\":{\"ids\":{\"values\":[$2]}}}" | python3 -c "
import sys,json
for h in json.load(sys.stdin)['hits']['hits']:
    d={'_id':h['_id']}
    if h.get('_routing'): d['routing']=h['_routing']
    print(json.dumps({'delete':d}))" 2>/dev/null | c -XPOST "$U/$1/_bulk?refresh=true" --data-binary @-)
    fi
    c -XPOST "$U/$1/_refresh" >/dev/null
    N=$(marker_count "$1" "$2"); [ "$N" = "0" ] && return 0
    log "      $1: marker cleanup try $t left ${N:-unknown}; server answer: $(echo "$R" | tr '
' ' ' | head -c 600)"
    sleep "${MARKER_RETRY_SEC:-15}"
  done
  return 1; }
idx_health(){ c "$U/_cluster/health/$1" | python3 -c "import sys,json;print(json.load(sys.stdin).get('status','unknown'))" 2>/dev/null; }
if ! NM=$(nodes_check); then log "STOP  $NM; nothing done"; exit 3; fi
if ! HM=$(heap_check); then
  log "STOP  $HM. The indexer is under memory pressure (circuit breaker); merging or even listing snapshots now is unsafe and the results would be wrong. Nothing done. Fix the heap first (HEAP_STOP_PCT=$HEAP_STOP_PCT to change the limit)."; exit 3
fi

# every marker id this script (or its earlier version) can create, used to clean up after an interrupted run
ALLIDS=$(python3 -c "print(','.join(['\"codec-rewrite-marker\"']+['\"codec-rewrite-marker-%d\"' % i for i in range(1,241)]))")

# list candidates: name status size_bytes age_days
LIST=$(c "$U/_cat/indices/$PATTERN?h=index,status,pri.store.size,rep&bytes=b&format=json&expand_wildcards=all" | python3 -c "
import sys,json,re,datetime
rows=json.load(sys.stdin)
today=datetime.datetime.now(datetime.timezone.utc).date()   # Wazuh names daily indices by the UTC date, so count days in UTC
out=[]
for r in rows:
    name=r['index']; st=r.get('status') or 'close'; size=int(r.get('pri.store.size') or 0); rep=int(r.get('rep') or 0)
    m=re.search(r'(\d{4})\.(\d{2})\.(\d{2})\$',name)
    if not m: continue
    d=datetime.date(int(m.group(1)),int(m.group(2)),int(m.group(3)))
    out.append((name,st,size,(today-d).days,rep))
key={'size_desc':(lambda x:-x[2]),'size_asc':(lambda x:x[2])}.get('$ORDER',(lambda x:x[0]))
for name,st,size,age,rep in sorted(out,key=key): print(name,st,size,age,rep)
")
if [ -z "$LIST" ]; then
  # an apply run still has to look for an interrupted shrink (an index that is gone but whose merged copy exists)
  if [ "$MODE" = "apply" ]; then log "no indices match $PATTERN; continuing only to check for an interrupted shrink"; else log "no indices match $PATTERN"; exit 0; fi
fi
log "mode=$MODE pattern=$PATTERN skip_recent_days=$SKIP_RECENT_DAYS max_age_days=$MAX_AGE_DAYS include_closed=$INCLUDE_CLOSED free_factor=$FREE_FACTOR snapshot_repo=${SNAPSHOT_REPO:-none} ism_ok=$ISM_OK"
log "cluster health: $(health)"
RATIO=${RATIO:-0.35}; RATIO_NOTE="fixed planning figure; add ESTIMATE=sample to measure it on your own data"
hr(){ python3 -c "
b=float('$1')
print('%.1f GB' % (b/1024**3) if abs(b)>=1024**3 else '%.1f MB' % (b/1024**2))"; }
sample_settle(){ local i="$1" prev="" cur k; for k in $(seq 1 24); do c -XPOST "$U/$i/_refresh" >/dev/null; c -XPOST "$U/$i/_flush" >/dev/null; cur=$(seginfo "$i"); [ "$cur" = "$prev" ] && break; prev="$cur"; sleep 5; done; echo "$cur"; }
# ESTIMATE=sample: measure the real saving on a sample of your own documents instead of using the fixed 35%.
# It creates two temporary indices with the source index's mapping and deletes them again.
if [ "${ESTIMATE:-}" = "sample" ]; then
  SAMPLE_DOCS=${SAMPLE_DOCS:-100000}
  SIDX=$(echo "$LIST" | awk -v a="$SKIP_RECENT_DAYS" '$2=="open" && $4>=a {print $1; exit}')
  if [ -z "$SIDX" ]; then
    log "NOTE  ESTIMATE=sample needs an open index older than $SKIP_RECENT_DAYS days; using the fixed ratio"
  else
    # The sample copies real alerts, so its indices must NOT match the dashboard pattern (wazuh-alerts-*): otherwise Discover would
    # show the sampled documents twice while they exist. They are named codec-sample-* and get the source index's own mapping.
    T1="codec-sample-default"; T2="codec-sample-best"; SBODY=$(mktemp)
    trap 'c -XDELETE "$U/$T1" >/dev/null 2>&1; c -XDELETE "$U/$T2" >/dev/null 2>&1; [ -n "$VERIFY_TMP" ] && c -XDELETE "$U/$VERIFY_TMP" >/dev/null 2>&1; rm -f "$CURLCFG" "${SNAPFILE:-}" "$SBODY" "${VOUT:-}"; rm -rf "${SNAPDIR:-}"' EXIT
    for T in $T1 $T2; do
      if [ "$(c -o /dev/null -w '%{http_code}' -I "$U/$T")" = "200" ]; then c -XDELETE "$U/$T" >/dev/null; log "NOTE  removed the leftover sample index $T of an earlier interrupted run"; fi
    done
    NSH=$(flag "$SIDX" index.number_of_shards); case "$NSH" in ''|false) NSH=3;; esac
    TFL=$(flag "$SIDX" index.mapping.total_fields.limit); case "$TFL" in ''|false|*[!0-9]*) TFL=10000;; esac
    mkbody(){ c "$U/$SIDX/_mapping" | python3 -c "
import sys,json
m=list(json.load(sys.stdin).values())[0]['mappings']
print(json.dumps({'settings':{'number_of_shards':int(sys.argv[1]),'number_of_replicas':0,'index.auto_expand_replicas':False,
  'index.codec':sys.argv[2],'index.mapping.total_fields.limit':int(sys.argv[3])},'mappings':m}))" "$NSH" "$1" "$TFL" > "$SBODY"; }
    if true; then
      if mkbody default && c -XPUT "$U/$T1" -d @"$SBODY" | grep -q '"acknowledged":true' \
         && mkbody best_compression && c -XPUT "$U/$T2" -d @"$SBODY" | grep -q '"acknowledged":true'; then
        c -XPOST "$U/_reindex?wait_for_completion=true" -d "{\"max_docs\":$SAMPLE_DOCS,\"source\":{\"index\":\"$SIDX\",\"size\":2000},\"dest\":{\"index\":\"$T1\"}}" >/dev/null
        c -XPOST "$U/$T1/_refresh" >/dev/null   # the copy reads through search, so the documents must be visible first
        c -XPOST "$U/_reindex?wait_for_completion=true" -d "{\"source\":{\"index\":\"$T1\",\"size\":2000},\"dest\":{\"index\":\"$T2\"}}" >/dev/null
        c -XPOST "$U/$T1/_forcemerge?max_num_segments=1" >/dev/null; c -XPOST "$U/$T2/_forcemerge?max_num_segments=1" >/dev/null
        read -r _ B1 _ <<< "$(sample_settle "$T1")"; read -r _ B2 _ <<< "$(sample_settle "$T2")"
        SD=$(doccount "$T1")
        R=$(python3 -c "b1=$B1;b2=$B2;print('%.4f' % (1-b2/b1) if b1>0 and 0<b2<b1 else '')")
        if [ -n "$R" ]; then
          RATIO=$R; RATIO_NOTE="measured on a sample of $SD documents from $SIDX"
          log "sample: default codec $(hr "$B1") vs best_compression $(hr "$B2") for $SD documents of $SIDX: ratio $(python3 -c "print('%.1f' % ($R*100))")%"
        else
          log "NOTE  the sample gave no usable ratio; using the fixed ratio"
        fi
      else
        log "NOTE  could not create the sample indices; using the fixed ratio"
      fi
      c -XDELETE "$U/$T1" >/dev/null; c -XDELETE "$U/$T2" >/dev/null
    fi
  fi
fi
START_TS=$(date +%s)
MAX_RUNTIME_SEC=${MAX_RUNTIME_SEC:-$((MAX_RUNTIME_MIN*60))}
read -r HSTAT RELOC INIT <<< "$(c "$U/_cluster/health" | python3 -c "import sys,json;d=json.load(sys.stdin);print(d.get('status','unknown'),d.get('relocating_shards',0),d.get('initializing_shards',0))")"
if [ "$MODE" = "apply" ]; then
  [ "$HSTAT" = "red" ] && { log "STOP  cluster health is red, nothing done"; exit 2; }
  if [ "${RELOC:-0}" -gt 0 ] || [ "${INIT:-0}" -gt 0 ]; then log "STOP  shards are relocating ($RELOC) or initializing ($INIT); try again later, nothing done"; exit 0; fi
fi
SNAPFILE=""; SNAPDIR=""
if [ -n "$REQUIRE_SNAPSHOT_IN" ]; then
  # REQUIRE_SNAPSHOT_IN can be one repository, a comma-separated list, or the word "all" (every registered repository)
  SNAPFILE=$(mktemp); SNAPDIR=$(mktemp -d)
  if [ "$REQUIRE_SNAPSHOT_IN" = "all" ]; then
    REPOS=$(c "$U/_cat/repositories?h=id" | tr -d ' \r' | grep -v '^$')
    case "$REPOS" in *error*|*\{*) log "STOP  cannot list the snapshot repositories: $(echo "$REPOS" | head -c 300); nothing done"; exit 3;; esac
  else
    REPOS=$(echo "$REQUIRE_SNAPSHOT_IN" | tr ',' '\n' | tr -d ' \r' | grep -v '^$')
  fi
  NREPO=0
  while read -r R; do
    [ -z "$R" ] && continue
    NREPO=$((NREPO+1))
    RQ=$(python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1],safe=''))" "$R")
    c "$U/_snapshot/$RQ/_all?filter_path=snapshots.snapshot,snapshots.state,snapshots.indices,snapshots.start_time_in_millis" > "$SNAPDIR/$NREPO.json"
    if grep -q '"error"' "$SNAPDIR/$NREPO.json"; then log "STOP  cannot list the snapshots of repository $R: $(head -c 300 "$SNAPDIR/$NREPO.json"); nothing done"; exit 3; fi
    echo "$R" > "$SNAPDIR/$NREPO.name"
    CNT=$(python3 -c "import json;print(len(json.load(open('$SNAPDIR/$NREPO.json')).get('snapshots',[])))" 2>/dev/null || echo "unreadable")
    log "snapshot repository $R: $CNT snapshot(s) listed"
  done <<< "$REPOS"
  python3 - "$SNAPDIR" "$SNAPFILE" <<'PY'
import json,glob,sys,os
d,out=sys.argv[1],sys.argv[2]
snaps=[]
for f in sorted(glob.glob(os.path.join(d,'*.json'))):
    name=open(f[:-5]+'.name').read().strip()
    try:
        for s in json.load(open(f)).get('snapshots',[]):
            s['repo']=name; snaps.append(s)
    except Exception:
        pass
json.dump({'snapshots':snaps},open(out,'w'))
PY
  log "snapshot check: $(python3 -c "import json;print(len(json.load(open('$SNAPFILE'))['snapshots']))" 2>/dev/null || echo 0) snapshot(s) in total from $NREPO repositories"
fi
# The safety snapshot must have been taken AFTER the index was complete. A snapshot from the day the index was still being written
# would miss its last hours. So a snapshot only counts when it started at least SNAPSHOT_MIN_AGE_HOURS (default 24) after the
# start of the date in the index name (UTC).
snap_ok(){ [ -z "$SNAPFILE" ] && return 0; python3 -c "
import json,sys,re,datetime
try:
    d=json.load(open('$SNAPFILE'))
    m=re.search(r'(\d{4})\.(\d{2})\.(\d{2})\$','$1')
    thr=0
    if m:
        thr=(datetime.datetime(int(m.group(1)),int(m.group(2)),int(m.group(3)),tzinfo=datetime.timezone.utc).timestamp()+float('${SNAPSHOT_MIN_AGE_HOURS:-24}')*3600)*1000
    hits=[s for s in d.get('snapshots',[]) if s.get('state')=='SUCCESS' and '$1' in s.get('indices',[]) and s.get('start_time_in_millis',0)>=thr]
    ok=bool(hits)
    if hits:
        h=max(hits,key=lambda s:s.get('start_time_in_millis',0))
        print(h.get('repo','?')+'/'+h.get('snapshot','?'))
except Exception:
    ok=False
sys.exit(0 if ok else 1)"; }

# explains why an index has no usable snapshot: none contains it, or the newest one was taken too early
snap_why(){ [ -z "$SNAPFILE" ] && return 0; python3 -c "
import json,re,datetime
try:
    d=json.load(open('$SNAPFILE'))
    idx='$1'
    hits=[s for s in d.get('snapshots',[]) if idx in s.get('indices',[])]
    m=re.search(r'(\d{4})\.(\d{2})\.(\d{2})\$',idx)
    need='?'
    if m:
        t=datetime.datetime(int(m.group(1)),int(m.group(2)),int(m.group(3)),tzinfo=datetime.timezone.utc)+datetime.timedelta(hours=float('${SNAPSHOT_MIN_AGE_HOURS:-24}'))
        need=t.strftime('%Y-%m-%d %H:%M UTC')
    if not hits:
        print('no snapshot in the listed repositories contains this index')
    else:
        h=max(hits,key=lambda s:s.get('start_time_in_millis',0))
        st=datetime.datetime.fromtimestamp(h.get('start_time_in_millis',0)/1000,datetime.timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
        print('%d snapshot(s) contain it; the newest is %s/%s (state %s, started %s) but one that started on or after %s and succeeded is needed' % (len(hits),h.get('repo','?'),h.get('snapshot','?'),h.get('state','?'),st,need))
except Exception as e:
    print('could not read the snapshot list')
"; }
# Does the snapshot hold everything the live index holds? Prints the reason and returns 1 when it does not (or cannot be checked).
# $1 index, $2 "repo/snapshot", $3 live primary bytes, $4 live docs (empty in dry run), $5 free bytes on the emptiest node
urlenc(){ python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1],safe=''))" "$1"; }
verify_snapshot(){
  local IX="$1" RS="$2" LB="$3" LD="$4" FA="$5" R S RQ SQ SB SD TMPN
  [ "$VERIFY_SNAPSHOT" = "off" ] && return 0
  [ -z "$RS" ] && return 0
  R=${RS%%/*}; S=${RS#*/}; RQ=$(urlenc "$R"); SQ=$(urlenc "$S")
  SB=$(c "$U/_snapshot/$RQ/$SQ/_status" | python3 -c "
import sys,json
d=json.load(sys.stdin)
print(d['snapshots'][0]['indices']['$IX']['stats']['total']['size_in_bytes'])" 2>/dev/null)
  case "$SB" in ''|*[!0-9]*) echo "could not read the size of snapshot $RS (set VERIFY_SNAPSHOT=off to skip this check)"; return 1;; esac
  if python3 -c "import sys;sys.exit(0 if $LB > $SB*(1+float('$SNAP_SIZE_TOL_PCT')/100) else 1)"; then
    echo "the live index is $(hr "$LB") but snapshot $RS holds only $(hr "$SB"): events arrived after the snapshot, so the S3 copy is not complete"
    return 1
  fi
  if [ "$VERIFY_SNAPSHOT" = "count" ] && [ "$MODE" = "apply" ]; then
    if [ -n "$FA" ] && [ "$FA" -lt "$(python3 -c "print(int($LB*($FREE_FACTOR+1)))")" ]; then echo "not enough free disk to restore snapshot $RS for the document count check"; return 1; fi
    TMPN="codec-verify-$(date +%s)"; VERIFY_TMP="$TMPN"
    if ! cl -XPOST "$U/_snapshot/$RQ/$SQ/_restore?wait_for_completion=true" -d "{\"indices\":\"$IX\",\"include_global_state\":false,\"rename_pattern\":\"(.+)\",\"rename_replacement\":\"$TMPN\",\"index_settings\":{\"index.number_of_replicas\":0,\"index.auto_expand_replicas\":false},\"ignore_index_settings\":[\"index.plugins.index_state_management.policy_id\",\"index.opendistro.index_state_management.policy_id\"]}" | grep -q '"failed":0'; then
      c -XDELETE "$U/$TMPN" >/dev/null 2>&1; VERIFY_TMP=""; echo "restoring snapshot $RS for the document count check failed"; return 1
    fi
    c -XPOST "$U/$TMPN/_refresh" >/dev/null
    SD=$(doccount "$TMPN")
    c -XDELETE "$U/$TMPN" >/dev/null 2>&1; VERIFY_TMP=""
    case "$SD" in ''|*[!0-9]*|-1) echo "could not count the restored copy of snapshot $RS"; return 1;; esac
    if [ "$LD" -gt "$SD" ]; then echo "the live index has $LD docs but snapshot $RS has $SD: $((LD-SD)) doc(s) are not in the S3 copy"; return 1; fi
    VERIFY_NOTE="doc count verified against the snapshot ($SD docs there, $LD live)"
  else
    VERIFY_NOTE="size verified against the snapshot ($(hr "$SB") there, $(hr "$LB") live)"
  fi
  return 0
}
VERIFY_NOTE=""; VOUT=$(mktemp)
# ---------- METHOD=shrink: one data node only, and recovery after an interrupted run ----------
SHARDS_REMOVED=0; PLAN_SHARDS_REMOVED=0; TMPIDX=""; SHRINK_DELETED=0
exists_code(){ c -o /dev/null -w '%{http_code}' -I "$U/$1"; }
if [ "$METHOD" = "shrink" ]; then
  DN=$(c "$U/_nodes?filter_path=nodes.*.roles" | python3 -c "import sys,json;print(sum(1 for n in json.load(sys.stdin)['nodes'].values() if 'data' in n['roles']))" 2>/dev/null)
  if [ "$DN" != "1" ]; then log "STOP  METHOD=shrink is only for clusters with exactly one data node (found '${DN:-unknown}'): with several data nodes the shards are spread on purpose, and a shrink would first need them all on one node"; exit 3; fi
  if [ "$MODE" = "apply" ] && [ "${CONFIRM_SHRINK:-no}" != "yes" ]; then
    log "STOP  METHOD=shrink changes the number of shards, deletes and recreates each index, and re-attaches its ISM policy. Set CONFIRM_SHRINK=yes to proceed on purpose. For compression without touching shards, leave METHOD unset (the default merge method); nothing done"; exit 3
  fi
fi
# Recovery after an interrupted shrink runs on EVERY apply run, whatever METHOD is: an original that was deleted while its merged
# copy exists must come back even if nobody runs the shrink again.
if [ "$MODE" = "apply" ]; then
    for T in $(c "$U/_cat/indices/codec-shrink-tmp-*?h=index" | grep '^codec-shrink-tmp-'); do
      B=${T#codec-shrink-tmp-}; TC=$(doccount "$T")
      if [ "$(exists_code "$B")" = "404" ]; then
        log "RECOVER $B is missing but its merged copy $T ($TC docs) exists (an earlier run was interrupted after the delete): cloning it back"
        c -XPOST "$U/$T/_clone/$B" -d '{"settings":{"index.blocks.write":false,"index.number_of_shards":1,"index.number_of_replicas":0,"index.auto_expand_replicas":false}}' | grep -q '"acknowledged":true' || { log "FAILED recovering $B from $T; $T is kept, nothing is lost. Clone it by hand: POST $T/_clone/$B"; exit 2; }
        c "$U/_cluster/health/$B?wait_for_status=green&timeout=${WAIT_TIMEOUT}s" >/dev/null
        BC=$(doccount "$B"); [ "$BC" = "$TC" ] || { log "FAILED recovering $B: $BC docs against $TC in $T; $T is kept"; exit 2; }
        c -XDELETE "$U/$T" >/dev/null; log "RECOVER $B restored from $T ($BC docs); temporary index removed"
      else
        BC=$(doccount "$B")
        if [ "$BC" = "$TC" ]; then
          c -XDELETE "$U/$T" >/dev/null; log "RECOVER removed leftover $T ($TC docs, same as $B). Check that $B has no write block: GET $B/_settings/index.blocks*"
        else
          log "STOP  $T has $TC docs but $B has $BC; stopping so nobody loses data by accident. Compare them by hand, then delete the one you do not need"; exit 2
        fi
      fi
    done
fi
shrink_fail(){
  if [ "$SHRINK_DELETED" = 1 ]; then
    log "FAILED $IDX at step '$1', after the delete of the original was attempted. The verified merged copy is KEPT as $TMPIDX; nothing is lost. Run the script again (it restores $IDX from $TMPIDX) or clone it by hand: POST $TMPIDX/_clone/$IDX"
  else
    log "FAILED $IDX at step '$1'. The original is untouched; removing the temporary copy and restoring its write setting, then stopping."
    c -XDELETE "$U/$TMPIDX" >/dev/null 2>&1
    [ -z "${WRITEBLOCK:-}" ] && c -XPUT "$U/$IDX/_settings" -d '{"index.blocks.write":false}' >/dev/null
  fi
  exit 2
}
# rewrites $IDX as one best_compression shard under the same name; sets NSEG2 BYTES2 MODES2 FD on success
shrink_index(){
  TMPIDX="codec-shrink-tmp-$IDX"; SHRINK_DELETED=0
  [ "$(exists_code "$TMPIDX")" = "404" ] || { log "FAILED $IDX: temporary index $TMPIDX already exists; check it by hand"; exit 2; }
  c "$U/_cluster/health/$IDX?wait_for_status=green&timeout=120s" | grep -q '"timed_out":false' || shrink_fail "index is not green (a shrink needs a green index)"
  c -XPUT "$U/$IDX/_settings" -d '{"index.blocks.write":true}' | grep -q '"acknowledged":true' || shrink_fail "write block"
  c -XPOST "$U/$IDX/_refresh" >/dev/null
  ORIGD=$(doccount "$IDX")
  [ "$ORIGD" != "$BEFORE_DOCS" ] && log "NOTE  $IDX: $ORIGD docs after the write block ($BEFORE_DOCS at the start)"
  c -XPOST "$U/$IDX/_shrink/$TMPIDX" -d "{\"settings\":{\"index.number_of_shards\":1,\"index.number_of_replicas\":$REP,\"index.codec\":\"best_compression\",\"index.blocks.write\":true,\"index.auto_expand_replicas\":false,\"index.routing.allocation.require._name\":null}}" | grep -q '"acknowledged":true' || shrink_fail "shrink"
  c "$U/_cluster/health/$TMPIDX?wait_for_status=green&timeout=${WAIT_TIMEOUT}s" | grep -q '"timed_out":false' || shrink_fail "temporary index not green"
  curl -sk --max-time 86400 -K "$CURLCFG" -XPOST "$U/$TMPIDX/_forcemerge?max_num_segments=1" | grep -q '"failed":0' || shrink_fail "force-merge"
  local cur prev="" i
  settle_tmp(){ prev=""; for i in $(seq 1 24); do c -XPOST "$U/$TMPIDX/_refresh" >/dev/null; c -XPOST "$U/$TMPIDX/_flush" >/dev/null; cur=$(seginfo "$TMPIDX"); [ "$cur" = "$prev" ] && break; prev="$cur"; sleep 5; done; echo "$cur"; }
  read -r NSEG2 BYTES2 MODES2 <<< "$(settle_tmp)"
  if [ "$NSEG2" -gt 1 ]; then curl -sk --max-time 86400 -K "$CURLCFG" -XPOST "$U/$TMPIDX/_forcemerge?max_num_segments=1" >/dev/null; read -r NSEG2 BYTES2 MODES2 <<< "$(settle_tmp)"; fi
  [ "$MODES2" = "BEST_COMPRESSION" ] || shrink_fail "verify codec of the merged copy ($MODES2)"
  TD=$(doccount "$TMPIDX")
  [ "$TD" = "$ORIGD" ] || shrink_fail "verify doc count of the merged copy ($ORIGD in the original, $TD in the copy)"
  # point of no return: from here the merged copy is the only copy on this cluster (the snapshot stays in the repository)
  SHRINK_DELETED=1
  c -XDELETE "$U/$IDX" | grep -q '"acknowledged":true' || shrink_fail "delete original"
  FINALWB=false; [ -n "${WRITEBLOCK:-}" ] && FINALWB=true
  c -XPOST "$U/$TMPIDX/_clone/$IDX" -d "{\"settings\":{\"index.blocks.write\":$FINALWB,\"index.number_of_shards\":1,\"index.number_of_replicas\":$REP,\"index.auto_expand_replicas\":false}}" | grep -q '"acknowledged":true' || shrink_fail "clone back to the original name"
  c "$U/_cluster/health/$IDX?wait_for_status=green&timeout=${WAIT_TIMEOUT}s" | grep -q '"timed_out":false' || shrink_fail "restored index not green"
  c -XPOST "$U/$IDX/_refresh" >/dev/null
  FD=$(doccount "$IDX")
  [ "$FD" = "$TD" ] || shrink_fail "verify doc count of the restored index ($TD expected, $FD found)"
  read -r NSEG2 BYTES2 MODES2 <<< "$(seginfo "$IDX")"
  [ "$MODES2" = "BEST_COMPRESSION" ] || shrink_fail "verify codec of the restored index ($MODES2)"
  c -XDELETE "$U/$TMPIDX" >/dev/null
  SHRINK_DELETED=0
}
# ---------- guards for big indices and long runs ----------
# Disk, per node: the merge needs room for the new copy of that node's shards next to the old ones. Use the watermark the cluster
# itself enforces (crossing high, default 90%, starts relocations; flood_stage, 95%, makes every index on the node read-only and
# stops ingestion): skip the index when any node would go above the LOW watermark (default 85%) at the merge's peak.
MERGE_PEAK_FACTOR=${MERGE_PEAK_FACTOR:-1.0}
WM=$(c "$U/_cluster/settings?include_defaults=true&flat_settings=true" | python3 -c "
import sys,json
d=json.load(sys.stdin); s={}
for k in ('defaults','persistent','transient'): s.update(d.get(k,{}))
print(s.get('cluster.routing.allocation.disk.watermark.low','85%'))" 2>/dev/null)
WM=${WM:-85%}
disk_check(){
  local SHJ ALJ
  SHJ=$(c "$U/_cat/shards/$1?format=json&bytes=b&h=node,store"); ALJ=$(c "$U/_cat/allocation?format=json&bytes=b&h=node,disk.used,disk.total")
  python3 - "$1" "$WM" "${DISK_MAX_PCT:-}" "$MERGE_PEAK_FACTOR" "$SHJ" "$ALJ" <<'PY'
import sys,json,re
idx,wm,override,factor,shj,alj=sys.argv[1:7]
factor=float(factor)
try:
    shards=json.loads(shj); alloc=json.loads(alj)
    assert isinstance(shards,list) and isinstance(alloc,list)
except Exception:
    print('cannot read the shard or disk sizes'); sys.exit(1)
units={'b':1,'kb':1024,'mb':1024**2,'gb':1024**3,'tb':1024**4,'pb':1024**5}
maxpct=None; minfree=None
if override:
    maxpct=float(override)
else:
    w=wm.strip().lower()
    m=re.match(r'^([0-9.]+)\s*(%|[kmgtp]?b)?$',w)
    if m and m.group(2)=='%': maxpct=float(m.group(1))
    elif m and m.group(2): minfree=float(m.group(1))*units[m.group(2)]
    elif m: v=float(m.group(1)); maxpct=v*100 if v<=1 else v
    else: maxpct=85.0
need={}
for s in shards:
    n=s.get('node'); st=s.get('store')
    if not n or st in (None,''): continue
    need[n]=need.get(n,0)+int(st)*factor
worst=None
for a in alloc:
    n=a.get('node')
    if n not in need or a.get('disk.used') in (None,'') or a.get('disk.total') in (None,''): continue
    used=int(a['disk.used']); total=int(a['disk.total']); after=used+need[n]
    pct=100.0*after/total; free=total-after
    ok=(pct<maxpct) if maxpct is not None else (free>minfree)
    if worst is None or pct>worst[1]: worst=(n,pct)
    if not ok:
        lim=('%.0f%% used' % maxpct) if maxpct is not None else ('%.0f GB free' % (minfree/1024**3))
        print('node %s would reach %.1f%% used during the merge (%.1f GB more for its shards of this index); the limit is %s (low watermark %s). Free space first, or convert it on another day' % (n,pct,need[n]/1024**3,lim,wm))
        sys.exit(1)
print('peak disk %.1f%% on %s' % (worst[1],worst[0]) if worst else 'peak disk unknown')
PY
}
# Time window: END_BY=HH:MM (server clock) never starts an index that would not finish before that time. The duration is estimated
# from the speed measured in this run, or RATE_GBH (default 30 GB/h, a cautious single-node figure) before the first index is done.
END_BY=${END_BY:-}; RATE_GBH=${RATE_GBH:-30}; END_TS=0; MERGED_SECS=0; MERGED_BYTES=0; PLANNED_RAW=0
if [ -n "$END_BY" ]; then
  END_TS=$(date -d "$END_BY" +%s 2>/dev/null) || { log "STOP  END_BY=$END_BY is not a time (use HH:MM)"; exit 1; }
  [ "$END_TS" -le "$(date +%s)" ] && END_TS=$((END_TS+86400))
  log "time window: no index starts unless it can finish before $(date -d @"$END_TS" '+%F %H:%M')"
fi
est_secs(){ python3 -c "
b=$1; ms=$MERGED_SECS; mb=$MERGED_BYTES
rate=(mb/ms) if ms>=60 and mb>0 else float('$RATE_GBH')*1024**3/3600
print(int(b/rate), '%.0f' % (rate*3600/1024**3))"; }
# Ingestion: stop between indices when the write thread pool rejected requests since the previous index (REJECT_STOP=no disables)
REJECT_STOP=${REJECT_STOP:-yes}
write_rejected(){ c "$U/_nodes/stats/thread_pool?filter_path=nodes.*.thread_pool.write.rejected" | python3 -c "import sys,json;print(sum(n['thread_pool']['write']['rejected'] for n in json.load(sys.stdin)['nodes'].values()))" 2>/dev/null || echo -1; }
REJ_LAST=""
# Load guards checked before each index (a started merge cannot be paused, so the script only decides whether to START the next one):
#   CPU_STOP_PCT (default 90): stop when any node's OS CPU is at or above this percent
#   FRESHNESS_STOP_SEC (default 0 = off): stop when the newest alert is older than this many seconds (ingestion is lagging behind);
#                      only for clusters with a steady flow of alerts, 900 is a good value there
CPU_STOP_PCT=${CPU_STOP_PCT:-90}; FRESHNESS_STOP_SEC=${FRESHNESS_STOP_SEC:-0}
load_check(){
  local CPU LAG
  if [ "$CPU_STOP_PCT" != "0" ]; then
    CPU=$(c "$U/_nodes/stats/os?filter_path=nodes.*.name,nodes.*.os.cpu.percent" | python3 -c "
import sys,json
d=json.load(sys.stdin)['nodes'].values(); b=[(n['name'],n['os']['cpu']['percent']) for n in d if n['os']['cpu']['percent']>=float('$CPU_STOP_PCT')]
print(', '.join('%s %s%%' % x for x in b))" 2>/dev/null)
    [ -n "$CPU" ] && { echo "CPU at or above ${CPU_STOP_PCT}% on: $CPU"; return 1; }
  fi
  if [ "$FRESHNESS_STOP_SEC" != "0" ]; then
    LAG=$(c "$U/wazuh-alerts-4.x-*/_search" -d '{"size":1,"sort":[{"timestamp":"desc"}],"_source":["timestamp"]}' | python3 -c "
import sys,json,datetime
ts=json.load(sys.stdin)['hits']['hits'][0]['_source']['timestamp']
t=datetime.datetime.strptime(ts[:23]+ts[23:].replace(':',''),'%Y-%m-%dT%H:%M:%S.%f%z')
print(int((datetime.datetime.now(datetime.timezone.utc)-t).total_seconds()))" 2>/dev/null)
    if [ -n "$LAG" ] && [ "$LAG" -gt "$FRESHNESS_STOP_SEC" ]; then echo "the newest alert is ${LAG}s old (limit ${FRESHNESS_STOP_SEC}s): ingestion is lagging"; return 1; fi
  fi
  return 0
}
SHRINK_MAX_SHARD_GB=${SHRINK_MAX_SHARD_GB:-40}
# Active-write guard, independent of the date in the name: an index that is still receiving documents is never closed (a closed
# or write-blocked index rejects bulk writes with a 4xx error, and Filebeat DROPS such events instead of retrying them).
#   1) the newest document (timestamp, else @timestamp) must be older than WRITE_QUIET_MIN minutes (default 60; dry run and apply)
#   2) apply mode, right before the index is closed: the index's write counter must not move during WRITE_PROBE_SEC (default 15)
# WRITE_GUARD=no turns it off (never on production).
WRITE_GUARD=${WRITE_GUARD:-yes}; WRITE_QUIET_MIN=${WRITE_QUIET_MIN:-60}; WRITE_PROBE_SEC=${WRITE_PROBE_SEC:-15}
newest_age(){ # seconds since the newest document of $1, empty if unknown
  local F R
  for F in timestamp @timestamp; do
    R=$(c "$U/$1/_search" -d "{\"size\":0,\"aggs\":{\"n\":{\"max\":{\"field\":\"$F\"}}}}" | python3 -c "
import sys,json,time
v=json.load(sys.stdin).get('aggregations',{}).get('n',{}).get('value')
print(int(time.time()-v/1000) if v else '')" 2>/dev/null)
    [ -n "$R" ] && { echo "$R"; return; }
  done
}
write_total(){ c "$U/$1/_stats/indexing" | python3 -c "import sys,json;print(json.load(sys.stdin)['_all']['primaries']['indexing']['index_total'])" 2>/dev/null; }
quiet_check(){ # $1 index, $2 probe yes/no; prints the reason and returns 1 when the index is still receiving writes
  [ "$WRITE_GUARD" = "no" ] && return 0
  local A W1 W2
  A=$(newest_age "$1")
  if [ -n "$A" ] && [ "$A" -lt $((WRITE_QUIET_MIN*60)) ]; then echo "its newest document is only $((A/60)) min old (WRITE_QUIET_MIN=$WRITE_QUIET_MIN)"; return 1; fi
  if [ "$2" = "yes" ]; then
    W1=$(write_total "$1"); sleep "$WRITE_PROBE_SEC"; W2=$(write_total "$1")
    if [ -z "$W1" ] || [ -z "$W2" ]; then echo "its write counter could not be read"; return 1; fi
    if [ "$W2" -gt "$W1" ]; then echo "$((W2-W1)) document(s) were written to it during a ${WRITE_PROBE_SEC}s check"; return 1; fi
  fi
  return 0
}
# ISM race guard: instead of a fixed MAX_AGE_DAYS, read the index's own ISM policy and skip it when the policy will close or delete
# it within ISM_MARGIN_DAYS (default 2) of its age (ISM measures age from the index creation date), or is already due to.
# Policies that are completed or disabled cannot act, so they never block. ISM_RACE_OK=yes turns the guard off.
ISM_MARGIN_DAYS=${ISM_MARGIN_DAYS:-2}
ism_guard(){
  [ "${ISM_RACE_OK:-no}" = "yes" ] && return 0
  local EX PID POLJ
  EX=$(c "$U/_plugins/_ism/explain/$1")
  PID=$(python3 -c "import sys,json;e=json.load(sys.stdin).get('$1',{});print(e.get('policy_id') or '')" <<< "$EX" 2>/dev/null)
  [ -z "$PID" ] && return 0
  POLJ=$(c "$U/_plugins/_ism/policies/$(python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1],safe=''))" "$PID")")
  python3 - "$1" "$EX" "$POLJ" "$ISM_MARGIN_DAYS" <<'PY'
import sys,json,time,re
idx=sys.argv[1]; margin=float(sys.argv[4])
try:
    e=json.loads(sys.argv[2]).get(idx,{}); p=json.loads(sys.argv[3])['policy']
except Exception:
    print('could not read the ISM policy of this index'); sys.exit(1)
if e.get('policy_completed') or e.get('enabled') is False: sys.exit(0)
states={s['name']:s for s in p.get('states',[])}
cur=(e.get('state') or {}).get('name') or p.get('default_state')
now=time.time()*1000
age=(now-float(e.get('index_creation_date') or now))/86400000.0
def kills(name):
    return sorted({k for a in states.get(name,{}).get('actions',[]) for k in a if k in ('delete','close')})
def days(v):
    m=re.match(r'^([0-9.]+)\s*(d|h|m|s|ms)$',str(v).strip())
    if not m: return None
    return float(m.group(1))/{'d':1,'h':24,'m':1440,'s':86400,'ms':86400000}[m.group(2)]
if kills(cur):
    print('ISM policy %s is in state "%s", which will %s it now' % (p.get('policy_id'),cur,'/'.join(kills(cur)))); sys.exit(1)
# walk every state reachable from the current one; the earliest index age at which a close/delete state can be entered is its due age
seen=set(); todo=[(cur,0.0)]; due=None; what=None
while todo:
    s,minage=todo.pop()
    if s in seen: continue
    seen.add(s)
    for t in states.get(s,{}).get('transitions',[]):
        cond=t.get('conditions') or {}
        if not cond: a=minage
        elif 'min_index_age' in cond and days(cond['min_index_age']) is not None: a=max(minage,days(cond['min_index_age']))
        else: a=minage            # size/doc-count/cron conditions can fire any time: treat as now
        nxt=t.get('state_name')
        if kills(nxt) and (due is None or a<due): due=a; what='/'.join(kills(nxt))
        todo.append((nxt,a))
if due is not None and due-age < margin:
    if due<=age: print('ISM policy %s is due to %s it (at age %.1f d; it is %.1f d old by its creation date)' % (p.get('policy_id'),what,due,age))
    else: print('ISM policy %s will %s it in %.1f day(s) (at age %.1f d; it is %.1f d old)' % (p.get('policy_id'),what,due-age,due,age))
    sys.exit(1)
PY
}
DONE=0; PLANNED_BYTES=0; PLANNED_DISK=0; PLANNED_N=0; PLANNED_CLOSED=0; FREED_BYTES=0; FREED_DISK=0; CONVERTED_BYTES=0; PLANNED_UPLOAD=0; UPLOAD_NEXT=0
snaps_running(){ c "$U/_snapshot/_status" | python3 -c "import sys,json;print(len(json.load(sys.stdin).get('snapshots',[])))" 2>/dev/null || echo 0; }
while read -r IDX STATUS SIZE AGE REP; do
  [ -z "$IDX" ] && continue
  REP=${REP:-0}
  # graceful stop for long runs: create this file and the script stops BEFORE starting the next index
  if [ "$MAX_RUNTIME_SEC" -gt 0 ] && [ $(( $(date +%s) - START_TS )) -ge "$MAX_RUNTIME_SEC" ]; then log "STOP  runtime budget of ${MAX_RUNTIME_SEC}s used up, stopping before $IDX (nothing is half-done); the next run continues"; break; fi
  if [ "$MAX_GB_PER_RUN" != "0" ] && python3 -c "import sys;sys.exit(0 if $CONVERTED_BYTES >= float('$MAX_GB_PER_RUN')*1024**3 else 1)"; then log "STOP  per-run data cap of ${MAX_GB_PER_RUN} GB reached ($(hr "$CONVERTED_BYTES") converted), stopping before $IDX; the next run continues"; break; fi
  if [ -f "${STOP_FILE:-./convert-codec.stop}" ]; then log "STOP  stop file ${STOP_FILE:-./convert-codec.stop} found, stopping before $IDX (nothing is half-done)"; break; fi
  ORIG_CLOSED=0
  if [ "$AGE" -lt 0 ]; then log "SKIP  $IDX: dated in the future, not a real daily index (for example a leftover sample index of an old script version: check it, then delete it)"; continue; fi
  if [ "$AGE" -lt "$SKIP_RECENT_DAYS" ]; then log "SKIP  $IDX: dated within the last $SKIP_RECENT_DAYS days (still being written)"; continue; fi
  if [ "$MAX_AGE_DAYS" -gt 0 ] && [ "$AGE" -gt "$MAX_AGE_DAYS" ]; then log "SKIP  $IDX: older than MAX_AGE_DAYS=$MAX_AGE_DAYS"; continue; fi
  POL=$(ism_policy "$IDX")
  if [ "$POL" != "-" ] && [ "$ISM_OK" != "yes" ]; then log "SKIP  $IDX: managed by ISM policy $POL (set ISM_OK=yes to include)"; continue; fi
  if [ "$POL" != "-" ] && ! ISMWHY=$(ism_guard "$IDX"); then log "SKIP  $IDX: converting it now would race its ISM policy: $ISMWHY (ISM_RACE_OK=yes overrides)"; continue; fi
  if [ "$STATUS" != "open" ]; then
    if [ "$INCLUDE_CLOSED" != "yes" ]; then log "SKIP  $IDX: index is closed (set INCLUDE_CLOSED=yes to open, convert and close it again)"; continue; fi
    if [ "$MODE" != "apply" ]; then
      log "PLAN  $IDX: CLOSED index, would be opened, converted and closed again (size not visible while closed), ISM policy $POL"
      PLANNED_CLOSED=$((PLANNED_CLOSED+1)); continue
    fi
    if [ "$MAX_INDICES" -gt 0 ] && [ "$DONE" -ge "$MAX_INDICES" ]; then log "stopping: MAX_INDICES=$MAX_INDICES reached"; break; fi
    log "OPEN  $IDX: was closed, opening it for the conversion"
    c -XPOST "$U/$IDX/_open" | grep -q '"acknowledged":true' || { log "FAILED $IDX at step 'open closed index'; stopping."; exit 2; }
    c "$U/_cluster/health/$IDX?wait_for_status=yellow&timeout=${WAIT_TIMEOUT}s" >/dev/null
    ORIG_CLOSED=1
  fi
  reclose(){ if [ "$ORIG_CLOSED" = 1 ]; then c -XPOST "$U/$IDX/_close" >/dev/null; log "      $IDX closed again (its original state)"; fi; }
  LEFT=$(c "$U/$IDX/_search?size=0&track_total_hits=true" -d "{\"query\":{\"ids\":{\"values\":[$ALLIDS]}}}" | python3 -c "import sys,json;print(json.load(sys.stdin)['hits']['total']['value'])" 2>/dev/null)
  if [ "${LEFT:-0}" -gt 0 ]; then
    if [ "$MODE" = "apply" ]; then
      # a write-blocked index rejects the deletes: lift the block for the cleanup and put it back
      LWB=""; [ "$(flag "$IDX" index.blocks.write)" = "true" ] && { LWB=1; c -XPUT "$U/$IDX/_settings" -d '{"index.blocks.write":false}' >/dev/null; }
      del_markers "$IDX" "$ALLIDS"; LRC=$?
      [ -n "$LWB" ] && c -XPUT "$U/$IDX/_settings" -d '{"index.blocks.write":true}' >/dev/null
      [ "$LRC" = 0 ] || { log "FAILED $IDX at step 'remove leftover markers'; the index is otherwise untouched, stopping."; reclose; exit 2; }
      log "NOTE  $IDX: removed $LEFT leftover marker document(s) from an earlier interrupted run"
    else
      log "NOTE  $IDX: has $LEFT leftover marker document(s) from an interrupted run (apply mode removes them)"
    fi
  fi
  read -r NSEG BYTES MODES <<< "$(seginfo "$IDX")"
  SH=$(flag "$IDX" index.number_of_shards); case "$SH" in ''|false|*[!0-9]*) SH=1;; esac
  DOSHRINK=0; SHRINK_NOTE=""
  if [ "$METHOD" = "shrink" ] && [ "$SH" -gt 1 ]; then DOSHRINK=1; SHRINK_NOTE=", SHRINK $SH shards -> 1 (same index name)"; fi
  # one shard of more than SHRINK_MAX_SHARD_GB (default 40) is too big (slow recovery and relocation): convert those in place instead
  if [ "$DOSHRINK" = 1 ] && python3 -c "import sys;sys.exit(0 if $BYTES > float('$SHRINK_MAX_SHARD_GB')*1024**3 else 1)"; then
    DOSHRINK=0; SHRINK_NOTE=", too big for one shard (over ${SHRINK_MAX_SHARD_GB} GB): converted in place, shards kept"
  fi
  if [ "$MODES" = "BEST_COMPRESSION" ] && [ "$DOSHRINK" = 0 ]; then log "SKIP  $IDX: already best_compression ($BYTES bytes)"; reclose; continue; fi
  if [ "$(flag "$IDX" index.blocks.read_only)" = "true" ] || [ "$(flag "$IDX" index.blocks.read_only_allow_delete)" = "true" ]; then log "SKIP  $IDX: read_only block (disk watermark or manual); resolve first"; reclose; continue; fi
  SNAPHIT=""
  if ! SNAPHIT=$(snap_ok "$IDX"); then log "SKIP  $IDX: no usable snapshot: $(snap_why "$IDX")"; reclose; continue; fi
  AVAIL=$(minfree)
  if ! DISKNOTE=$(disk_check "$IDX"); then log "SKIP  $IDX: not enough disk headroom: $DISKNOTE"; reclose; continue; fi
  if [ "$MODE" != "apply" ]; then
    VERIFY_NOTE=""
    if ! QW=$(quiet_check "$IDX" no); then log "SKIP  $IDX: still receiving writes: $QW"; continue; fi
    if ! verify_snapshot "$IDX" "$SNAPHIT" "$BYTES" "" "$AVAIL" > "$VOUT"; then log "SKIP  $IDX: snapshot check failed: $(cat "$VOUT")"; continue; fi
    EST=$(python3 -c "print(int($BYTES*$RATIO))")
    log "PLAN  $IDX: $(hr "$BYTES"), $NSEG segment(s), mode $MODES -> estimated release about $(hr "$EST") of primary data ($(python3 -c "print('%.0f' % ($RATIO*100))")% ratio), ISM policy $POL${SHRINK_NOTE}, $DISKNOTE, covered by snapshot ${SNAPHIT:-not required}${VERIFY_NOTE:+ ($VERIFY_NOTE)}"
    [ "$DOSHRINK" = 1 ] && PLAN_SHARDS_REMOVED=$((PLAN_SHARDS_REMOVED+SH-1))
    PLANNED_RAW=$((PLANNED_RAW+BYTES))
    PLANNED_BYTES=$((PLANNED_BYTES+EST)); PLANNED_DISK=$((PLANNED_DISK+EST*(1+REP))); PLANNED_UPLOAD=$((PLANNED_UPLOAD+BYTES-EST)); PLANNED_N=$((PLANNED_N+1)); continue
  fi
  if [ "$MAX_INDICES" -gt 0 ] && [ "$DONE" -ge "$MAX_INDICES" ]; then log "stopping: MAX_INDICES=$MAX_INDICES reached"; reclose; break; fi
  if [ "$END_TS" -gt 0 ]; then
    read -r ES ER <<< "$(est_secs "$BYTES")"
    if [ $(( $(date +%s) + ES )) -gt "$END_TS" ]; then
      log "STOP  $IDX ($(hr "$BYTES")) needs about $((ES/60)) min at about $ER GB/h and would not finish before END_BY=$END_BY; stopping before it (nothing is half-done), the next run continues"; reclose; break
    fi
  fi
  if [ "$REJECT_STOP" = "yes" ]; then
    RJ=$(write_rejected)
    if [ -n "$REJ_LAST" ] && [ "$RJ" -gt "$REJ_LAST" ] 2>/dev/null; then
      log "STOP  the write thread pool rejected $((RJ-REJ_LAST)) request(s) since the previous index: ingestion is struggling, stopping before $IDX (nothing is half-done). Run again in a quieter period"; reclose; break
    fi
    REJ_LAST=$RJ
  fi
  if ! LW=$(load_check); then log "STOP  $LW; stopping before $IDX (nothing is half-done), the next run continues"; reclose; break; fi
  H=$(health); [ "$H" = "red" ] && { log "STOP  cluster health is red"; exit 2; }
  if ! HM=$(heap_check); then log "STOP  $HM; stopping before $IDX (nothing is half-done)"; reclose; exit 3; fi
  if ! NM=$(nodes_check); then log "STOP  $NM; stopping before $IDX (nothing is half-done)"; reclose; exit 3; fi
  IDXH=$(idx_health "$IDX")
  # an index that is being snapshotted cannot be closed, and a snapshot that starts during the conversion could catch it closed:
  # wait for running snapshots to finish before touching the next index
  SW=${SNAPSHOT_WAIT_SEC:-$((SNAPSHOT_WAIT_MIN*60))}; WAITED=0
  while [ "$(snaps_running)" -gt 0 ]; do
    if [ "$WAITED" -ge "$SW" ]; then log "STOP  a snapshot is still running after ${SW}s (an index being snapshotted cannot be closed); stopping before $IDX, nothing is half-done, the next run continues"; reclose; break 2; fi
    [ "$WAITED" -eq 0 ] && log "WAIT  a snapshot is running; waiting up to ${SW}s before starting $IDX"
    sleep 10; WAITED=$((WAITED+10))
  done
  c -XPOST "$U/$IDX/_refresh" >/dev/null
  BEFORE_DOCS=$(doccount "$IDX")
  VERIFY_NOTE=""
  if ! verify_snapshot "$IDX" "$SNAPHIT" "$BYTES" "$BEFORE_DOCS" "$AVAIL" > "$VOUT"; then log "SKIP  $IDX: snapshot check failed: $(cat "$VOUT") (index left untouched)"; reclose; continue; fi
  [ -n "$VERIFY_NOTE" ] && log "      $VERIFY_NOTE"
  # last check right before the index is closed or write-blocked: nothing may still be writing to it
  if ! QW=$(quiet_check "$IDX" yes); then log "SKIP  $IDX: still receiving writes: $QW (index left untouched)"; reclose; continue; fi
  log "START $IDX: $BYTES bytes, $NSEG segment(s), $BEFORE_DOCS docs"
  IDX_T0=$(date +%s)
  took(){ local T=$(( $(date +%s) - IDX_T0 )); [ "$T" -lt 1 ] && T=1; MERGED_SECS=$((MERGED_SECS+T)); MERGED_BYTES=$((MERGED_BYTES+BYTES))
    log "      took $((T/60)) min $((T%60)) s ($(python3 -c "print('%.1f' % ($BYTES/1024**3/($T/3600.0)))") GB/h for this index)"; }
  fail(){ log "FAILED $IDX at step '$1'. Making sure the index is open and the write block is restored, then stopping.$( [ "$ORIG_CLOSED" = 1 ] && echo " The index was closed before the run: close it again after you have checked it.")"; c -XPOST "$U/$IDX/_open" >/dev/null; [ -n "${WRITEBLOCK:-}" ] && c -XPUT "$U/$IDX/_settings" -d '{"index.blocks.write":true}' >/dev/null; exit 2; }
  WRITEBLOCK=""; [ "$(flag "$IDX" index.blocks.write)" = "true" ] && WRITEBLOCK=1
  if [ -n "$SNAPSHOT_REPO" ]; then
    SN="codec-pre-$IDX-$(date +%Y%m%d%H%M%S)"
    ST=$(cl -XPUT "$U/_snapshot/$SNAPSHOT_REPO/$SN?wait_for_completion=true" -d "{\"indices\":\"$IDX\",\"include_global_state\":false}" | python3 -c "import sys,json;print(json.load(sys.stdin).get('snapshot',{}).get('state','ERROR'))")
    [ "$ST" = "SUCCESS" ] || fail "snapshot ($ST)"
    log "      snapshot $SN SUCCESS"
  fi
  if [ "$DOSHRINK" = 1 ]; then
    [ "$POL" != "-" ] && log "NOTE  $IDX: ISM policy $POL: the index is recreated, so an ISM template matching its name may attach the policy again (new creation date, possibly a second snapshot). ISM_AFTER_SHRINK=remove detaches it"
    shrink_index
    if [ "${ISM_AFTER_SHRINK:-keep}" = "remove" ]; then
      c -XPOST "$U/_plugins/_ism/remove/$IDX" | grep -q '"failures":false' && log "      $IDX: ISM policy detached after the shrink (ISM_AFTER_SHRINK=remove)" || log "NOTE  $IDX: could not detach the ISM policy; check POST _plugins/_ism/remove/$IDX by hand"
    fi
    log "DONE  $IDX: $BYTES -> $BYTES2 bytes ($(python3 -c "print('%.1f' % (100*(1-$BYTES2/$BYTES)))")% smaller), $FD docs (was $BEFORE_DOCS), shrunk from $SH shard(s) to 1, $NSEG2 segment(s), same index name"
    FREED_BYTES=$((FREED_BYTES+BYTES-BYTES2)); FREED_DISK=$((FREED_DISK+(BYTES-BYTES2)*(1+REP))); CONVERTED_BYTES=$((CONVERTED_BYTES+BYTES)); UPLOAD_NEXT=$((UPLOAD_NEXT+BYTES2)); SHARDS_REMOVED=$((SHARDS_REMOVED+SH-1))
    log "      $IDX released $(hr $((BYTES-BYTES2))) of primary data and $((SH-1)) shard(s)"
    took
    reclose
    DONE=$((DONE+1))
    continue
  fi
  c -XPOST "$U/$IDX/_close" | grep -q '"acknowledged":true' || fail "close"
  c -XPUT "$U/$IDX/_settings" -d '{"index.codec":"best_compression"}' | grep -q '"acknowledged":true' || fail "set codec"
  c -XPOST "$U/$IDX/_open" | grep -q '"acknowledged":true' || fail "open"
  # an index that was green must be green again (all replicas back) before the merge: a replica still recovering would miss the
  # merge and keep its old segments
  WANT=yellow; [ "$IDXH" = "green" ] && WANT=green
  c "$U/_cluster/health/$IDX?wait_for_status=$WANT&timeout=${WAIT_TIMEOUT}s" | grep -q '"timed_out":false' || fail "waiting for $WANT after reopening"
  [ -n "$WRITEBLOCK" ] && c -XPUT "$U/$IDX/_settings" -d '{"index.blocks.write":false}' >/dev/null
  # one marker is not enough on a multi-shard index: only the shard that receives it gets a second segment, and
  # the other shards would keep their old segments. So write many markers and check that EVERY shard got one.
  SHARDS=$(flag "$IDX" index.number_of_shards); case "$SHARDS" in ''|false) SHARDS=1;; esac
  NMARK=$((SHARDS*12))
  MIDS=$(python3 -c "print(','.join('\"codec-rewrite-marker-%d\"' % i for i in range(1,$NMARK+1)))")
  python3 -c "
import json
for i in range(1,$NMARK+1):
    print(json.dumps({'index':{'_id':'codec-rewrite-marker-%d' % i}}))
    print(json.dumps({'@timestamp':'1970-01-01T00:00:00Z','full_log':'temporary marker, deleted after the merge'}))
" | c -XPOST "$U/$IDX/_bulk?refresh=true" --data-binary @- | grep -q '"errors":false' || fail "marker write"
  for s in $(seq 0 $((SHARDS-1))); do
    N=$(c "$U/$IDX/_search?preference=_shards:$s&size=0&track_total_hits=true" -d "{\"query\":{\"ids\":{\"values\":[$MIDS]}}}" | python3 -c "import sys,json;print(json.load(sys.stdin)['hits']['total']['value'])")
    [ "${N:-0}" -gt 0 ] || fail "marker missing on shard $s"
  done
  c -XPOST "$U/$IDX/_flush" >/dev/null
  curl -sk --max-time 86400 -K "$CURLCFG" -XPOST "$U/$IDX/_forcemerge?max_num_segments=1" | grep -q '"failed":0' || fail "force-merge"
  # The merge above is the conversion: every segment is rewritten with best_compression. The markers are only deleted now,
  # without a second merge: a second force-merge rewrote the whole index again and still kept the deleted markers (soft-delete
  # retention), so it doubled the time for nothing (lab-measured). The deleted markers stay as ~12 deleted docs per shard,
  # invisible to searches and doc counts (they show up only as docs.deleted).
  del_markers "$IDX" "$MIDS" || fail "remove markers (the compression itself is complete; see the server answers above)"
  [ -n "$WRITEBLOCK" ] && c -XPUT "$U/$IDX/_settings" -d '{"index.blocks.write":true}' >/dev/null
  WRITEBLOCK=""
  # the segment list lags right after a merge: wait until two reads agree. Merge once more ONLY if an old (uncompressed) segment
  # is still there; an extra small segment from a late event is already best_compression and needs no second full rewrite.
  settled(){ local prev="" cur i; for i in $(seq 1 24); do c -XPOST "$U/$IDX/_refresh" >/dev/null; c -XPOST "$U/$IDX/_flush" >/dev/null; cur=$(seginfo "$IDX"); [ "$cur" = "$prev" ] && break; prev="$cur"; sleep 5; done; echo "$cur"; }
  read -r NSEG2 BYTES2 MODES2 <<< "$(settled)"
  if [ "$MODES2" != "BEST_COMPRESSION" ]; then
    log "      $IDX: old segments still present after the merge (mode $MODES2), merging once more"
    curl -sk --max-time 86400 -K "$CURLCFG" -XPOST "$U/$IDX/_forcemerge?max_num_segments=1" >/dev/null
    read -r NSEG2 BYTES2 MODES2 <<< "$(settled)"
  fi
  AFTER_DOCS=$(doccount "$IDX")
  MARK=$(c "$U/$IDX/_search?size=0&track_total_hits=true" -d "{\"query\":{\"ids\":{\"values\":[$MIDS]}}}" | python3 -c "import sys,json;print(json.load(sys.stdin)['hits']['total']['value'])")
  [ "$MODES2" = "BEST_COMPRESSION" ] || fail "verify codec (mode $MODES2)"
  # fewer documents than before would mean data loss: stop. More documents only means new events arrived meanwhile.
  [ "$AFTER_DOCS" -ge "$BEFORE_DOCS" ] || fail "verify doc count, documents DROPPED ($BEFORE_DOCS -> $AFTER_DOCS)"
  [ "$AFTER_DOCS" -gt "$BEFORE_DOCS" ] && log "NOTE  $IDX: $((AFTER_DOCS-BEFORE_DOCS)) more document(s) than at the start (new events arrived during the conversion)"
  [ "$MARK" = "0" ] || fail "verify marker removed ($MARK)"
  log "DONE  $IDX: $BYTES -> $BYTES2 bytes ($(python3 -c "print('%.1f' % (100*(1-$BYTES2/$BYTES)))")% smaller), $AFTER_DOCS docs (was $BEFORE_DOCS), $NSEG2 segment(s) across $SHARDS shard(s), all best_compression (a tiny extra segment per shard holds only the deleted markers)"
  FREED_BYTES=$((FREED_BYTES+BYTES-BYTES2)); FREED_DISK=$((FREED_DISK+(BYTES-BYTES2)*(1+REP))); CONVERTED_BYTES=$((CONVERTED_BYTES+BYTES)); UPLOAD_NEXT=$((UPLOAD_NEXT+BYTES2))
  log "      $IDX released $(hr $((BYTES-BYTES2))) of primary data (about $(hr $(((BYTES-BYTES2)*(1+REP)))) on disk with $REP replica(s))"
  took
  reclose
  DONE=$((DONE+1))
done <<< "$LIST"
if [ "$MODE" != "apply" ]; then
  [ "$METHOD" = "shrink" ] && log "SHRINK: $PLAN_SHARDS_REMOVED shard(s) would be removed (3 shards -> 1 per index) and the index names stay the same"
  [ "$PLANNED_RAW" -gt 0 ] && log "TIME: about $(python3 -c "print('%.1f' % ($PLANNED_RAW/1024**3/float('$RATE_GBH')))") h of merging for $(hr "$PLANNED_RAW") at RATE_GBH=$RATE_GBH GB/h (set RATE_GBH to the speed a first apply run reports)"
  log "DRY RUN: $PLANNED_N open index(es) and $PLANNED_CLOSED closed index(es) would be converted. Estimated release on the open ones: $(hr "$PLANNED_BYTES") of primary data, about $(hr "$PLANNED_DISK") on disk including replicas (ratio $(python3 -c "print('%.0f' % ($RATIO*100))")%, $RATIO_NOTE). The $PLANNED_CLOSED closed index(es) are not in this number because their size is not visible while closed. SNAPSHOTS: a converted index is rewritten, so its next snapshot uploads about $(hr "$PLANNED_UPLOAD") of new data in total, and the older snapshots keep their (uncompressed) copies until they expire. Nothing was changed. Re-run with MODE=apply to convert."
else
  [ "$METHOD" = "shrink" ] && log "SHRINK: $SHARDS_REMOVED shard(s) removed in this run"
  [ "$MERGED_SECS" -gt 0 ] && log "SPEED: $(hr "$MERGED_BYTES") converted in $((MERGED_SECS/60)) min = $(python3 -c "print('%.1f' % ($MERGED_BYTES/1024**3/($MERGED_SECS/3600.0)))") GB/h (use this as RATE_GBH for END_BY planning)"
  log "finished: $DONE index(es) converted, released $(hr "$FREED_BYTES") of primary data (about $(hr "$FREED_DISK") on disk including replicas). SNAPSHOTS: the next snapshot of these indices will upload about $(hr "$UPLOAD_NEXT") of rewritten data; older snapshots keep their copies until they expire"
fi
ALR=$(grep -c "already best_compression" "$LOG"); SKP=$(grep -c " SKIP " "$LOG"); OSK=$((SKP-ALR))
gbfmt(){ python3 -c "print('%.2f' % (float('$1')/1024**3))"; }
log "SUMMARY mode=$MODE converted=$DONE planned=$((PLANNED_N+PLANNED_CLOSED)) released_gb=$(gbfmt "$FREED_BYTES") estimated_release_gb=$(gbfmt "$PLANNED_BYTES") already_compressed=$ALR other_skipped=$OSK (other_skipped = recent, closed, ISM, read-only, disk or no snapshot; see the SKIP lines)"
