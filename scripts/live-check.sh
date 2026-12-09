#!/bin/bash
# live-check.sh: READ-ONLY look at an index that is being written right now (default: today's wazuh-alerts index, UTC),
# compared with an older index written before the best_compression template (BASELINE). Changes nothing on the cluster.
#
#   export INDEXER_URL=https://<node>:9200 INDEXER_PASS=...
#   BASELINE=wazuh-alerts-4.x-2026.11.17 ./live-check.sh
# Optional: LIVE=<index> (default today's alerts index), SAMPLE_SEC (60), QUERY_RUNS (15).
set -u
cd "$(dirname "$0")" || exit 1
U=${INDEXER_URL:-https://localhost:9200}; P=${INDEXER_PASS:-$(cat "${INDEXER_PASS_FILE:-/dev/null}" 2>/dev/null)}
[ -z "$P" ] && { echo "set INDEXER_PASS"; exit 1; }
CFG=$(mktemp); chmod 600 "$CFG"; printf 'user = "%s:%s"\n' "${INDEXER_USER:-admin}" "$P" > "$CFG"; trap 'rm -f "$CFG"' EXIT
c(){ curl -sk --max-time 120 -K "$CFG" -H 'Content-Type: application/json' "$@"; }
LIVE=${LIVE:-wazuh-alerts-4.x-$(date -u +%Y.%m.%d)}; BASE=${BASELINE:-}; S=${SAMPLE_SEC:-60}; RUNS=${QUERY_RUNS:-15}
h(){ echo; echo "== $*"; }

h "1. Cluster"
c "$U/_cat/nodes?h=name,heap.percent,cpu" | sed 's/^/  /'

h "2. Is the live index $LIVE compressed?"
for I in $LIVE $BASE; do
  c "$U/$I/_settings/index.codec,index.number_of_shards?flat_settings=true" | python3 -c "
import sys,json
d=json.load(sys.stdin)
for n,v in d.items(): s=v['settings']; print('  %-32s codec setting: %-17s shards: %s' % (n, s.get('index.codec','default'), s.get('index.number_of_shards')))" 2>/dev/null || echo "  $I: not found"
  c "$U/$I/_segments" | python3 -c "
import sys,json,collections
d=json.load(sys.stdin)['indices']; m=collections.Counter(); n=0
for idx in d.values():
    for sh in idx['shards'].values():
        for s in sh[0]['segments'].values():
            n+=1
            for k,v in s.get('attributes',{}).items():
                if 'StoredFieldsFormat.mode' in k: m[v]+=1
print('  %-32s segments: %d  %s' % ('$I', n, dict(m)))" 2>/dev/null
done

h "3. Live ingestion over ${S}s"
w(){ c "$U/_nodes/stats/thread_pool?filter_path=nodes.*.thread_pool.write.rejected" | python3 -c "import sys,json;print(sum(n['thread_pool']['write']['rejected'] for n in json.load(sys.stdin)['nodes'].values()))"; }
d(){ c "$U/$LIVE/_count" | python3 -c "import sys,json;print(json.load(sys.stdin).get('count',0))"; }
D1=$(d); R1=$(w); sleep "$S"; D2=$(d); R2=$(w)
echo "  $((D2-D1)) new documents in ${S}s = $(( (D2-D1)/S )) docs/s into $LIVE; write rejections in the sample: $((R2-R1))"
c "$U/$LIVE/_search" -d '{"size":0,"aggs":{"n":{"max":{"field":"timestamp"}}}}' | python3 -c "
import sys,json,time
v=json.load(sys.stdin)['aggregations']['n']['value']; print('  newest alert is %.0f s old' % (time.time()-v/1000))" 2>/dev/null

h "4. Cost per document: live (compressed) vs baseline (before the template)"
for I in $LIVE $BASE; do
  c "$U/$I/_stats/indexing,merge,docs,store" | python3 -c "
import sys,json
p=json.load(sys.stdin)['_all']['primaries']
it=p['indexing']['index_total']; d=p['docs']['count'] or 1
cost=('indexing %.3f ms/doc  merging %.3f ms/doc (from %d docs indexed since the node last started)' % (p['indexing']['index_time_in_millis']/it, p['merges']['total_time_in_millis']/it, it)) if it else 'no indexing cost available: the node restarted after this index was written'
print('  %-32s %10d docs  %5.0f bytes/doc  %s' % ('$I', p['docs']['count'], p['store']['size_in_bytes']/d, cost))" 2>/dev/null
done
[ -z "$BASE" ] && echo "  (set BASELINE=<an index from before the template> to compare)"

h "5. Query time, median of $RUNS (request cache off)"
q(){ for _ in $(seq 1 "$RUNS"); do c "$U/$1/_search?request_cache=false" -d "$2" | grep -o '"took":[0-9]*' | cut -d: -f2; done | sort -n | sed -n "$(( (RUNS+1)/2 ))p"; }
for I in $LIVE $BASE; do
  echo "  $(printf '%-32s' $I) fetch 100 newest: $(q $I '{"size":100,"sort":[{"timestamp":"desc"}],"query":{"match_all":{}}}') ms   top rules: $(q $I '{"size":0,"aggs":{"r":{"terms":{"field":"rule.id","size":10}}}}') ms"
done

h "6. What the conversion script does with the live index (dry run, changes nothing)"
if [ -f convert-codec.sh ]; then
  for SRD in 2 0; do
    echo "  SKIP_RECENT_DAYS=$SRD: $(MODE=dry-run INDEXER_URL=$U INDEXER_PASS=$P PATTERN=$LIVE SKIP_RECENT_DAYS=$SRD REQUIRE_SNAPSHOT_IN=all ISM_OK=yes LOG=/dev/null bash convert-codec.sh 2>&1 | grep -E '^[0-9-]+ [0-9:]+ (PLAN|SKIP) ' | sed 's/^[0-9-]* [0-9:]* //' | cut -c1-170)"
  done
else echo "  convert-codec.sh not found next to this script"; fi
