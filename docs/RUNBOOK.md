# Wazuh indexer: best_compression rollout runbook

Covers Wazuh 4.14.x indexers (OpenSearch 2.19 based). The aim is to save disk on existing and new `wazuh-alerts-*` / `wazuh-archives-*`
indices **without losing or duplicating data**. Everything here was run on the lab (Wazuh 4.14.9) and on three production clusters
(six production environments, called Cluster A to F below; names withheld), except where a step says "not tested".
Section 5b is the manual procedure (no script) for one index, as used on Cluster F.

---

## 1. Summary of what we learned

### Results so far
| Cluster | What was done | Result |
|---|---|---|
| Lab | codec comparison on real archives, real alerts, synthetic FortiGate data | 30 to 36% smaller |
| Cluster A (3 data nodes) | 1 index converted in place, snapshot doc count verified first | 38.7 GiB -> 24.1 GiB (37.7%), 41,314,830 docs before and after, about 30 min, 0 write rejections |
| Cluster B (1 node, test) | 42 indices in place | 47.8 GiB released, 34 to 41% per index, all doc counts unchanged |
| Cluster C (1 node, 6 GB heap) | 55 indices shrunk 3 -> 1 shard + compressed; then 21 in place | 357.1 GB -> 196.2 GB (45.1%), shards 345 -> 233, heap 77-79% -> 53-68%, doc counts identical to the list taken before |
| Cluster D (2 nodes, rep 0) | 28 indices in place (run-until-done) | about 876 GB released, 41 to 42.5% per index, about 47 GB/h, verify-cluster "no warnings" |
| Cluster A (all backlog, hot/warm) | 65 indices in place, completed 2026-11-30 | 3,860 -> 2,404 GB, 1,455 GB released (37.7%), all alert indices converted, cluster green |
| Cluster E | 29 indices in place, completed 2026-11-28 | 518 GB released (one index skipped: covered only by its snapshot) |
| Cluster F (3 nodes, rep 1, disks at 85%) | 1 index by hand (section 5b), 2026-12-02 | 130.7 GB -> 84.5 GB (35.3%), 123,813,719 docs before and after, about 2 h, replicas and shards unchanged |

Measured on Cluster C after the work: ingestion 0.11 ms per doc, 0 write rejections, newest alert 2 s old, queries 4.2 ms average.
Lab: the codec costs a few ms per 100 documents *fetched*; aggregations are not affected (they read doc values, which the codec does not touch).

### Facts that decide how to do it
1. **best_compression is not the Wazuh default.** Wazuh's template sets no `index.codec`; indices use LZ4 (`BEST_SPEED` in the segments).
2. **The codec is a static setting.** It changes only on a closed index and only affects segments written afterwards, so an existing
   index must be closed, set, opened and fully rewritten. A plain force-merge does not rewrite an index that is already merged, so the
   script writes temporary marker documents to every shard first, then deletes them.
3. **New indices** get the codec from a small extra template (order 10). Never edit Wazuh's own template: Filebeat re-uploads it.
4. **ISM policies matter.** These clusters have `Daily_Snapshot_YYYY_MM` policies: snapshot the index once at 1 day old, **delete it at 46 days**
   (Cluster C loses one day from the dashboard every day; September was already gone). The in-place method keeps the index,
   its creation date and its policy. The shrink method recreates the index, so the policy attaches again with a new creation date
   (snapshot again after 1 day, delete clock restarts).
5. **Snapshots:** per-index snapshots start about 00:05 UTC the next day. A converted index is rewritten, so a policy that snapshots it
   AGAIN uploads it in full (only the compressed size), and older snapshots keep their uncompressed copy until deleted. That is
   duplicate *storage* in the repository, never duplicate *events*.
6. **Heap:** a node with too many shards for its heap trips the circuit breaker (HTTP 429) and every read fails. Cluster C had 345 shards on
   a 6 GB heap (rule of thumb: about 20 shards per GB of heap). The script now stops if any node heap is 90% or more.
7. **Shards:** on a single data node, 3 shards per daily index only cost heap. On several data nodes keep shards = number of data nodes.
8. **Speed:** about 77 GiB/h on Cluster A (3 nodes merging in parallel), 24 to 80 GB/h on one node. One index at a time.

### Mistakes we made and how to avoid them
| What happened | Rule |
|---|---|
| Dev Tools answers came from a different cluster than the shell | Start every Dev Tools session with `GET _cat/nodes?v&h=name` |
| A leftover stop file ended a run immediately | `rm -f convert-codec.stop` before every start |
| The shrink kept running after "stop" was asked | Stopping = `touch convert-codec.stop` and wait for the SUMMARY line |
| Shell waited at `>` after a paste | A heredoc lost its `EOF` line; press Ctrl+C, use the commands below (no heredocs) |
| Script timed out on `localhost` | Always pass `INDEXER_URL=https://<node-ip>:9200` |
| A cut-off `_cat` listing looked like lost indices | Closed indices have empty doc counts; check with `?h=index,status` |
| Shrink re-attached ISM policies | Do not use `METHOD=shrink` unless you accept that (it now needs `CONFIRM_SHRINK=yes`) |
| After a reconnect, `$IDX` / `$T` were empty, so `_cat/segments/$IDX` and `_tasks/$T` silently covered the WHOLE cluster (thousands of segments, every task) | Set the variables again after every reconnect and `echo` them before reading results (section 5b) |
| A merge looked stuck: the segment count stayed at about 30 for an hour | Normal: a copy drops to 1 segment only when its merge ends. Watch the `forcemerge` tasks instead |

---

## 2. Files

All in this repository (`scripts/`, `automation/`, `ansible/`). Copy them to the target server (any host that reaches port 9200; the indexer node is fine).

| File | Purpose |
|---|---|
| `scripts/convert-codec.sh` | Converts existing indices. Dry run by default. Needs bash, curl, python3 |
| `scripts/verify-cluster.py` | Read-only report: health, shards, conversion completeness, leftovers, doc integrity, ISM, ingestion, queries, heap |
| `scripts/codec-test.sh` | Optional: compare default vs best_compression on a sample in the lab |
| `scripts/run-until-done.sh` | Hands-off backlog runner: repeats apply rounds until everything is converted |
| `scripts/live-check.sh` | Read-only check that the write guards protect today's index |
| `automation/` | Weekly systemd job (`codec-convert-run.sh`, `codec-convert@.service/.timer`, `cluster.env.example`, `README.md`) |
| `ansible/` | Playbook / role task that installs the template for new indices |

**Never replace `convert-codec.sh` on a server while a run is going** (bash reads the file while it runs). Check with `pgrep -fa convert-codec.sh`.

### convert-codec.sh settings used in production
| Variable | Value | Why |
|---|---|---|
| `MODE` | `dry-run` / `apply` | nothing changes without `apply` |
| `INDEXER_URL`, `INDEXER_PASS` (or `INDEXER_PASS_FILE`) | node address | password is never on the command line of curl |
| `REQUIRE_SNAPSHOT_IN` | `all` (or repo list) | only convert indices with a successful snapshot taken >= 24 h after the index date |
| `VERIFY_SNAPSHOT` | `size` (default), `count` for the first index | the snapshot must really contain the live data |
| `ISM_OK` | `yes` | indices are ISM-managed on these clusters |
| `MAX_AGE_DAYS` | leave unset (all open indices) | the ISM race guard reads each index's policy and skips only indices it will close or delete within `ISM_MARGIN_DAYS` (2) or is already due to; `ISM_RACE_OK=yes` turns it off |
| `ORDER` | `name_asc` (oldest first) or `size_desc` | |
| `MAX_INDICES`, `MAX_GB_PER_RUN`, `MAX_RUNTIME_MIN` | `1` for the first run; `300` / `360` for nightly runs | limits per run |
| `ESTIMATE` | `sample` in the dry run | measures the ratio on your own data |
| `INCLUDE_CLOSED` | `no` unless you want closed indices converted | closed ones are opened, converted, closed again |
| `HEAP_STOP_PCT` | `90` | stops when heap is high |
| `END_BY`, `RATE_GBH` | `07:30`, measured GB/h | never starts an index that would end after that time |
| `REJECT_STOP` | `yes` | stops when ingestion starts getting rejected |
| `DISK_MAX_PCT` | unset (= low watermark, 85%) | per-node disk limit at the merge peak |
| `METHOD` | leave unset | `shrink` only for single-node clusters, with `CONFIRM_SHRINK=yes` (section 6) |

---

## 3. Before you start: collect and save a baseline

Run on the target environment. Load the connection variables first (never type the password on the command line). Save every output with the date.

```bash
set -a; . ./.env; set +a          # INDEXER_URL, INDEXER_USER, INDEXER_PASS (see env.example)
U=$INDEXER_URL; P=$INDEXER_PASS
curl -sk -u "$INDEXER_USER:$P" "$U/_cat/nodes?v&h=name,node.role,heap.percent,heap.max,ram.max,cpu"
curl -sk -u "$INDEXER_USER:$P" "$U/_cluster/health?pretty"
curl -sk -u "$INDEXER_USER:$P" "$U/_cat/allocation?v&h=node,shards,disk.used,disk.avail,disk.percent"
curl -sk -u "$INDEXER_USER:$P" "$U/_cat/repositories?v"
curl -sk -u "$INDEXER_USER:$P" "$U/_cat/templates/wazuh*?v"
curl -sk -u "$INDEXER_USER:$P" "$U/_plugins/_ism/policies?filter_path=policies.policy.policy_id,policies.policy.states.name,policies.policy.ism_template&pretty"
curl -sk -u "$INDEXER_USER:$P" "$U/_cat/indices/wazuh-alerts-4.x-*,wazuh-archives-4.x-*?h=index,status,pri,docs.count&s=index" > baseline-docs-$(date +%F).txt
```

Then the full report:

```bash
INDEXER_URL=$U INDEXER_PASS="$P" SAMPLE_SEC=120 python3 scripts/verify-cluster.py | tee verify-before-$(date +%F).txt
```

Go / no-go:
- cluster `green`, no relocating or initializing shards
- every node heap below about 80% (otherwise fix heap or shards first: more RAM, fewer shards, see section 6)
- free disk on every data node of at least 1.3 x the largest index
- you know the ISM policy (does it delete? at what age?) and the snapshot schedule (time window)
- every index you plan to convert is covered by a snapshot (the dry run shows it)

Also record the snapshot repository usage, to measure any duplicate storage later:

```bash
curl -sk -u "$INDEXER_USER:$P" "$U/_snapshot/<repo>?pretty"      # shows the location (fs) or bucket (s3)
df -h <fs mount>; du -sh <fs location>/*                    # fs repositories; for S3 note the bucket size
```

---

## 4. Step by step

### Step 1: compress new indices (template)
Multi-node cluster (keep Wazuh's shard count):
```
PUT _template/wazuh-bestcompression
{
  "order": 10,
  "index_patterns": ["wazuh-alerts-4.x-*", "wazuh-archives-4.x-*"],
  "settings": { "index.codec": "best_compression" }
}
```
Single data node AND largest daily index below about 30 GB: one shard as well (used on Cluster C):
```
PUT _template/wazuh-onenode-shards
{
  "order": 10,
  "index_patterns": ["wazuh-alerts-4.x-*"],
  "settings": { "index.number_of_shards": 1, "index.codec": "best_compression" }
}
```
Check the next day (UTC): `GET _cat/indices/wazuh-alerts-4.x-<tomorrow>?v&h=index,pri,rep` and
`GET wazuh-alerts-4.x-<tomorrow>/_settings/index.codec?flat_settings=true`. Undo: `DELETE _template/<name>`.

### Step 2: dry run with a measured estimate
```bash
INDEXER_URL=$U INDEXER_PASS="$P" REQUIRE_SNAPSHOT_IN=all ISM_OK=yes ESTIMATE=sample \
  bash scripts/convert-codec.sh | tee dryrun-$(date +%F).txt
grep -E "PLAN|SKIP|DRY RUN|SUMMARY|STOP" dryrun-*.txt | cut -c1-220
```
Every `PLAN` line names the snapshot that covers the index and "size verified against the snapshot". Typical `SKIP` reasons:
recent (today/yesterday), older than MAX_AGE_DAYS, closed, no usable snapshot (with the reason), not enough disk, read-only block.
The "next snapshot uploads ... GB" sentence only applies if a policy snapshots the same index again (not with one-time per-index snapshots).

### Step 3: first index only, exact check
```bash
rm -f convert-codec.stop
INDEXER_URL=$U INDEXER_PASS="$P" MODE=apply REQUIRE_SNAPSHOT_IN=all ISM_OK=yes \
  ORDER=name_asc MAX_INDICES=1 VERIFY_SNAPSHOT=count bash scripts/convert-codec.sh | tee first-$(date +%F).txt
```
`VERIFY_SNAPSHOT=count` restores the snapshot into a temporary `codec-verify-*` index, compares doc counts, deletes it (6.5 min for 41 GB on Cluster A).
Skip `count` (use the default `size`) on a node with heap pressure: the restore adds shards.
While it runs, from a second terminal:
```bash
curl -sk -u "$INDEXER_USER:$P" "$U/_cat/thread_pool/write?v&h=node_name,queue,rejected"
curl -sk -u "$INDEXER_USER:$P" "$U/_tasks?actions=*forcemerge*&detailed" | grep -c forcemerge     # 1 = still merging
curl -sk -u "$INDEXER_USER:$P" "$U/_cat/allocation?v&h=node,disk.avail,disk.percent"
```
Accept when: `DONE ... N docs (was N)` with equal numbers, 30 to 46% smaller, rejected stays 0, Discover shows that day.
A converted index shows about 30 to 50 `docs.deleted` in `_cat/indices`: those are the script's own deleted marker documents
(invisible to searches and doc counts). That is expected since the one-merge version (2026-11-20).
Note the duration: it sets the batch size. The conversion speed from any run log:
```bash
python3 -c "
import re,sys,datetime
st={};tot=0;secs=0;n=0
for l in open(sys.argv[1]):
    m=re.match(r'(\S+ \S+) (START|DONE)\s+(\S+?):? (\d+)',l)
    if not m: continue
    t=datetime.datetime.strptime(m.group(1),'%Y-%m-%d %H:%M:%S'); i=m.group(3)
    if m.group(2)=='START': st[i]=(t,int(m.group(4)))
    elif i in st: secs+=(t-st[i][0]).total_seconds(); tot+=st[i][1]; n+=1
print('%d indices, %.2f GB in %.2f h = %.1f GB/h' % (n, tot/2**30, secs/3600, tot/2**30/max(secs/3600,1e-9)))
" convert.out
```

### Step 4: batches in the background
Start outside the snapshot window (per-index policies run about 00:05 UTC). The script also waits up to 30 min for a running snapshot.
```bash
rm -f ~/convert-codec.stop
cd ~ && nohup env INDEXER_PASS="$P" INDEXER_URL=$U MODE=apply REQUIRE_SNAPSHOT_IN=all ISM_OK=yes \
  ORDER=name_asc MAX_GB_PER_RUN=300 MAX_RUNTIME_MIN=360 bash scripts/convert-codec.sh > convert-$(date +%F).out 2>&1 &
tail -f ~/convert-$(date +%F).out
```
- Stop safely at any time: `touch ~/convert-codec.stop` (finishes the current index, then stops). Remove the file before the next start.
- Running again continues where it stopped (converted indices are skipped as "already best_compression").
- Plan the number of nights: total GB of the dry run / (GB per hour from step 3 x hours per night). Raise `MAX_GB_PER_RUN` once a night is clean.

### Step 5: verify after every run
```bash
INDEXER_URL=$U INDEXER_PASS="$P" CONVERT_LOG=~/convert-<date>.out SAMPLE_SEC=120 python3 scripts/verify-cluster.py | tee verify-after-$(date +%F).txt
curl -sk -u "$INDEXER_USER:$P" "$U/_cat/indices/wazuh-alerts-4.x-*,wazuh-archives-4.x-*?h=index,status,pri,docs.count&s=index" > after-docs.txt
join <(sort baseline-docs-<date>.txt) <(sort after-docs.txt) | awk '$4!=$7'   # index status pri docs(before) status pri docs(after)
```
The `join` prints only indices whose doc count changed; only today's/yesterday's (still receiving events) may appear. Each day must appear once.
`verify-cluster.py` must show: no temporary indices, no marker documents, every DONE line with equal counts, live counts equal to the log,
0 write rejections, 0 breaker trips in the sample, and a freshness of seconds.

### Step 6: snapshot repository check (duplicate storage)
```bash
for r in $(curl -sk -u "$INDEXER_USER:$P" "$U/_cat/repositories?h=id"); do
  curl -sk -u "$INDEXER_USER:$P" "$U/_snapshot/$r/_all?filter_path=snapshots.snapshot,snapshots.indices,snapshots.state" | python3 -c "
import sys,json
r=sys.argv[1]
for x in json.load(sys.stdin).get('snapshots',[]):
    for i in x['indices']:
        if i.startswith('wazuh-'): print(i, r, x['snapshot'], x['state'])
" "$r"
done > snaplist.txt
awk '{c[$1]++} END{n=0;m=0;for(k in c){n++;if(c[k]>1)m++} print n" indices have snapshots; "m" are in more than one snapshot"}' snaplist.txt
```
Run before and after. With in-place conversion and one-time per-index snapshot policies the number does not change.
If it grows, a policy snapshotted converted indices again: storage only, compressed size. Do not delete old snapshots until the new
one for the same index is SUCCESS and a restore of a sample matches the doc count.

### Step 7: weekly automation (keeps new indices honest)
Follow `automation/README.md`: install, one env file per cluster from `automation/cluster.env.example`, two weeks `MODE=dry-run`, then `apply`.
Syslog tag `codec-convert`: `FAILED` (err) and `were NOT compressed` (warning) should alert the SOC.

### Step 8: performance check (optional, recommended on big clusters)
Ingestion over 5 minutes (no heredoc):
```bash
S(){ curl -sk -u "$INDEXER_USER:$P" "$U/_nodes/stats/indices/indexing,merge?filter_path=nodes.*.indices"; }
S > /tmp/s1.json; sleep 300; S > /tmp/s2.json
python3 -c "
import json
a,b=[json.load(open(f))['nodes'] for f in ('/tmp/s1.json','/tmp/s2.json')]
for k in a:
    i1,i2=a[k]['indices']['indexing'],b[k]['indices']['indexing']
    d=i2['index_total']-i1['index_total']
    print('docs',d,'ms/doc %.3f'%((i2['index_time_in_millis']-i1['index_time_in_millis'])/max(d,1)))
"
```
Queries: compare the SAME index before and after its conversion (comparing two different days mixes cache and segment effects):
```bash
Q(){ for i in $(seq 1 15); do curl -sk -u "$INDEXER_USER:$P" -H 'Content-Type: application/json' "$U/$1/_search?request_cache=false" -d "$2" | grep -o '"took":[0-9]*' | cut -d: -f2; done | sort -n | sed -n 8p; }
FETCH='{"size":100,"sort":[{"timestamp":"desc"}],"query":{"match_all":{}}}'
AGG='{"size":0,"aggs":{"r":{"terms":{"field":"rule.id","size":10}}}}'
echo "fetch=$(Q <index> "$FETCH")ms agg=$(Q <index> "$AGG")ms"
```

---

## 5. Multi-node and big clusters (indices of 100 GB and more)

- Keep the shard count. Merges run on every node in parallel (Cluster A: one 41 GB index in 30 min). Never shrink big indices:
  `METHOD=shrink` converts anything above `SHRINK_MAX_SHARD_GB` (40) in place instead.
- **Disk is checked per node against the cluster's own low watermark** (default 85%): each node's shards of the index are added to its
  used space (worst case, `MERGE_PEAK_FACTOR=1.0`) and the index is skipped if any node would cross it. The PLAN line shows the peak,
  for example `peak disk 72.4% on node-2`. This keeps every node clear of the high watermark (relocations) and the flood stage
  (read-only indices = ingestion stops). `DISK_MAX_PCT=80` sets a stricter limit.
- **Time window:** `END_BY=07:30` never starts an index that cannot finish before 07:30 (server clock). The run measures its own speed
  (`took ... GB/h` after each index, `SPEED:` at the end); before the first index it uses `RATE_GBH` (default 30). Set `RATE_GBH` to the
  speed of your first run. The dry run prints `TIME: about N h of merging`.
- **Ingestion guard:** with `REJECT_STOP=yes` (default) the run stops between indices if the write pool rejected requests.
- A started merge cannot be paused or cancelled (`cancellable: false`). All guards act BEFORE an index starts, so size the window for
  the biggest index: a 150 GB index takes about 1 to 2 h on 3 nodes, 2 to 6 h on one node (estimates; measure yours).
- `ORDER=size_asc` converts the small indices first, so the speed is measured before the big ones start.
- Parallel runs do not speed things up: each node merges one shard at a time (force_merge thread pool = 1).
- Example for an environment with many 150 GB indices, starting in the evening:
```bash
nohup env INDEXER_PASS="$P" INDEXER_URL=$U MODE=apply REQUIRE_SNAPSHOT_IN=all ISM_OK=yes \
  ORDER=size_asc END_BY=07:30 RATE_GBH=60 bash scripts/convert-codec.sh > convert-$(date +%F).out 2>&1 &
```
- Run one cluster at a time per admin, or one run per cluster at most (the systemd job has a lock).
- S3 repositories: restores are limited by `max_restore_bytes_per_sec` (40 MB/s on Cluster C = about 3.4 TB per day). Plan large SOC restores with that.
- Archives indices (`wazuh-archives-4.x-*`) are bigger and compress better; include them only after the alerts went through cleanly.
- Repeated snapshot policies (not one-time per index) re-upload every converted index once: use `MAX_GB_PER_RUN` to spread that.
- **Replicas double the merge work.** Each node merges its own copy, one copy at a time. Cluster F (3 pri + 3 rep, 21.7 GB each,
  2 copies per node): about 50 to 75 min per copy, 2 h for a 130 GB index (about 65 GB/h total) on nodes busy with ingestion.
- **Nodes already above the low watermark.** Closing and reopening an index reallocates its shards, and the allocator refuses a node
  above the low watermark, so that node's copies of the index can stay unassigned (yellow) or be copied to other nodes. If a node is
  at or above it, raise it temporarily for the close/open and the merge only, keeping it below the high watermark, then remove it:
  `PUT _cluster/settings {"transient":{"cluster.routing.allocation.disk.watermark.low":"87%"}}`, afterwards `...:null`.
  It needs the owner's go-ahead (production setting). Proven on Cluster F (node at 85.32%): every shard reopened on its own node.
  The script's disk guard skips such an index instead.

---

## 5b. Manual procedure for one index (no script)

Use it when the script cannot be copied to the cluster or for a single index. It has no snapshot gate and no marker documents,
so the checks below are mandatory. Run from any host that reaches port 9200.

**Only for an index whose copies have more than 1 segment per shard.** A force-merge does nothing on a shard that already has one
segment, so such an index would keep its old codec (the script handles that with marker documents). Check in step 2.

Step 0, password (paste this line alone, then type it):
```bash
read -rp 'indexer user: ' INDEXER_USER; read -rsp 'password: ' P; echo
```
Step 1, variables (again after every reconnect) and the right cluster:
```bash
H=$INDEXER_URL                      # https://<INDEXER_HOST>:9200
IDX=wazuh-alerts-4.x-<YYYY.MM.DD>
C="curl -sk -u $INDEXER_USER:$P"
echo "H=$H IDX=$IDX"; $C "$H/_cat/nodes?v&h=name,node.role,heap.percent"
```
Step 2, pre-checks (read-only). Stop if the codec is already best_compression, health is not green, the newest event is from
today or yesterday (closed indices reject Filebeat writes, and Filebeat drops them), or a shard has only 1 segment:
```bash
$C "$H/$IDX/_settings?flat_settings=true&include_defaults=true" | python3 -c 'import sys,json;d=list(json.load(sys.stdin).values())[0];s={**d.get("defaults",{}),**d["settings"]};[print(k,"=",s.get(k)) for k in ("index.codec","index.number_of_replicas","index.auto_expand_replicas","index.routing.allocation.require.temp")]'
$C "$H/_cat/indices/$IDX?v&h=health,status,pri,rep,docs.count,docs.deleted,store.size,pri.store.size"
$C "$H/$IDX/_search?size=0" -H 'Content-Type: application/json' -d '{"aggs":{"newest":{"max":{"field":"timestamp"}}}}' | python3 -c 'import sys,json;print("newest event:",json.load(sys.stdin)["aggregations"]["newest"]["value_as_string"])'
$C "$H/_cat/segments/$IDX?h=shard,prirep,ip" | sort | uniq -c
BEFORE=$($C "$H/$IDX/_count" | python3 -c 'import sys,json;print(json.load(sys.stdin)["count"])'); echo "docs before: $BEFORE"
```
Step 3, disk per node. The merge adds about 60% of each node's share of the index before freeing the old segments:
```bash
$C "$H/_cat/shards/$IDX?v&h=shard,prirep,state,store,node"
$C "$H/_cat/allocation?h=node,disk.used,disk.total&bytes=b" | awk '{printf "%s %.2f%%\n",$1,100*$2/$3}'
$C "$H/_cluster/settings?include_defaults=true&flat_settings=true" | python3 -c 'import sys,json;d=json.load(sys.stdin);s={**d["defaults"],**d["persistent"],**d["transient"]};[print(k,"=",s[k]) for k in ("cluster.routing.allocation.disk.watermark.low","cluster.routing.allocation.disk.watermark.high")]'
```
A node holding shards of the index at or above the low watermark: see "Nodes already above the low watermark" in section 5.
Step 4, flush, close, set the codec, open, wait for green; every shard must be STARTED on the node it was on before:
```bash
$C -X POST "$H/$IDX/_flush"; echo
$C -X POST "$H/$IDX/_close"; echo
$C -X PUT  "$H/$IDX/_settings" -H 'Content-Type: application/json' -d '{"index.codec":"best_compression"}'; echo
$C -X POST "$H/$IDX/_open?wait_for_active_shards=all"; echo
$C "$H/_cluster/health/$IDX?wait_for_status=green&timeout=10m&filter_path=status,unassigned_shards"; echo
$C "$H/_cat/shards/$IDX?v&h=shard,prirep,state,node"
```
Step 5, force-merge (cannot be cancelled; the index stays searchable):
```bash
$C -X POST "$H/$IDX/_forcemerge?max_num_segments=1&wait_for_completion=false"; echo
```
Progress (repeat; finished when no task is listed and every copy shows 1 segment):
```bash
$C "$H/_tasks?actions=indices:admin/forcemerge*&detailed" | python3 -c 'import sys,json;[print(n["name"],t["action"],round(t["running_time_in_nanos"]/6e10,1),"min") for n in json.load(sys.stdin)["nodes"].values() for t in n["tasks"].values()]'
$C "$H/_cat/segments/$IDX?h=shard,prirep,ip" | sort | uniq -c
$C "$H/_cat/allocation?h=node,disk.used,disk.total&bytes=b" | awk '{printf "%s %.2f%%\n",$1,100*$2/$3}'
```
Step 6, verify (doc counts equal, only BEST_COMPRESSION, green, same replicas):
```bash
AFTER=$($C "$H/$IDX/_count" | python3 -c 'import sys,json;print(json.load(sys.stdin)["count"])')
echo "docs before=$BEFORE after=$AFTER $( [ "$BEFORE" = "$AFTER" ] && echo OK || echo MISMATCH )"
$C "$H/$IDX/_segments" | python3 -c 'import sys,json,collections;c=collections.Counter();[c.update([seg.get("attributes",{}).get("Lucene90StoredFieldsFormat.mode","?")]) for i in json.load(sys.stdin)["indices"].values() for sh in i["shards"].values() for cp in sh for seg in cp["segments"].values()];print("codec per segment:",dict(c))'
$C "$H/_cat/indices/$IDX?v&h=health,status,rep,docs.count,docs.deleted,store.size,pri.store.size"
```
Step 7, if the low watermark was raised: remove it the same day, then `unset P C BEFORE AFTER`:
```bash
$C -X PUT "$H/_cluster/settings" -H 'Content-Type: application/json' -d '{"transient":{"cluster.routing.allocation.disk.watermark.low":null}}'; echo
```
If `BEFORE` was lost after a reconnect, the count from step 2 is in your terminal history: set it by hand. The doc count from
`_count` is the live count; a converted index done this way shows 0 `docs.deleted` (no markers).

---

## 6. Optional: shrink to one shard (single data node only)

Only when the node is short of heap because of shards, and only with the consequences accepted:
- the index is deleted and recreated under the same name (the copy is verified first; on failure after the delete the copy is kept
  as `codec-shrink-tmp-<index>` and the next apply run of either method restores it automatically: lab-tested)
- the recreated index gets a NEW creation date and the ISM template attaches the policy again: a new snapshot after 1 day, and an
  age-based delete restarts from today (detach with `POST _plugins/_ism/remove/<index>` if that is not wanted, or `ISM_AFTER_SHRINK=remove`)
- a gap of seconds per index in the dashboard

```bash
INDEXER_URL=$U INDEXER_PASS="$P" MODE=apply METHOD=shrink CONFIRM_SHRINK=yes REQUIRE_SNAPSHOT_IN=all ISM_OK=yes \
  ORDER=name_asc MAX_INDICES=1 bash scripts/convert-codec.sh
```
It refuses clusters with more than one data node.

---

## 7. Troubleshooting

| Symptom | Cause | Action |
|---|---|---|
| `STOP JVM heap at or above 90%` or `circuit_breaking_exception` 429 | node out of heap | fix heap/shards first; do not lower HEAP_STOP_PCT to force it |
| every index `SKIP no usable snapshot` | snapshot taken too early, wrong repository list, or repository unreadable | read the reason in the line; use `REQUIRE_SNAPSHOT_IN=all`; `SNAPSHOT_MIN_AGE_HOURS=24` |
| `STOP cannot list the snapshots of repository` | repository error | check `GET _snapshot/<repo>/_all` |
| `STOP stop file ... found` right away | leftover stop file | `rm -f convert-codec.stop` |
| `STOP a snapshot is still running` | snapshot window | normal; run again later |
| `snapshot check failed: live index bigger than snapshot` | events arrived after the snapshot | wait for the next snapshot, or accept with `VERIFY_SNAPSHOT=off` on purpose |
| `FAILED ... at step` | see the line | the index is reopened and blocks restored; read the step, fix, rerun |
| `NOTE leftover marker document(s)` | earlier run interrupted | the next apply run removes them |
| `RECOVER ...` lines | an interrupted shrink | automatic; check the line says restored or removed |
| `SKIP ... dated in the future` / an index `wazuh-*-2091.12.30/31` | sample index left by a script version before 2026-11-20 (it matched the dashboard pattern, so its copied alerts showed twice in Discover) | check `GET _cat/indices/*2091*?v` (up to 100,000 docs), then `DELETE` it. The current version uses `codec-sample-*` and removes its own leftovers |
| `cannot read the cluster ... timed out` | wrong URL | `INDEXER_URL=https://<node-ip>:9200` |
| Dev Tools numbers do not match the shell | different cluster | `GET _cat/nodes?v&h=name` |

## 8. Rollback
- New indices: `DELETE _template/wazuh-bestcompression` (or `wazuh-onenode-shards`).
- A converted index stays valid; nothing needs undoing. To return one to the default codec: close, `PUT <index>/_settings {"index.codec":"default"}`,
  open, force-merge (not scripted). A snapshot taken before the conversion restores the original form.
- Shrunk indices: `_split` can raise the shard count again (not tested; not recommended).

## 9. Why there is no data loss and no duplication
- Nothing is converted without a successful snapshot taken after the index was complete, and the snapshot is checked against the live index.
- Documents are counted before and after every index; fewer stops the run.
- The in-place method never deletes an index; temporary marker documents are removed and checked.
- The shrink method deletes only after the merged copy has the same count; the copy is never visible in the dashboard
  (`codec-shrink-tmp-*` does not match `wazuh-alerts-*`), and it is removed only after the restored index has the same count.
- Independent check: the `join` of the doc lists before and after (step 5), and `verify-cluster.py` section 4 and 5.
- The only second copy anywhere is in snapshot repositories (storage), never in the indices.

## 10. Lab regression of the final scripts (2026-11-19, Wazuh 4.14.9, single node)
All passed with the final `convert-codec.sh`: multi-shard in-place conversion (every shard rewritten, original write block restored,
rerun skips converted indices, leftover marker cleaned); indices converted right after creation; snapshot gate (snapshot taken too
early rejected, old index converted); skip reasons explained; several repositories (list and `all`); repository growth after a
conversion and after deleting the old snapshot; waiting for a running snapshot then stopping cleanly; stop file; sample estimate;
`VERIFY_SNAPSHOT` size and count (15,000 and 7 late documents caught, index left untouched, no temporary index left); shrink refused
without `CONFIRM_SHRINK`, shrink with it (30,000 docs, same aggregation results, write block cleared), recovery of a deleted original
from its merged copy by a default-method run; heap guard (exit 3); unreadable repository (stop, no traceback); `verify-cluster.py` on
converted and unconverted indices.
Not tested: hour-long merges on HDD, S3 repositories, a dedicated least-privilege user, `_split` back to 3 shards.

2026-11-20, one-merge version (the second force-merge after deleting the markers was removed): the second merge was measured to
rewrite the whole, already compressed index again (16.6 s against 13.6 s for the conversion merge itself) and to keep the deleted
markers anyway. Old against new script on identical 421,744-doc clones: same docs, every segment BEST_COMPRESSION, 34.2-34.4% smaller,
no failures (old 80 s / 59 s, new 55 s / 60 s end to end: at lab size the fixed steps dominate; on production indices the merge
dominates, so expect up to about half the time per index, to be confirmed with the speed calculation in step 3).
Full regression rerun on the new script: 16 conversions, every doc count equal, 0 FAILED, all scenarios as listed above.

2026-11-20, big-index guards: per-node disk check shown in PLAN and skipping with the node and projected percentage; watermark
parsing for 85%, 0.85, absolute free space (500gb skips a node with 314 GB left, 100gb passes), the DISK_MAX_PCT override, and
unreadable sizes (refuses); END_BY stops before an index that cannot finish in time (index left untouched); METHOD=shrink with an
index above SHRINK_MAX_SHARD_GB converts it in place with its 3 shards; ORDER=size_asc; per-index `took` and the final SPEED line;
REJECT_STOP does not stop a run without rejections. Not tested: a real write-rejection storm, an absolute-bytes watermark on a live cluster.

2026-11-20, ISM race guard (replaces MAX_AGE_DAYS): five real policies on lab indices: delete at 1d (skipped, "will delete it in
1.0 day(s)"), delete at 30d (planned), a state that closes now (skipped), a chain read_only at 1h then delete at 36h (skipped, 1.5 days),
read_only only (planned), no policy (planned); ISM_RACE_OK=yes plans all six. Sample estimate indices renamed codec-sample-* (never
visible under wazuh-*; leftovers removed). Full regression rerun: 16 conversions, all doc counts equal, 0 FAILED.
2026-11-21 correction and hardening: the 2026-11-20 "one-merge" version still merged twice in practice. Deleting the markers
writes a tiny tombstone segment per shard, and the safety net ("more segments than shards: merge again") then rewrote the whole
index a second time. Now the safety net only merges again if an old (uncompressed) segment is left; the tiny tombstone segment
(0 live docs) stays, so a converted index shows N+1 segments per shard N... e.g. "6 segment(s) across 3 shard(s), all best_compression".
Also: every API call now has a time limit (CURL_MAX_TIME, 1 h; merge/snapshot/restore 24 h), load guards CPU_STOP_PCT (90) and
FRESHNESS_STOP_SEC (off; 900 on busy clusters), and the hands-off backlog mode (systemd, automation/README.md) was lab-tested:
pause, resume, COMPLETE, HALTED. shellcheck: no findings beyond style notes. Cluster A commands: the automation README.
2026-11-21, live index test (today's wazuh-alerts index on the lab, fed by the real manager -> alerts.json -> Filebeat path plus a
generator of 5 sshd events/s): defaults skip it (2 recent days); with SKIP_RECENT_DAYS=0 the snapshot gate skips it; with the snapshot
gate also off the new WRITE_GUARD skips it ("newest document is only 0 min old"); with WRITE_QUIET_MIN=0 the 15 s write probe skips
it ("67 document(s) were written"); the index stayed untouched. With every guard off the conversion ran on the live index: 579 events
arrived during it, 1,193 of 1,193 alerts reached the index (0 lost). That does not make it safe: while an index is closed its writes
are rejected with a 4xx error that Filebeat does not retry, and at production rates a few seconds means real events. Never disable
the guards on production.
Index ages are now counted in UTC, like Wazuh's index names: with the server clock at UTC-5 and at UTC+8, today's and yesterday's
indices were skipped and the day before was planned (before, a server west of UTC could see today's index as one day off).

## 2-node cluster (2026-11-23, lab-tested on a real 2-node cluster)
- Set `EXPECT_DATA_NODES=2`: the run pauses instead of starting an index when a data node is missing.
- The codec is checked on EVERY shard copy (before: one copy per shard), and an index that was green must be green again after reopening.
- Tests: replica 1 and replica 0 converted, all copies compressed, counts equal; node killed during a merge -> HALTED, after the node
  returned a rerun removed the 36 markers and finished (300000 of 300000 docs). Until that rerun, a halted index shows up to 12 markers
  per shard, dated 1970. 2 cluster managers have no quorum with one down: the whole cluster stops accepting writes, script or not.
