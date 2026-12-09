# Reclaiming 35–45% of Wazuh Indexer Disk with best_compression — Without Losing a Single Event

*By Aditya Sharma*

Wazuh indexers fill up. Alerts, and archives even more, grow every day. Retention policies rarely shrink, because a SOC usually can't throw events away: they are evidence. When disks reach the 85% watermark, the usual answers are to buy more storage, delete older data, or cut retention. None of them is attractive.

Over the past few weeks I rolled out a fourth option on six production Wazuh 4.14 clusters: switching existing and new indices to OpenSearch's `best_compression` codec. The result was 35–45% less disk per index, with doc counts identical before and after every index and zero write rejections. This post explains why it works, the traps that make it harder than it looks, and the open-source toolkit I built to do it safely.

## The codec Wazuh doesn't set

Every OpenSearch index stores its documents' original JSON (`_source`) in compressed blocks. The **codec** decides how:

- `default`: LZ4. Fast, but a modest ratio.
- `best_compression`: DEFLATE. A much better ratio, and a little more CPU when documents are *fetched*.

Wazuh's index template sets no `index.codec`, so every `wazuh-alerts-4.x-*` and `wazuh-archives-4.x-*` index uses LZ4. Wazuh events are repetitive JSON (the same field names, rule descriptions, decoder names and agent names on millions of documents), which is exactly the data DEFLATE compresses well.

What about performance? Aggregations, which drive most dashboards, read *doc values* and not `_source`, so the codec doesn't touch them. Fetching documents (Discover, the alert tables) costs a few milliseconds more per 100 hits. After conversion, ingestion on a busy cluster still measured 0.11 ms per document, and average query time stayed around 4 ms.

## Step one is easy: new indices

A small extra template with a higher `order` than Wazuh's own makes every new daily index compressed:

```json
PUT _template/wazuh-bestcompression
{
  "order": 10,
  "index_patterns": ["wazuh-alerts-4.x-*", "wazuh-archives-4.x-*"],
  "settings": { "index.codec": "best_compression" }
}
```

Don't edit Wazuh's own template: Filebeat re-uploads it, and your change disappears. A separate template survives upgrades.

The template only affects indices created from tomorrow on. The months of existing data, where the disk actually goes, are a different story.

## Step two is the hard part: existing indices

`index.codec` is a **static** setting. You can only change it on a *closed* index, and it only applies to segments written *after* the change. So converting an existing index means:

1. Flush and close the index.
2. Set `index.codec: best_compression`.
3. Open it again and wait for green.
4. Force-merge it, so that every segment is rewritten with the new codec.

That looks simple, but each step hides a trap.

### Trap 1: a force-merge can quietly do nothing

If a shard is already one segment, which is common for older daily indices, `_forcemerge?max_num_segments=1` has nothing to merge and returns immediately. The setting says `best_compression`, the data is still LZ4, and nothing reports an error.

The fix is to give every shard something to merge. The toolkit writes one temporary marker document per shard, routed to each shard, merges, and then deletes the markers. Afterwards it reads the segment attributes of **every shard copy, replicas included** and checks that each one reports `BEST_COMPRESSION`. A converted index shows 30–50 `docs.deleted` from the removed markers. That is expected and invisible to searches.

### Trap 2: a closed index rejects writes, and Filebeat doesn't retry

While an index is closed, any write to it fails with a 4xx error, and Filebeat drops those events. Today's index, and often yesterday's because of late events, must never be closed. A date check isn't enough on its own, so the script also checks that the newest document is older than 60 minutes. It then watches the index's write counter for 15 seconds right before closing it. Any movement means the index is skipped.

### Trap 3: ISM can delete the index you're converting

On several clusters, ISM policies snapshot each index once and **delete it at 46 days**. If a conversion is still running when the delete fires, the work is wasted at best. The script reads each index's own policy and skips any index that its policy will close or delete within two days.

### Trap 4: the merge needs disk, per node

A merge writes the new segments before it frees the old ones. Every node holding a copy of the index needs room for its share at the peak. The script adds each node's share to its current usage and compares the result with **the cluster's own low watermark**, not an average across nodes. If any node would cross it, the index is skipped. That keeps clusters away from the flood-stage read-only block, which stops ingestion.

### Trap 5: you can't cancel a started merge

`_forcemerge` is not cancellable. So every guard runs *before* an index starts: heap below 90%, CPU, write-pool rejections, a running snapshot, a missing data node, and an `END_BY` time window based on the conversion speed the run has measured so far.

## Never convert what you can't restore

Before an index is touched, the script requires a **successful snapshot of it, taken after its day ended**, and checks that the snapshot matches the live index. By default it compares sizes. For the first index of a new cluster it compares exact doc counts, by restoring the snapshot into a temporary index. Doc counts are taken before and after every index, and if the after-count is lower, the run stops. The in-place method never deletes an index.

## Results

| Environment | Work done | Saved |
|---|---|---|
| 3 data nodes, hot/warm | 65 indices | 3.86 TB → 2.40 TB (1.46 TB, 37.7%) |
| 2 nodes, no replicas | 28 indices, hands-off | ~876 GB (41–42.5% per index) |
| 1 node, 6 GB heap | 76 indices, plus 3 → 1 shard on 55 of them | 45.1%, heap 77% → 53–68% |
| Multi-node | 29 indices | 518 GB |
| 1 node (test) | 42 indices | 34–41% per index |
| 3 nodes, 1 replica, disks at 85% | 1 large index by hand | 130.7 → 84.5 GB (35.3%) |

Every converted index had the same doc count before and after, and no cluster saw write rejections. Speed ranged from about 24 GB/h on a single busy node to about 77 GB/h on three nodes merging in parallel.

## Lessons I'd pass on

- **Check which cluster you're on.** More than once, the Dev Tools console and the shell pointed at different clusters. Start every session with `GET _cat/nodes?v&h=name`.
- **Merge once.** Deleting the markers leaves a tiny tombstone segment per shard. An early "more segments than shards → merge again" safety net rewrote whole, already compressed indices a second time. Merge again only if an old-codec segment remains.
- **Replicas double the work.** Each node merges its own copy, one at a time, so plan the time window for that.
- **Hot/warm clusters:** indices pinned to hot nodes may fail the disk check. Move them to warm first.
- **Some clusters cap the scroll keep-alive** (`search.max_keep_alive`). Use short scrolls for marker cleanup, with a bulk-delete fallback.
- **Snapshots re-upload converted indices** if a policy snapshots them again. That costs repository storage (at the compressed size) but never duplicates events. Spread the load with a per-run GB cap.

## Try it

Everything is open source: [github.com/adi5353/wazuh-best-compression](https://github.com/adi5353/wazuh-best-compression).

```bash
git clone https://github.com/adi5353/wazuh-best-compression.git && cd wazuh-best-compression
cp env.example .env && chmod 600 .env     # INDEXER_URL, INDEXER_USER, INDEXER_PASS_FILE
set -a; . ./.env; set +a
python3 scripts/verify-cluster.py                       # read-only baseline
ESTIMATE=sample bash scripts/convert-codec.sh            # dry run: plan + measured ratio
MODE=apply MAX_INDICES=1 VERIFY_SNAPSHOT=count bash scripts/convert-codec.sh
```

The script is a dry run until you pass `MODE=apply`. The repository also includes a full runbook, a hands-off backlog runner, a weekly systemd job and an Ansible playbook for the template.

If your Wazuh indexer is running out of disk, compressing what you already have can buy back a third of it or more without deleting anything.
