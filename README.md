# Wazuh Indexer best_compression — Safe Rollout Toolkit

> **Cut Wazuh indexer disk usage by 35–45% by switching `wazuh-alerts-*` / `wazuh-archives-*` indices to the `best_compression` codec — without losing, duplicating or re-indexing a single event.**

Scripts, systemd automation, an Ansible playbook and a field-tested runbook for converting **existing** indices in place and making **new** indices compressed from day one. Built for Wazuh 4.14.x (OpenSearch 2.19 based) and proven on six production clusters, from single-node to hot/warm multi-node.

[![CI](https://github.com/adi5353/wazuh-best-compression/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml)
[![Wazuh](https://img.shields.io/badge/Wazuh-4.14.x-blue)](#requirements)
[![Disk saved](https://img.shields.io/badge/disk%20saved-35--45%25-brightgreen)](#results-in-production)
[![Data loss](https://img.shields.io/badge/data%20loss-0%20events-brightgreen)](#why-there-is-no-data-loss)

---

## Table of Contents

- [Why](#why)
- [Results in production](#results-in-production)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [5-Minute Quickstart](#5-minute-quickstart)
- [Step 1 — Compress new indices (template)](#step-1--compress-new-indices-template)
- [Step 2 — Convert existing indices](#step-2--convert-existing-indices)
- [Step 3 — Verify](#step-3--verify)
- [Hands-off backlog mode](#hands-off-backlog-mode)
- [Weekly automation (systemd)](#weekly-automation-systemd)
- [Environment Variables](#environment-variables)
- [Safety guards](#safety-guards)
- [Why there is no data loss](#why-there-is-no-data-loss)
- [Lessons learned](#lessons-learned)
- [Common Issues](#common-issues)
- [Rollback](#rollback)
- [Project Layout](#project-layout)
- [Security — keeping secrets out of git](#security--keeping-secrets-out-of-git)

Full operator runbook (every command, big-cluster notes, the manual single-index procedure): **[docs/RUNBOOK.md](docs/RUNBOOK.md)**.
The story behind it, as a blog post: **[docs/BLOG.md](docs/BLOG.md)**.

---

## Why

- Wazuh's index template sets **no** `index.codec`, so every index uses LZ4 (`BEST_SPEED`).
- `best_compression` (DEFLATE for stored fields) makes the same data 35–45% smaller. Aggregations and dashboards are unaffected (they read doc values, which the codec does not touch); fetching documents costs a few ms per 100 hits.
- The codec is a **static** setting: it only changes on a closed index and only applies to segments written afterwards. Converting an existing index therefore means close → set → open → **full rewrite** — and doing that safely across hundreds of live, ISM-managed, snapshotted indices is what this toolkit is for.

## Results in production

Cluster names are withheld.

| Cluster | Topology | What was done | Result |
|---|---|---|---|
| Lab | 1 node, Wazuh 4.14.9 | codec comparison on real archives, real alerts, synthetic FortiGate data | 30–36% smaller |
| Cluster A | 3 data nodes, hot/warm | 65 indices in place | 3,860 → 2,404 GB, **1,455 GB released (37.7%)**, cluster green |
| Cluster B | 1 node (test) | 42 indices in place | 47.8 GiB released, 34–41% per index, all doc counts unchanged |
| Cluster C | 1 node, 6 GB heap | 55 indices shrunk 3 → 1 shard + compressed, 21 in place | 357 → 196 GB (**45.1%**), shards 345 → 233, heap 77–79% → 53–68% |
| Cluster D | 2 nodes, 0 replicas | 28 indices, run-until-done | **~876 GB released**, 41–42.5% per index, ~47 GB/h |
| Cluster E | multi-node | 29 indices in place | 518 GB released |
| Cluster F | 3 nodes, 1 replica, disks at 85% | 1 index by hand ([manual procedure](docs/RUNBOOK.md#5b-manual-procedure-for-one-index-no-script)) | 130.7 → 84.5 GB (35.3%), 123.8 M docs before and after |

Across all runs: **doc counts identical before and after every index, 0 write rejections**, ingestion and query latency unchanged.

## How it works

```
                ┌──────────── pre-flight guards (per index) ─────────────┐
 dry run ─────► │ snapshot exists & matches · ISM won't delete it soon  │
                │ not receiving writes · per-node disk < low watermark  │
                │ heap / CPU / write rejections OK · fits time window   │
                └────────────────────────────┬───────────────────────────┘
                                             ▼
 apply:  count docs ─► flush ─► close ─► index.codec=best_compression ─► open (wait green)
           ─► write 1 marker doc per shard ─► force-merge to 1 segment ─► delete markers
           ─► verify: every segment BEST_COMPRESSION on every copy · doc count equal
           ─► next index   (any mismatch = FAILED, run stops, index reopened as it was)
```

- **In place** (default): the index, its name, creation date, shard count and ISM policy are untouched.
- **Marker documents** guarantee every shard has something to merge — a plain force-merge skips shards that are already one segment, which would silently leave the old codec.
- **One merge per index.** The deleted markers leave ~30–50 `docs.deleted` and a tiny tombstone segment per shard; that is expected and invisible to searches.
- **New indices** get the codec from a small extra template (order 10). Wazuh's own template is never edited (Filebeat re-uploads it).

## Requirements

| Item | Notes |
|---|---|
| Wazuh indexer 4.14.x | OpenSearch 2.19 based; other 4.x likely work but are not tested |
| bash, curl, python3 | on any host that reaches port 9200 (an indexer node is fine) |
| Indexer user | admin, or a user allowed to manage indices, templates, snapshots and read ISM |
| Snapshot repository | strongly recommended: production runs only convert indices with a verified snapshot |
| Free disk | per node, the node's share of the index on top of current use must stay below the low watermark |

## 5-Minute Quickstart

### 1. Clone and configure

```bash
git clone https://github.com/adi5353/wazuh-best-compression.git
cd wazuh-best-compression
cp env.example .env && chmod 600 .env      # .env is git-ignored
vi .env                                    # INDEXER_URL, INDEXER_USER, INDEXER_PASS_FILE ...
```

Prefer a password file over an inline password:

```bash
install -m 600 /dev/null ~/.wazuh-indexer.pass
read -rsp 'indexer password: ' P; printf '%s' "$P" > ~/.wazuh-indexer.pass; unset P; echo
```

### 2. Load the variables and confirm you are on the right cluster

```bash
set -a; . ./.env; set +a
curl -sk -u "$INDEXER_USER:$(cat "$INDEXER_PASS_FILE")" "$INDEXER_URL/_cat/nodes?v&h=name,node.role,heap.percent"
```

### 3. Baseline + dry run (changes nothing)

```bash
SAMPLE_SEC=120 python3 scripts/verify-cluster.py | tee verify-before-$(date +%F).txt
ESTIMATE=sample bash scripts/convert-codec.sh   | tee dryrun-$(date +%F).txt
grep -E "PLAN|SKIP|SUMMARY|STOP" dryrun-*.txt
```

### 4. Convert one index, with an exact snapshot doc-count check

```bash
rm -f convert-codec.stop
MODE=apply MAX_INDICES=1 ORDER=name_asc VERIFY_SNAPSHOT=count bash scripts/convert-codec.sh | tee first-$(date +%F).out
```

Accept when the `DONE` line shows equal doc counts, 30–46% smaller, and write rejections stay 0. Then move on to batches or [hands-off mode](#hands-off-backlog-mode).

## Step 1 — Compress new indices (template)

Dev Tools (or curl):

```
PUT _template/wazuh-bestcompression
{
  "order": 10,
  "index_patterns": ["wazuh-alerts-4.x-*", "wazuh-archives-4.x-*"],
  "settings": { "index.codec": "best_compression" }
}
```

Or with Ansible (idempotent, verifies the result, refuses to overwrite a template that holds other settings):

```bash
cd ansible
cp inventory.example.ini inventory.ini                                     # git-ignored
cp group_vars/wazuh_indexer/vault.yml.example group_vars/wazuh_indexer/vault.yml
ansible-vault encrypt group_vars/wazuh_indexer/vault.yml
ansible-playbook -i inventory.ini wazuh-bestcompression.yml --ask-vault-pass --check   # preview
ansible-playbook -i inventory.ini wazuh-bestcompression.yml --ask-vault-pass
```

> The Ansible template also sets `number_of_replicas: 0` / `auto_expand_replicas: false` (it was written for clusters that run without replicas). Edit `template_body` in the playbook if your cluster keeps replicas.

Check the next UTC day: `GET wazuh-alerts-4.x-<tomorrow>/_settings/index.codec`.

## Step 2 — Convert existing indices

Batches in the background, outside the snapshot window:

```bash
set -a; . ./.env; set +a
rm -f convert-codec.stop
nohup env MODE=apply ORDER=size_asc MAX_GB_PER_RUN=300 MAX_RUNTIME_MIN=360 \
  bash scripts/convert-codec.sh > convert-$(date +%F).out 2>&1 &
tail -f convert-$(date +%F).out
```

- **Stop safely:** `touch convert-codec.stop` — the current index finishes, then the run stops. A started force-merge cannot be cancelled.
- **Resume:** just run again; converted indices are skipped as "already best_compression".
- **Big clusters (100 GB+ indices):** add `END_BY=07:30 RATE_GBH=<measured>` so no index starts that cannot finish in the window. See [RUNBOOK §5](docs/RUNBOOK.md#5-multi-node-and-big-clusters-indices-of-100-gb-and-more).

## Step 3 — Verify

```bash
CONVERT_LOG=convert-<date>.out SAMPLE_SEC=120 python3 scripts/verify-cluster.py | tee verify-after-$(date +%F).txt
```

`verify-cluster.py` is read-only and reports health, shard counts, conversion completeness per index and per shard copy, leftover temporary indices or marker docs, every `DONE` line vs live counts, ISM, ingestion freshness, write rejections, breaker trips, query latency and heap. Expect **"no warnings"**.

An independent doc-count diff (only today's / yesterday's indices may differ):

```bash
join <(sort baseline-docs-<date>.txt) <(sort after-docs.txt) | awk '$4!=$7'
```

## Hands-off backlog mode

`scripts/run-until-done.sh` repeats apply rounds until nothing is left, pausing on safety stops and resuming automatically:

```bash
set -a; . ./.env; set +a
nohup ./scripts/run-until-done.sh > run-until-done.out 2>&1 &
```

| State | Meaning |
|---|---|
| `COMPLETE` | nothing left to convert → exit 0 |
| `PAUSED` | a safety stop (rejections, CPU, heap, ingestion lag, running snapshot, disk) → waits `PAUSE_MIN` (30) and retries |
| `HALTED` | a `FAILED` step or configuration error → exit 2, names the log to read |
| `STOPPED` | stop file found → exit 0 |
| `GAVE UP` | `MAX_IDLE_ROUNDS` (48) rounds in a row converted nothing → exit 4 |

## Weekly automation (systemd)

Keeps clusters honest after the backlog is done (catches indices created before the template, or by another template). One env file per cluster under `/etc/codec-convert/`, result to syslog tag `codec-convert`. See **[automation/README.md](automation/README.md)**. Start with `MODE=dry-run` for two weeks, then `apply`.

## Environment Variables

All settings are environment variables — nothing is hard-coded. Full list in the header of [`scripts/convert-codec.sh`](scripts/convert-codec.sh).

### Connection

| Variable | Default | Description |
|---|---|---|
| `INDEXER_URL` | `https://localhost:9200` | Indexer node URL. Use the node's real address (`https://<INDEXER_HOST>:9200`); `localhost` often times out |
| `INDEXER_USER` | `admin` | Indexer user |
| `INDEXER_PASS_FILE` | — | File holding the password (preferred; mode 0600) |
| `INDEXER_PASS` | — | Password (only if no file). Passed to curl via a temp config file, never on the command line |

### What to convert

| Variable | Default | Description |
|---|---|---|
| `MODE` | `dry-run` | `apply` to change anything |
| `PATTERN` | `wazuh-alerts-4.x-*,wazuh-archives-4.x-*` | Index patterns |
| `SKIP_RECENT_DAYS` | `2` | Leave today and yesterday (UTC) alone |
| `INCLUDE_CLOSED` | `no` | `yes` = open, convert, close again |
| `ISM_OK` | `no` | `yes` to include ISM-managed indices |
| `ORDER` | `size_desc` | `size_asc` (measure speed on small ones first) or `name_asc` (oldest first) |
| `MAX_INDICES` / `MAX_GB_PER_RUN` / `MAX_RUNTIME_MIN` | `0` | Per-run caps (0 = none) |
| `METHOD` | `merge` | `shrink` = single data node only, recreates indices; needs `CONFIRM_SHRINK=yes` |

### Snapshot gate

| Variable | Default | Description |
|---|---|---|
| `REQUIRE_SNAPSHOT_IN` | — | Repository, comma list, or `all`: only convert indices with a SUCCESS snapshot |
| `SNAPSHOT_MIN_AGE_HOURS` | `24` | Snapshot must be taken after the index's UTC day ended |
| `VERIFY_SNAPSHOT` | `size` | `count` = restore and compare doc counts (exact, slow); `off` |
| `SNAPSHOT_WAIT_MIN` | `30` | Wait for a running snapshot, then stop |
| `CONFIRM_NO_SNAPSHOT` | — | `yes` required to apply without a snapshot gate (test / no-backup clusters) |

### Load and capacity guards

| Variable | Default | Description |
|---|---|---|
| `HEAP_STOP_PCT` | `90` | Stop when any node's JVM heap reaches this |
| `CPU_STOP_PCT` | `90` | Stop before the next index at this CPU |
| `REJECT_STOP` | `yes` | Stop when the write pool rejects requests |
| `WRITE_GUARD` | `yes` | Skip any index still receiving documents |
| `DISK_MAX_PCT` | cluster low watermark | Per-node disk ceiling at the merge peak |
| `END_BY` / `RATE_GBH` | — / `30` | Never start an index that can't finish by `HH:MM` |
| `EXPECT_DATA_NODES` | — | Pause if a data node is missing |
| `FRESHNESS_STOP_SEC` | `0` | Stop when the newest alert is older than this (900 on busy clusters) |

## Safety guards

Every guard acts **before** an index starts (a started merge cannot be cancelled):

- **Snapshot gate** — a verified snapshot taken after the index was complete.
- **ISM race guard** — skips indices their policy will close/delete within `ISM_MARGIN_DAYS` (2).
- **Write guard** — newest doc older than 60 min **and** a 15 s write-counter probe shows no writes. A closed index rejects writes with a 4xx that Filebeat does **not** retry.
- **Per-node disk** vs the cluster's own low watermark, **heap**, **CPU**, **write rejections**, **time window**, **missing nodes**, **running snapshots**, cluster not red / no relocating shards.

## Why there is no data loss

- Nothing is converted without a successful snapshot that matches the live index (unless explicitly disabled).
- Docs are counted before and after every index; fewer = `FAILED`, run stops.
- The in-place method never deletes an index; marker docs are removed and checked.
- The codec is verified on **every** shard copy, not one copy per shard.
- The only second copy anywhere is in snapshot repositories (storage, never duplicate events).

## Lessons learned

| What happened | Rule |
|---|---|
| Dev Tools answered from a different cluster than the shell | Start every session with `GET _cat/nodes?v&h=name` |
| A second force-merge rewrote the whole compressed index again | One merge per index; only re-merge if an **old-codec** segment remains |
| Hot/warm cluster: hot-node indices failed the disk check | Move them to warm first (`index.routing.allocation.require.temp: warm`) |
| `search.max_keep_alive=60s` rejected the default 5 m scroll in delete-by-query | Marker cleanup uses `scroll=30s` with a bulk-delete fallback |
| Node already above the low watermark: reopened copies stayed unassigned | Temporarily raise `watermark.low` (below high) for close/open only, with owner approval, then reset to `null` |
| Replicas doubled the merge time | Each node merges its own copy, one at a time — size the window for that |
| `METHOD=shrink` re-attached ISM policies (new creation date, delete clock restarts) | In-place is the default; shrink needs `CONFIRM_SHRINK=yes` |
| Variables lost after an SSH reconnect made `_cat/segments/$IDX` cover the whole cluster | Re-set and `echo` variables before reading results |

## Common Issues

| Symptom | Fix |
|---|---|
| `STOP JVM heap at or above 90%` / HTTP 429 | Fix heap or shard count first; don't lower the guard |
| Every index `SKIP no usable snapshot` | Read the reason; `REQUIRE_SNAPSHOT_IN=all`, check `SNAPSHOT_MIN_AGE_HOURS` |
| `STOP stop file ... found` immediately | `rm -f convert-codec.stop` |
| `live index bigger than snapshot` | Events arrived after the snapshot — wait for the next one |
| `cannot read the cluster ... timed out` | Use `INDEXER_URL=https://<INDEXER_HOST>:9200`, not localhost |
| ~30–50 `docs.deleted` on converted indices | Expected: the deleted marker documents |

More in [RUNBOOK §7](docs/RUNBOOK.md#7-troubleshooting).

## Rollback

- New indices: `DELETE _template/wazuh-bestcompression`.
- A converted index is valid as is. To go back: close, `"index.codec": "default"`, open, force-merge — or restore the pre-conversion snapshot.

## Project Layout

```
.
├── README.md
├── env.example                  # connection + run settings template (copy to .env)
├── docs/RUNBOOK.md              # full operator runbook
├── docs/BLOG.md                 # blog post: why and how, with results
├── scripts/
│   ├── convert-codec.sh         # the converter (dry run by default)
│   ├── run-until-done.sh        # hands-off backlog runner
│   ├── verify-cluster.py        # read-only before/after report
│   ├── live-check.sh            # proves the write guards protect today's index
│   ├── codec-test.sh            # lab: default vs best_compression on the same docs
│   └── check-secrets.sh         # pre-push scan for IPs / credentials / private names
├── automation/                  # systemd weekly + backlog units, wrapper, per-cluster env example
├── ansible/                     # template playbook, role task, inventory + vault examples
└── .github/workflows/ci.yml     # shellcheck, python syntax, gitleaks
```

## Security — keeping secrets out of git

- No IPs, hostnames, users' passwords or customer names are in this repository. Every connection detail is a variable (`INDEXER_URL`, `INDEXER_USER`, `INDEXER_PASS_FILE`).
- `.env`, `*.pass`, `inventory.ini`, unencrypted `vault.yml`, run logs and baseline outputs are git-ignored.
- Run `bash scripts/check-secrets.sh` before every push. Put your own private names (cluster names, domains) one per line in `.secret-patterns` (git-ignored) and the script fails if any appears in tracked files. CI runs gitleaks on every push.
- Scripts use `curl -k` because Wazuh indexers ship self-signed certificates; point curl at your CA if you have one.

## License

MIT — see [LICENSE](LICENSE).
