# Weekly automatic compression of Wazuh indices

Runs `convert-codec.sh` every Sunday at 01:00 for each cluster. It finds indices that are not best_compression
(open or closed), converts them one at a time, stops cleanly at a time limit, and reports to syslog.
Lab-tested on a Wazuh 4.14.10 indexer with systemd (see the test list at the bottom).

Order of rollout: 1) add the template (docs/RUNBOOK.md, step 1), 2) convert the backlog by hand with `convert-codec.sh`
(plan section 6b), 3) enable this timer in dry-run mode for two weeks, 4) switch it to apply.
Once the template is in place, new indices are already compressed, so the weekly run should find nothing.
If it does convert something, it logs a WARNING: that means new indices came in uncompressed (for example an
upgrade removed the template).

## Files
- `convert-codec.sh`        the conversion script (goes to /usr/local/lib/codec-convert/)
- `codec-convert-run.sh`    wrapper: config per cluster, overlap lock, syslog result (goes to /usr/local/sbin/)
- `codec-convert@.service`  systemd service, one instance per cluster (%i = cluster name)
- `codec-convert@.timer`    weekly schedule
- `cluster.env.example`     per-cluster settings

## Install (as root, on the indexer node or any host that can reach port 9200)
```bash
useradd -r -s /usr/sbin/nologin codecconvert
mkdir -p /usr/local/lib/codec-convert /etc/codec-convert /var/log/codec-convert
install -m 0755 scripts/convert-codec.sh /usr/local/lib/codec-convert/convert-codec.sh
install -m 0755 automation/codec-convert-run.sh /usr/local/sbin/codec-convert-run.sh
install -m 0644 automation/codec-convert@.service automation/codec-convert@.timer /etc/systemd/system/
mkdir -p /var/lib/codec-convert
chown codecconvert: /var/log/codec-convert /var/lib/codec-convert
systemctl daemon-reload
```

## Per cluster (replace NAME, for example fgv)
```bash
cp automation/cluster.env.example /etc/codec-convert/NAME.env          # edit URL, repository, limits
printf '%s' '<password>' > /etc/codec-convert/NAME.pass
chown codecconvert: /etc/codec-convert/NAME.pass && chmod 600 /etc/codec-convert/NAME.pass
chown root:codecconvert /etc/codec-convert/NAME.env && chmod 640 /etc/codec-convert/NAME.env
systemctl start codec-convert@NAME.service                      # one dry run now
tail -n 20 /var/log/codec-convert/NAME-*.log
journalctl -t codec-convert --since today
systemctl enable --now codec-convert@NAME.timer                 # weekly schedule
systemctl list-timers 'codec-convert@*'
```
After two weeks of clean dry runs set `MODE=apply` in `NAME.env`.
Prefer a dedicated OpenSearch user limited to the wazuh-* indices (read, write, index management, snapshot read) over `admin`. Not tested.

## Hands-off backlog mode (convert all existing indices, then stop by itself)
`codec-convert-backlog@NAME.timer` starts a run 2 minutes after it is enabled, then again 30 minutes after each run ends.
Every run continues where the previous one stopped (converted indices are skipped). The wrapper writes the outcome to syslog:
- `backlog paused` (notice): a safety stop (write rejections, CPU, ingestion lag, heap, snapshot window, disk headroom, stop file).
  Nothing is half-done; the next run 30 minutes later continues.
- `backlog COMPLETE` (notice): nothing left to convert. `/var/lib/codec-convert/NAME.backlog-done` is written and every later
  backlog run exits at once. Delete that file to run a new backlog.
- `backlog HALTED` (err): a FAILED step or a configuration error. `/var/lib/codec-convert/NAME.backlog-halted` is written and the
  backlog stops until a person has looked at the log and deleted that file.

Install on top of the steps above (as root):
```bash
mkdir -p /var/lib/codec-convert && chown codecconvert: /var/lib/codec-convert
install -m 0644 automation/codec-convert-backlog@.service automation/codec-convert-backlog@.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now codec-convert-backlog@NAME.timer        # starts 2 minutes later
journalctl -t codec-convert -f                                  # paused / COMPLETE / HALTED lines
```
The env file needs `MODE=apply` (the backlog refuses dry-run). Pause it permanently with `touch /etc/codec-convert/NAME.stop`
(every run then stops before its first index); remove the file to resume. Lab-tested 2026-11-20: three runs converted three indices
with pauses in between and then reported COMPLETE; later timer ticks did nothing; a simulated FAILED step halted the backlog and no
run started afterwards.

## Safety built in
- Default mode is dry-run. Apply needs `MODE=apply` in the env file.
- `REQUIRE_SNAPSHOT_IN=<repo>`: an index is only converted when a successful snapshot of it already exists there.
  It also accepts several repositories (`repo1,repo2,repo3`) or `all` (every registered repository); the dry run shows which snapshot covers each index
  (lab-tested with an index in each of two repositories, and with `all`).
  On a test environment without a repository, use `CONFIRM_NO_SNAPSHOT=yes` instead.
- Skips today and yesterday, read_only indices, and indices without enough free disk (1.3x the index size).
- Refuses to start when the cluster is red or shards are relocating or initializing.
- `MAX_RUNTIME_MIN`: no new index starts after that many minutes; the next weekly run continues.
- One run at a time per cluster (lock). A second start is skipped and logged.
- Stops at the first failure with a clear log. Stop gracefully any time: `touch /etc/codec-convert/NAME.stop`.
- A wrong URL or password is a failure (exit 3), never a silent "ok".
- Fewer documents after conversion than before stops the run. More documents is only noted (new events arrived).
- The password never appears on a command line (private temporary curl config).

## How much will it release?
- Dry run prints a per-index estimate and a total in MB or GB (primary data, and "on disk including replicas").
  Default ratio is the fixed 35%. Add `ESTIMATE=sample` to measure the ratio on your own documents first
  (copies up to `SAMPLE_DOCS`, default 100000, from the first eligible index into two temporary indices dated 2091.12.30/31, then deletes them).
- Closed indices are not in the estimate because their size is not visible while closed.
- Apply prints, per index, the real released size, and a total at the end; the SUMMARY line carries `released_gb` and `estimated_release_gb`.
- Exact numbers are only known after the conversion. Lab check: fixed 35% estimated 11.4 MB, the sample estimated 9.0 MB, the real result was 8.5 MB.

## Snapshots and compression (lab-measured)
- Converting an index rewrites all of its segments. Its next snapshot therefore re-uploads the WHOLE index (lab: 57 of 57 files, 14.3 MB),
  and the older snapshots keep their uncompressed copies until they are deleted. Lab repository size: 19.4 MB after the first snapshot,
  33.7 MB after the snapshot of the converted index, 14.3 MB after deleting the old snapshot.
- So for every converted index that is already snapshotted, the repository grows by about the compressed size (roughly 65% of the original)
  until the older snapshots expire (365 days under the retention plan). Example: a backlog of 8 TB adds about 5 TB to S3 for up to a year (estimate).
  Indices created after the template is in place are compressed before their first snapshot, so they cost nothing extra.
- Use `REQUIRE_SNAPSHOT_IN` (needs an existing snapshot) on production. `SNAPSHOT_REPO` takes ANOTHER full snapshot first, which adds one more uncompressed copy per index.
- If your snapshots come from an ISM policy that snapshots each index once (one snapshot per index, taken just after its UTC day ends),
  converting does NOT trigger another upload: no new snapshot is taken, so the repository neither grows nor shrinks and its copies stay uncompressed.
  The re-upload described above only happens when a snapshot policy takes a new snapshot of an already-converted index.
- With `REQUIRE_SNAPSHOT_IN`, only a snapshot that started at least `SNAPSHOT_MIN_AGE_HOURS` (default 24, the end of the index's UTC day) after the index's date counts, so an index is never
  converted on the strength of a snapshot taken while it was still being written (lab-tested: today's index with an early snapshot was skipped, an old one converted).
- `VERIFY_SNAPSHOT` checks that the snapshot really holds everything the live index holds (events can arrive after a per-index snapshot):
  `size` (default) compares snapshot size with live size (tolerance `SNAP_SIZE_TOL_PCT`, default 3) and also runs in the dry run, so it catches big gaps;
  `count` (apply only) restores the snapshot into a temporary `codec-verify-*` index, compares document counts, and deletes it. It is exact (lab: 7 late docs in 20,007 were caught),
  but downloads each snapshot and needs about the index size in free disk. A failing index is SKIPPED and left untouched. `off` disables the check.
- An index that is being snapshotted cannot be closed. The script waits up to `SNAPSHOT_WAIT_MIN` for running snapshots to finish before each index and then stops cleanly.
- `MAX_GB_PER_RUN` caps how much is converted per run, so the next snapshot upload and the repository growth stay manageable.
- Run the job away from the snapshot policy's start time, and expect the first snapshot after a conversion night to be larger.
- Convert existing indices only where local disk relief is worth the extra repository space; indices about to leave local disk under the 45/90 policy are usually not worth it.
- A snapshot taken before a conversion restores as an uncompressed index. It stays valid, and it can be converted again.
- The dry run prints how much new data the next snapshot will upload.

## Single-node clusters: shrink to 1 shard (`METHOD=shrink`)
On a cluster with exactly one data node, 3 shards per daily index only cost heap. `METHOD=shrink` rewrites each multi-shard index as ONE
`best_compression` shard under its ORIGINAL name (dashboards keep working): write block, `_shrink` to `codec-shrink-tmp-<index>`, force-merge to one segment,
document-count check, delete the original, `_clone` the copy back to the original name, count check, delete the temporary index. Refused on clusters with
more than one data node. The snapshot gate and `VERIFY_SNAPSHOT` still apply. After the point of no return a failure keeps the temporary index and the next run
restores the original name from it (lab-tested by simulating a crash after the delete). The recreated index is a new index, so an ISM template matching its name attaches the policy AGAIN (seen on a live cluster:
new creation date, age-based snapshot/close/delete clocks restart; check the policy, and `ISM_AFTER_SHRINK=remove` detaches it after each shrink).
There is also a gap of seconds between delete and clone. Lab-tested: 3 shards to 1, 30,000 docs unchanged, aggregation results identical, codec best_compression, write block cleared,
no temporary index left, recovery after a simulated crash. Not tested: ISM-managed indices on a live cluster, indices larger than a few MB, S3.

## Alerts (syslog tag `codec-convert`)
- `FAILED exit=...`           priority err: the run failed, read the log path in the message
- `... were NOT compressed`   priority warning: indices had to be converted, check the template
- `ok: mode=... converted=0`  priority info: nothing needed doing
Make the SOC alert on the first two (a Wazuh rule on the syslog or journald entries, or your usual log forwarder).

## ISM policies
If a policy closes or deletes indices at N days, set `MAX_AGE_DAYS=N-2` so the job is not racing the policy.

## Uninstall
```bash
systemctl disable --now codec-convert@NAME.timer
rm -f /etc/systemd/system/codec-convert@.service /etc/systemd/system/codec-convert@.timer /usr/local/sbin/codec-convert-run.sh
rm -rf /usr/local/lib/codec-convert /etc/codec-convert /var/log/codec-convert
systemctl daemon-reload; userdel codecconvert
```

## What the lab test covered
dry run through systemd; apply with the snapshot gate (an index without a snapshot is skipped); runtime budget stop;
second start while one is running; stop file; wrong password (exit 3 and an error line in syslog); timer scheduled;
indices converted right after creation. Not covered: hour-long merges on large indices, HDD I/O pressure, ISM races
on production data, and a real S3 repository.
