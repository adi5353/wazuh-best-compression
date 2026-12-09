#!/usr/bin/env python3
"""Read-only health report after compression / shrink work on a Wazuh indexer. Changes nothing.

  INDEXER_URL=https://<node>:9200 INDEXER_PASS='...' python3 verify-cluster.py
Optional: INDEXER_USER (admin), PATTERN (wazuh-alerts-4.x-*), CONVERT_LOG (path to convert.out, checks every DONE line),
          SAMPLE_SEC (60, length of the ingestion/query sample), EXPECT_SHARDS (e.g. 1, flags indices with another shard count).
Sections: 1 cluster, 2 indices, 3 conversion completeness, 4 leftovers, 5 document integrity, 6 ISM, 7 ingestion + query + heap.
"""
import os, sys, json, ssl, time, base64, re, urllib.request, urllib.error, datetime
from collections import Counter

U = os.environ.get('INDEXER_URL', 'https://localhost:9200').rstrip('/')
USR = os.environ.get('INDEXER_USER', 'admin')
PW = os.environ.get('INDEXER_PASS') or (open(os.environ['INDEXER_PASS_FILE']).read().strip() if os.environ.get('INDEXER_PASS_FILE') else None)
if not PW:
    sys.exit('set INDEXER_PASS or INDEXER_PASS_FILE')
SAMPLE = int(os.environ.get('SAMPLE_SEC', '60'))
PATTERN = os.environ.get('PATTERN', 'wazuh-alerts-4.x-*')
CLOG = os.environ.get('CONVERT_LOG', '')
EXPECT = os.environ.get('EXPECT_SHARDS', '')
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
AUTH = 'Basic ' + base64.b64encode(('%s:%s' % (USR, PW)).encode()).decode()
WARN = []

def get(path, body=None):
    req = urllib.request.Request(U + path, data=(json.dumps(body).encode() if body is not None else None),
                                 method='POST' if body is not None else 'GET',
                                 headers={'Authorization': AUTH, 'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=180) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        try: return json.loads(e.read())
        except Exception: return {'error': str(e)}
    except Exception as e:
        return {'error': str(e)}

def bad(x):
    return isinstance(x, dict) and 'error' in x

def head(t): print('\n== %s' % t)
def ok(m): print('  OK    ' + m)
def warn(m): print('  WARN  ' + m); WARN.append(m)
def gb(b): return '%.1f GB' % (b / 1024.0 ** 3)

# ---------- 1 cluster ----------
head('1. Cluster')
nodes = get('/_cat/nodes?format=json&h=name,heap.percent,cpu,ram.percent,node.role')
health = get('/_cluster/health')
if bad(nodes) or bad(health):
    print('  cannot read the cluster:', str(nodes if bad(nodes) else health)[:300]); sys.exit(3)
for n in nodes:
    print('  node %-34s heap %s%%  cpu %s%%  ram %s%%' % (n['name'], n['heap.percent'], n['cpu'], n['ram.percent']))
print('  cluster %s: status %s, %d data node(s), %d active shards, %d unassigned, %d relocating, %d initializing' % (
    health.get('cluster_name'), health['status'], health['number_of_data_nodes'], health['active_shards'],
    health['unassigned_shards'], health['relocating_shards'], health['initializing_shards']))
if health['status'] != 'green': warn('cluster status is %s' % health['status'])
if any(float(n['heap.percent'] or 0) >= 85 for n in nodes): warn('a node heap is at or above 85%')

# ---------- 2 indices ----------
head('2. Indices matching %s' % PATTERN)
rows = get('/_cat/indices/%s?format=json&bytes=b&expand_wildcards=all&h=index,status,health,pri,rep,docs.count,pri.store.size' % PATTERN)
if bad(rows) or not isinstance(rows, list): print('  cannot list indices:', str(rows)[:300]); sys.exit(3)
rows = [r for r in rows if re.search(r'\d{4}\.\d{2}\.\d{2}$', r['index'])]
opn = [r for r in rows if r['status'] == 'open']; cls = [r for r in rows if r['status'] != 'open']
tot = sum(int(r['pri.store.size'] or 0) for r in opn); shards = sum(int(r['pri']) * (1 + int(r['rep'])) for r in rows)
dist = Counter(int(r['pri']) for r in rows)
print('  %d indices (%d open, %d closed), %s of primary data in open ones, %d shards in total' % (len(rows), len(opn), len(cls), gb(tot), shards))
print('  shards per index: ' + ', '.join('%d shard(s): %d indices' % (k, v) for k, v in sorted(dist.items())))
nongreen = [r['index'] for r in rows if r['health'] not in ('green', None) and r['status'] == 'open']
if nongreen: warn('%d open index(es) not green: %s' % (len(nongreen), ', '.join(nongreen[:5])))
else: ok('all open indices are green')
if cls: warn('%d closed index(es), not searchable in the dashboard: %s%s' % (len(cls), ', '.join(sorted(r['index'] for r in cls)[:5]), ' ...' if len(cls) > 5 else ''))
if EXPECT:
    odd = [r['index'] for r in rows if str(r['pri']) != EXPECT and r['index'] >= '' ]
    print('  indices not at EXPECT_SHARDS=%s: %d' % (EXPECT, len(odd)))
    if odd: print('    ' + ', '.join(sorted(odd)[:12]) + (' ...' if len(odd) > 12 else ''))

# ---------- 3 completeness ----------
head('3. Conversion completeness (codec setting and the real segments)')
st = get('/%s/_settings/index.codec?flat_settings=true' % PATTERN)
seg = get('/%s/_segments' % PATTERN)
if bad(st) or bad(seg): warn('cannot read settings or segments: %s' % str(st if bad(st) else seg)[:200])
else:
    full, mixed, notconv = [], [], []
    for r in opn:
        n = r['index']
        codec = (st.get(n, {}).get('settings', {}) or {}).get('index.codec', 'default')
        modes, nseg = set(), 0
        for sh in seg.get('indices', {}).get(n, {}).get('shards', {}).values():
            for cp in sh[:1]:
                for s in cp['segments'].values():
                    nseg += 1
                    modes |= {v for k, v in s.get('attributes', {}).items() if 'StoredFieldsFormat.mode' in k}
        if modes == {'BEST_COMPRESSION'}: full.append((n, nseg))
        elif 'BEST_COMPRESSION' in modes: mixed.append((n, nseg, codec))
        else: notconv.append((n, nseg, codec))
    print('  fully converted (every segment BEST_COMPRESSION): %d' % len(full))
    print('  partly converted (setting applied, old segments remain; needs a merge): %d' % len(mixed))
    print('  not converted (default codec): %d' % len(notconv))
    if mixed: warn('partly converted: ' + ', '.join(m[0] for m in mixed[:6]))
    if notconv:
        names = sorted(x[0] for x in notconv)
        print('    not converted: ' + ', '.join(names[:8]) + (' ... (%d more)' % (len(names) - 8) if len(names) > 8 else ''))
    segs_per_shard = Counter()
    for n, ns in full:
        segs_per_shard[ns] += 1
    print('  segment count of converted indices (total segments : indices): ' + ', '.join('%d : %d' % kv for kv in sorted(segs_per_shard.items())))

# ---------- 4 leftovers ----------
head('4. Leftovers from interrupted runs')
tmp = get('/_cat/indices/codec-shrink-tmp-*?format=json&h=index,docs.count,store.size')
tmp = tmp if isinstance(tmp, list) else []
if tmp: warn('temporary shrink copies exist (data safe in them; rerun the script to restore): ' + ', '.join(t['index'] for t in tmp))
else: ok('no codec-shrink-tmp-* indices')
ids = ['codec-rewrite-marker'] + ['codec-rewrite-marker-%d' % i for i in range(1, 241)]
mk = get('/%s/_count' % PATTERN, {'query': {'ids': {'values': ids}}})
if not bad(mk) and mk.get('count', 0) > 0: warn('%d leftover marker document(s) in the indices (the script removes them on its next apply run)' % mk['count'])
else: ok('no leftover marker documents')

# ---------- 5 integrity ----------
head('5. Document integrity')
live = {r['index']: int(r['docs.count'] or 0) for r in opn}
if CLOG and os.path.exists(CLOG):
    pat = re.compile(r'DONE\s+(\S+): (\d+) -> (\d+) bytes.*?, (\d+) docs(?: \(was (\d+)\)| unchanged)')
    done = {}
    for line in open(CLOG, errors='replace'):
        m = pat.search(line)
        if m: done[m.group(1)] = (int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)) if m.group(5) else int(m.group(4)))
    mism = [k for k, v in done.items() if v[2] != v[3]]
    gone = [k for k in done if k not in live]
    drift = [k for k, v in done.items() if k in live and live[k] != v[2]]
    b0 = sum(v[0] for v in done.values()); b1 = sum(v[1] for v in done.values())
    print('  %s: %d DONE lines, %s -> %s (%.1f%% smaller)' % (CLOG, len(done), gb(b0), gb(b1), 100.0 * (1 - b1 / max(b0, 1))))
    if mism: warn('DONE lines whose doc count changed: ' + ', '.join(mism[:5]))
    else: ok('every DONE line has the same doc count before and after')
    if gone: warn('converted indices that are not open now: ' + ', '.join(gone[:5]))
    if drift: print('  note: live count differs from the DONE line for %d index(es) (normal only for recent indices still receiving events): %s' % (len(drift), ', '.join(drift[:5])))
    else: ok('live doc counts equal the counts logged at conversion time')
else:
    print('  (set CONVERT_LOG=/path/to/convert.out to compare each DONE line with the live counts)')
print('  total documents now in open indices: %d' % sum(live.values()))

# ---------- 6 ISM ----------
head('6. ISM policies on the indices')
ex = get('/_plugins/_ism/explain/%s' % PATTERN)
if bad(ex): print('  cannot read ISM explain:', str(ex)[:150])
else:
    pol = Counter(); single = []
    pri = {r['index']: int(r['pri']) for r in rows}
    for n, d in ex.items():
        if n == 'total_managed_indices' or not isinstance(d, dict): continue
        p = d.get('policy_id') or d.get('index.plugins.index_state_management.policy_id')
        pol[p or '(none)'] += 1
        if p and pri.get(n) == 1 and d.get('enabled', True): single.append(n)
    print('  policies: ' + ', '.join('%s: %d' % kv for kv in sorted(pol.items())))
    newest = sorted(pri)[-2:]
    cand = [n for n in single if n not in newest]
    if cand: print('  %d one-shard index(es) are still managed by a policy (check that is intended; a shrink recreates the index and the policy attaches again): %s%s' % (len(cand), ', '.join(sorted(cand)[:4]), ' ...' if len(cand) > 4 else ''))

# ---------- 7 ingestion, query, heap ----------
head('7. Ingestion, queries and memory (sample of %d s)' % SAMPLE)
def snap():
    s = get('/_nodes/stats/indices,jvm,thread_pool,breaker')
    return s.get('nodes') if not bad(s) else None
a = snap(); t0 = time.time()
if not a: print('  cannot read node stats'); sys.exit(3)
time.sleep(SAMPLE)
b = snap(); dt = max(time.time() - t0, 1)
if b:
    di = dq = dqt = dft = dfq = dm = rej = trip = 0; q = 0; gcc = gct = 0
    for k in a:
        if k not in b: continue
        i1, i2 = a[k]['indices']['indexing'], b[k]['indices']['indexing']
        s1, s2 = a[k]['indices']['search'], b[k]['indices']['search']
        di += i2['index_total'] - i1['index_total']; dim = i2['index_time_in_millis'] - i1['index_time_in_millis']
        dq += s2['query_total'] - s1['query_total']; dqt += s2['query_time_in_millis'] - s1['query_time_in_millis']
        dfq += s2['fetch_total'] - s1['fetch_total']; dft += s2['fetch_time_in_millis'] - s1['fetch_time_in_millis']
        dm += b[k]['indices']['merges']['total_time_in_millis'] - a[k]['indices']['merges']['total_time_in_millis']
        rej += b[k]['thread_pool']['write']['rejected'] - a[k]['thread_pool']['write']['rejected']
        q += b[k]['thread_pool']['write']['queue']
        trip += sum(v['tripped'] for v in b[k]['breakers'].values()) - sum(v['tripped'] for v in a[k]['breakers'].values())
        g1 = a[k]['jvm']['gc']['collectors']['old']; g2 = b[k]['jvm']['gc']['collectors']['old']
        gcc += g2['collection_count'] - g1['collection_count']; gct += g2['collection_time_in_millis'] - g1['collection_time_in_millis']
    tripped_total = sum(sum(v['tripped'] for v in n['breakers'].values()) for n in b.values())
    print('  ingestion : %.0f docs/s (%d docs), %.3f ms of indexing per doc, merge time %d ms in the sample' % (di / dt, di, (dim / di) if di else 0, dm))
    print('  write pool: %d rejected in the sample, queue now %d' % (rej, q))
    print('  queries   : %.2f queries/s, %.1f ms per query, %.1f ms per fetch phase' % (dq / dt, (dqt / dq) if dq else 0, (dft / dfq) if dfq else 0))
    print('  heap      : ' + ', '.join('%s %d%%' % (n['name'], n['jvm']['mem']['heap_used_percent']) for n in b.values()))
    print('  old-gen GC: %d collections, %d ms in the sample; circuit breaker trips: %d in the sample, %d since the node started' % (gcc, gct, trip, tripped_total))
    if rej: warn('write pool rejected %d request(s) during the sample' % rej)
    if trip: warn('circuit breaker tripped %d time(s) during the sample' % trip)
    if di == 0: warn('no documents were indexed during the sample (is data arriving?)')
fresh = get('/wazuh-alerts-4.x-*/_search', {'size': 1, 'sort': [{'timestamp': 'desc'}], '_source': ['timestamp']})
try:
    ts = fresh['hits']['hits'][0]['_source']['timestamp']
    t = datetime.datetime.strptime(ts[:23] + ts[23:].replace(':', ''), '%Y-%m-%dT%H:%M:%S.%f%z') if '.' in ts else datetime.datetime.strptime(ts, '%Y-%m-%dT%H:%M:%S%z')
    lag = (datetime.datetime.now(datetime.timezone.utc) - t).total_seconds()
    print('  freshness : newest alert %s, %.0f s old' % (ts, lag))
    if lag > 900: warn('newest alert is %.0f s old (ingestion lag or no events)' % lag)
except Exception:
    print('  freshness : could not read the newest alert timestamp')

head('Result')
if WARN:
    print('  %d warning(s):' % len(WARN))
    for w in WARN: print('   - ' + w)
else:
    print('  no warnings')
