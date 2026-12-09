#!/bin/bash
# codec-test.sh: does best_compression really save space compared with the default codec?
# Runs three controlled comparisons on the SAME documents, with 1 shard, 0 replicas, same mappings:
#   1. real archive documents   (ARCHIVE_SRC, default: the largest wazuh-archives-4.x-* index)
#   2. real alert documents     (ALERT_PATTERN, default: wazuh-alerts-4.x-2026.*, up to 100000 docs)
#   3. synthetic FortiGate-shaped alert documents (SYNTH_DOCS, default 100000)
# For each: size with the default codec and with best_compression, before and after force-merge.
# Test indices are named wazuh-archives-4.x-2097.* / wazuh-alerts-4.x-2097.* so Wazuh's own template applies,
# and they are deleted at the end.
#
# Needs: bash, curl, python3. Run on the indexer host or any host that can reach it.
#   INDEXER_URL   default https://localhost:9200
#   INDEXER_USER  default admin
#   INDEXER_PASS  required
set -u
U=${INDEXER_URL:-https://localhost:9200}
USR=${INDEXER_USER:-admin}
[ -z "${INDEXER_PASS:-}" ] && [ -n "${INDEXER_PASS_FILE:-}" ] && INDEXER_PASS=$(tr -d '\r\n' < "$INDEXER_PASS_FILE")
[ -z "${INDEXER_PASS:-}" ] && { echo "set INDEXER_PASS or INDEXER_PASS_FILE"; exit 1; }
c(){ curl -sk -u "$USR:$INDEXER_PASS" -H 'Content-Type: application/json' "$@"; }
SYNTH_DOCS=${SYNTH_DOCS:-100000}
ALERT_PATTERN=${ALERT_PATTERN:-wazuh-alerts-4.x-2026.*}
ARCHIVE_SRC=${ARCHIVE_SRC:-$(c "$U/_cat/indices/wazuh-archives-4.x-2026*?h=index,docs.count&s=docs.count:desc" | head -1 | awk '{print $1}')}
TMP=$(mktemp -d)
echo "indexer: $U  archive source: $ARCHIVE_SRC  alert pattern: $ALERT_PATTERN  synthetic docs: $SYNTH_DOCS"

mk(){ # index codec
  c -XPUT "$U/$1" -d "{\"settings\":{\"number_of_shards\":1,\"number_of_replicas\":0,\"index.auto_expand_replicas\":false,\"index.codec\":\"$2\"}}" >/dev/null
}
size(){ c "$U/_cat/indices/$1?h=store.size&bytes=b" | tr -d ' '; }
segs(){ c "$U/_cat/segments/$1?h=index" | wc -l | tr -d ' '; }
docs(){ c "$U/_cat/indices/$1?h=docs.count" | tr -d ' '; }
settle(){ c -XPOST "$U/$1/_refresh" >/dev/null; c -XPOST "$U/$1/_flush?wait_if_ongoing=true" >/dev/null; sleep 2; }
RESULTS=""
measure(){ # label lz4index bcindex
  settle "$2"; settle "$3"
  local d=$(docs "$2") a1=$(size "$2") b1=$(size "$3") sa1=$(segs "$2") sb1=$(segs "$3")
  c -XPOST "$U/$2/_forcemerge?max_num_segments=1" >/dev/null
  c -XPOST "$U/$3/_forcemerge?max_num_segments=1" >/dev/null
  settle "$2"; settle "$3"
  local a2=$(size "$2") b2=$(size "$3")
  RESULTS="$RESULTS$1|$d|$a1|$a2|$b1|$b2|$sa1|$sb1"$'\n'
}

echo "== 1. real archive documents"
mk wazuh-archives-4.x-2097.01.01 default; mk wazuh-archives-4.x-2097.01.02 best_compression
for i in 01 02; do
  c -XPOST "$U/_reindex?wait_for_completion=true" -d "{\"source\":{\"index\":\"$ARCHIVE_SRC\"},\"dest\":{\"index\":\"wazuh-archives-4.x-2097.01.$i\"}}" >/dev/null
done
measure "real archives" wazuh-archives-4.x-2097.01.01 wazuh-archives-4.x-2097.01.02

echo "== 2. real alert documents"
mk wazuh-alerts-4.x-2097.02.01 default; mk wazuh-alerts-4.x-2097.02.02 best_compression
for i in 01 02; do
  c -XPOST "$U/_reindex?wait_for_completion=true" -d "{\"max_docs\":100000,\"source\":{\"index\":\"$ALERT_PATTERN\"},\"dest\":{\"index\":\"wazuh-alerts-4.x-2097.02.$i\"}}" >/dev/null
done
measure "real alerts" wazuh-alerts-4.x-2097.02.01 wazuh-alerts-4.x-2097.02.02

echo "== 3. synthetic FortiGate-shaped alerts (generating $SYNTH_DOCS documents)"
python3 - "$SYNTH_DOCS" "$TMP/docs.ndjson" <<'PY'
import sys, json, random
n = int(sys.argv[1]); out = sys.argv[2]
random.seed(42)
apps = ["SSL_TLSv1.3","SSL_TLSv1.2","DNS","HTTPS.BROWSER","NTP","Microsoft.Office.365","Google.Services","Facebook","YouTube","TikTok","QUIC","ICMP","Zoom","Teams","Dropbox","AWS.S3","Slack","WhatsApp","HTTP.BROWSER","SMB"]
cats = ["Network.Service","Cloud.IT","Social.Media","Video/Audio","Business","Collaboration","Web.Client","Email"]
hosts = ["sase.example.com","teams.microsoft.com","www.google.com","fbcdn.net","update.microsoft.com","api.slack.com","s3.amazonaws.com","www.youtube.com","graph.facebook.com","outlook.office365.com"]*20
uuids = ["%08x-%04x-%04x-%04x-%012x" % (random.getrandbits(32),random.getrandbits(16),random.getrandbits(16),random.getrandbits(16),random.getrandbits(48)) for _ in range(40)]
countries = ["Singapore","United States","Philippines","Malaysia","Japan","Hong Kong","Australia","Reserved"]
t0 = 1794814995
NUM = {"eventtime","appid","srcip","dstip","srcport","dstport","proto","policyid","sessionid","incidentserialno"}
def ip_priv(): return "10.%d.%d.%d" % (random.choice([10,16,20,116,118]), random.randint(0,255), random.randint(1,254))
def ip_pub(): return "%d.%d.%d.%d" % (random.choice([13,23,34,52,104,142,163,172,203,216]), random.randint(0,255), random.randint(0,255), random.randint(1,254))
with open(out, "w") as f:
    for i in range(n):
        et = t0 + i // 20
        src, dst = ip_priv(), ip_pub()
        sp, dp = random.randint(1024,65535), random.choice([443,443,443,80,53,123,8080])
        app = random.choice(apps); cat = random.choice(cats); host = random.choice(hosts); pol = random.randint(1,300)
        sess = random.randint(10**7, 10**8); uu = random.choice(uuids); dc = random.choice(countries)
        fields = {"date":"2026-11-16","time":"15:43:%02d" % (i % 60),"devname":"FGT-Primary","devid":"FG200E0000000001","eventtime":str(et*10**9+random.randint(0,10**9-1)),"tz":"+0800","logid":"1059028704","type":"utm","subtype":"app-ctrl","eventtype":"signature","level":"information","vd":"root","appid":str(random.randint(10000,50000)),"srcip":src,"srccountry":"Reserved","dstip":dst,"dstcountry":dc,"srcport":str(sp),"dstport":str(dp),"srcintf":"Internal","srcintfrole":"lan","dstintf":"port14","dstintfrole":"wan","proto":"6","service":"SSL","direction":"incoming","policyid":str(pol),"poluuid":uu,"policytype":"policy","sessionid":str(sess),"applist":"Corp-All-Users","action":"pass","appcat":cat,"app":app,"hostname":host,"incidentserialno":str(random.randint(10**7,10**8)),"url":"/","msg":cat+": "+app,"apprisk":random.choice(["low","medium","high"])}
        raw = " ".join(("%s=%s" if k in NUM else '%s="%s"') % (k, v) for k, v in fields.items())
        doc = {"@timestamp":"2097-03-01T00:%02d:%02dZ" % ((i//60)%60, i%60),"timestamp":"2097-03-01T00:%02d:%02d.000+0800" % ((i//60)%60, i%60),
               "agent":{"id":"000","name":"Log-Firewall"},"manager":{"name":"Log-Firewall"},"cluster":{"name":"lab-wazuh","node":"Log-Firewall"},
               "decoder":{"name":"fortigate-firewall-v5"},"id":"%d.%d" % (et, random.randint(10**8,10**9)),"input":{"type":"log"},"location":"192.0.2.10",
               "full_log":raw,"data":fields,
               "rule":{"description":"Fortigate: App passed by firewall.","firedtimes":random.randint(1,10**6),"gdpr":["IV_35.7.d"],"groups":["fortigate","syslog"],"hipaa":["164.312.b"],"id":"81633","level":3,"mail":False,"nist_800_53":["AU.6"],"pci_dss":["10.6.1"]}}
        f.write(json.dumps(doc, separators=(",",":")) + "\n")
PY
ls -l "$TMP/docs.ndjson" | awk '{print "synthetic file bytes:", $5}'
mk wazuh-alerts-4.x-2097.03.01 default; mk wazuh-alerts-4.x-2097.03.02 best_compression
( cd "$TMP" && split -l 10000 docs.ndjson chunk_ )
for idx in wazuh-alerts-4.x-2097.03.01 wazuh-alerts-4.x-2097.03.02; do
  for ch in "$TMP"/chunk_*; do
    awk '{print "{\"index\":{}}"; print}' "$ch" | c -XPOST "$U/$idx/_bulk" --data-binary @- | python3 -c "import sys,json;d=json.load(sys.stdin);print('bulk errors' if d.get('errors') else '.',end='')"
  done
  echo " $idx loaded"
done
measure "synthetic firewall" wazuh-alerts-4.x-2097.03.01 wazuh-alerts-4.x-2097.03.02

echo
echo "== RESULTS (bytes; 1 shard, 0 replicas; same documents in both indices)"
printf '%s' "$RESULTS" | python3 -c "
import sys
print('%-20s %9s | %12s %12s | %12s %12s | %7s %7s | %9s %9s' % ('dataset','docs','lz4 pre','lz4 merged','bc pre','bc merged','segs lz4','segs bc','bc vs lz4 (pre)','bc vs lz4 (merged)'))
for line in sys.stdin:
    line=line.strip()
    if not line: continue
    n,d,a1,a2,b1,b2,s1,s2 = line.split('|')
    d,a1,a2,b1,b2 = int(d),int(a1),int(a2),int(b1),int(b2)
    print('%-20s %9d | %12d %12d | %12d %12d | %7s %7s | %8.1f%% %8.1f%%' % (n,d,a1,a2,b1,b2,s1,s2,100*(1-b1/a1),100*(1-b2/a2)))
    print('%-20s %9s   bytes/doc: lz4 pre %.0f, lz4 merged %.0f, bc merged %.0f; merge alone saves %.1f%%; bc+merge vs lz4 pre %.1f%%' % ('', '', a1/d, a2/d, b2/d, 100*(1-a2/a1), 100*(1-b2/a1)))
"
echo "== cleanup"
for i in 01 02; do c -XDELETE "$U/wazuh-archives-4.x-2097.01.$i" >/dev/null; c -XDELETE "$U/wazuh-alerts-4.x-2097.02.$i" >/dev/null; c -XDELETE "$U/wazuh-alerts-4.x-2097.03.$i" >/dev/null; done
rm -rf "$TMP"
c "$U/_cat/indices/*2097*?h=index"; echo "cleaned"
