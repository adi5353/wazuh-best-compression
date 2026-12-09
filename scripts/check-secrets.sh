#!/bin/bash
# check-secrets.sh: run before every push. Fails if a tracked file contains a real-looking IPv4 address,
# an inline credential, a private key, or any private name listed in .secret-patterns (git-ignored, one
# extended regex per line, e.g. customer cluster names, internal domains, bucket names).
set -u
cd "$(dirname "$0")/.." || exit 1
FILES=$(git ls-files 2>/dev/null || find . -type f -not -path './.git/*')
FILES=$(echo "$FILES" | grep -v -E '^(\./)?scripts/check-secrets\.sh$')
rc=0
hit(){ echo "FOUND $1:"; echo "$2" | sed 's/^/  /'; rc=1; }
# IPv4 except loopback, 0.0.0.0, RFC 5737 documentation ranges and version-like strings in docs
ips=$(echo "$FILES" | xargs grep -nHoE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' 2>/dev/null \
      | grep -vE ':(127\.0\.0\.1|0\.0\.0\.0|192\.0\.2\.[0-9]+|198\.51\.100\.[0-9]+|203\.0\.113\.[0-9]+)$')
[ -n "$ips" ] && hit "IP addresses" "$ips"
creds=$(echo "$FILES" | xargs grep -nHiE "(pass(word)?|secret|token|api_?key)[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9!@#%^&*+/_.-]{6,}" 2>/dev/null \
      | grep -viE '<[A-Z_]+>|\$\{?[A-Za-z_]|vault_|_FILE|example|\.\.\.|PASS:-|PW =|os\.environ|read -rsp')
[ -n "$creds" ] && hit "possible inline credentials" "$creds"
keys=$(echo "$FILES" | xargs grep -nHl 'BEGIN [A-Z ]*PRIVATE KEY' 2>/dev/null)
[ -n "$keys" ] && hit "private keys" "$keys"
if [ -f .secret-patterns ]; then
  while IFS= read -r pat; do
    [ -z "$pat" ] || [ "${pat#\#}" != "$pat" ] && continue
    m=$(echo "$FILES" | xargs grep -nHiE -- "$pat" 2>/dev/null)
    [ -n "$m" ] && hit "private pattern '$pat'" "$m"
  done < .secret-patterns
else
  echo "note: no .secret-patterns file; only generic checks ran"
fi
[ $rc -eq 0 ] && echo "OK: no secrets found in $(echo "$FILES" | wc -l) files"
exit $rc
