#!/usr/bin/env bash
#
# tests/filter_core/run-smtp-scan.sh
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Purpose: Check the final SMTP DATA reply against Valkey faults in one isolated product container.
# Usage: tools/run-limited.sh bash tests/filter_core/run-smtp-scan.sh IMAGE
set -u -o pipefail
if (( $# < 1 || $# > 2 )) || [[ "$1" == -* || ( $# == 2 && "$2" != --credentials-only ) ]]; then
    printf 'Usage: %s IMAGE [--credentials-only]\n' "$0" >&2
    exit 1
fi
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd) || exit 1
mkdir -p "$ROOT/.agents/tasks/filter-core" || exit 1
EVIDENCE=$(mktemp -d "$ROOT/.agents/tasks/filter-core/smtp.XXXXXX") || exit 1
CONTAINER="jfm-smtp-${EVIDENCE##*.}"
printf 'Evidence: %s\n' "$EVIDENCE"
docker image inspect "$1" --format '{{.Id}}' | tee "$EVIDENCE/image-id.txt" || exit 1
trap 'docker logs "$CONTAINER" > "$EVIDENCE/container.log" 2>&1; docker rm -f "$CONTAINER" >/dev/null' EXIT
docker run -d --network none --name "$CONTAINER" --cpus 2 --memory 3g --pids-limit 512 \
    --security-opt no-new-privileges:true --cap-drop ALL \
    --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add FSETID --cap-add KILL \
    --cap-add NET_BIND_SERVICE --cap-add SETGID --cap-add SETUID --cap-add SYS_CHROOT \
    --tmpfs /var/lib/jfm/staging:size=64m,nr_inodes=4096,mode=0755,nosuid,nodev,noexec "$1" >/dev/null || exit 1
for file in "$ROOT/docker/rootfs/etc/jfm/kumo/inbound_scan.lua" \
    "$ROOT"/tests/filter_core/{kumo-scan-fixture.lua,native_smtp.py,native_filter.py,race_probe.py}; do
    docker cp "$file" "$CONTAINER:/tmp/" || exit 1
done
docker exec -e JFM_CREDENTIALS_ONLY="${2:-}" -i "$CONTAINER" bash > "$EVIDENCE/smtp.txt" 2>&1 <<'BASH'
set -u -o pipefail
chmod 644 /tmp/*.lua /tmp/*.py
failed=0
ctl() { supervisorctl -c /etc/jfm/supervisord.conf "$@" >/dev/null 2>&1; }
sleep 8
acl=/var/lib/jfm/secrets/valkey/users.acl
cp "$acl" /tmp/acl.good; cp "$acl" "$(dirname "$acl")/fixture-original.acl"; cp /etc/jfm/valkey.conf /tmp/valkey.good
sed -i 's|^\(\s*bind_socket = "/run/jfm/scan/rspamd.sock mode=0660";\)|\1\n    bind_socket = "127.0.0.1:11333";|' /etc/jfm/rspamd/rspamd.conf
printf '\nmin_learns = 1;\n' >> /etc/rspamd/local.d/classifier-bayes.conf
ctl restart rspamd
python3 -B /tmp/native_smtp.py projection
mkdir -p /tmp/scan-kumo/{data,meta,log}; chown -R kumod /tmp/scan-kumo
runuser -u kumod -- /opt/kumomta/sbin/kumod --policy /tmp/kumo-scan-fixture.lua --user kumod > /tmp/kumo.log 2>&1 &
sleep 8
t() {
    local -r label="$1"; shift
    printf '== %s: ' "$label"
    if out=$(timeout 70 python3 -B /tmp/native_smtp.py "$@" 2>&1); then printf 'PASS '; else printf 'FAIL '; failed=1; fi
    grep -m1 'DATA reply' <<<"$out" || tail -1 <<<"$out"
}
fault() { ctl restart valkey rspamd; sleep 8; }
good() { cp /tmp/acl.good "$acl"; cp /tmp/valkey.good /etc/jfm/valkey.conf; fault; }
t healthy-untrained 250
python3 -B /tmp/native_smtp.py auth-ok || exit 1
python3 -B /tmp/native_smtp.py wrong-credentials || exit 1
fault
python3 -B /tmp/native_smtp.py auth-denied || exit 1
t wrong-credentials 451
good
python3 -B /tmp/native_smtp.py auth-ok || exit 1
t credential-recovery 250
if [[ -n "$JFM_CREDENTIALS_ONLY" ]]; then exit "$failed"; fi
t mixed-tenants 451 m@one.example.test m@two.example.test
ctl stop valkey; t outage 451; ctl start valkey; sleep 3; t recovery 250
ctl signal STOP valkey; t store-hung 451; ctl signal CONT valkey; sleep 3; t store-resumed 250
sed -i '/^user rspamd/s/+@read/+@read -hget -hmget/' "$acl"; fault; t missing-read-right 451; good
sed -i 's/maxmemory 512mb/maxmemory 1mb/' /etc/jfm/valkey.conf; fault; t memory-limit 451; good
sed -i '/^user rspamd/s/+@write/+@write -hincrby -hset -hmset/' "$acl"; fault; t missing-write-right-degraded-learning 250; good
echo 'min-replicas-to-write 1' >> /etc/jfm/valkey.conf; fault; t write-refused-degraded-learning 250; good
ctl stop rspamd; t scanner-down 451; ctl start rspamd; sleep 8; t healthy-again 250
runuser -u jfm-filter -- python3 -B /tmp/native_filter.py train 2>&1 | tail -1
( for _ in {1..12}; do sleep 2; ctl signal KILL valkey; done ) &
runuser -u kumod -- python3 -B /tmp/race_probe.py 2>&1 | tail -1
wait
exit "$failed"
BASH
result=$?
cut -c1-220 "$EVIDENCE/smtp.txt"
printf 'exit %s\n' "$result" | tee "$EVIDENCE/result.exit"
exit "$result"
