#!/usr/bin/env bash
#
# tests/filter_core/run-smtp-scan.sh
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Purpose: Check the final SMTP DATA reply against Valkey faults in one isolated product container.
# Usage: tools/run-limited.sh bash tests/filter_core/run-smtp-scan.sh IMAGE
set -u -o pipefail
CONTAINER=""
EVIDENCE=""
DEPENDENCIES=(docker mktemp dirname tee cut tail rm)

usage() {
    printf 'Usage: tools/run-limited.sh bash %s IMAGE [--credentials-only]\n' "$0" >&2
    exit 1
}

cleanup() {
    local result=$?
    if [[ -n "$CONTAINER" ]]; then
        docker logs "$CONTAINER" > "$EVIDENCE/container.log" 2>&1
        docker rm -f --volumes "$CONTAINER" > "$EVIDENCE/remove.txt" 2>&1 || result=1
    fi
    if [[ -n "$EVIDENCE" ]]; then
        if (( result != 0 )); then tail -n 80 "$EVIDENCE/smtp.txt" "$EVIDENCE/container.log" >&2; fi
        rm -rf -- "$EVIDENCE" || result=1
    fi
    trap - EXIT
    exit "$result"
}

main() {
if (( $# < 1 || $# > 2 )) || [[ "$1" == -* || ( $# == 2 && "$2" != --credentials-only ) ]]; then
    usage
fi
[[ "${JFM_RUN_LIMITED:-}" == 1 ]] || { printf 'Error: Run this gate through tools/run-limited.sh.\n' >&2; exit 1; }
local dependency
for dependency in "${DEPENDENCIES[@]}"; do command -v "$dependency" >/dev/null || exit 1; done
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd) || exit 1
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
EVIDENCE=$(mktemp -d "${TMPDIR:-/tmp}/jfm-smtp.XXXXXX") || exit 1
printf 'Evidence: %s\n' "$EVIDENCE"
docker image inspect "$1" --format '{{.Id}}' | tee "$EVIDENCE/image-id.txt" || exit 1
CONTAINER="jfm-smtp-${EVIDENCE##*.}"
docker run -d --network none --name "$CONTAINER" --cpus 2 --memory 4g --pids-limit 512 \
    --security-opt no-new-privileges:true --cap-drop ALL \
    --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add FSETID --cap-add KILL \
    --cap-add NET_BIND_SERVICE --cap-add SETGID --cap-add SETUID --cap-add SYS_CHROOT \
    --sysctl net.ipv4.ip_unprivileged_port_start=1024 \
    --tmpfs /var/lib/jfm/staging:size=64m,nr_inodes=4096,mode=0755,nosuid,nodev,noexec "$1" >/dev/null || exit 1
for file in "$ROOT/docker/rootfs/etc/jfm/kumo/inbound_scan.lua" \
    "$ROOT"/tests/filter_core/{kumo-scan-fixture.lua,native_smtp.py,native_filter.py,race_probe.py}; do
    docker cp "$file" "$CONTAINER:/tmp/" || exit 1
done
docker exec -e JFM_CREDENTIALS_ONLY="${2:-}" -i "$CONTAINER" bash > "$EVIDENCE/smtp.txt" 2>&1 <<'BASH'
set -u -o pipefail
chmod 644 /tmp/*.lua /tmp/*.py
failed=0
kumo_pid=""
killer_pid=""
cleanup_jobs() {
    local result=$?
    if [[ -n "$killer_pid" ]]; then kill "$killer_pid" 2>/dev/null || true; wait "$killer_pid" 2>/dev/null || true; fi
    if [[ -n "$kumo_pid" ]]; then kill "$kumo_pid" 2>/dev/null || true; wait "$kumo_pid" 2>/dev/null || true; fi
    trap - EXIT
    exit "$result"
}
trap cleanup_jobs EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
ctl() { supervisorctl -c /etc/jfm/supervisord.conf "$@" >/dev/null 2>&1; }
for attempt in {1..30}; do
    [[ -S /run/jfm/supervisor.sock && -f /var/lib/jfm/secrets/valkey/users.acl ]] && break
    sleep 1 # Bound initial control socket and credential provisioning readiness.
done
[[ -S /run/jfm/supervisor.sock && -f /var/lib/jfm/secrets/valkey/users.acl ]] || exit 1
acl=/var/lib/jfm/secrets/valkey/users.acl
cp "$acl" /tmp/acl.good || exit 1
cp "$acl" "$(dirname "$acl")/fixture-original.acl" || exit 1
cp /etc/jfm/valkey.conf /tmp/valkey.good || exit 1
sed -i 's|^\(\s*bind_socket = "/run/jfm/scan/rspamd.sock mode=0660";\)|\1\n    bind_socket = "127.0.0.1:11333";|' /etc/jfm/rspamd/rspamd.conf
printf '\nmin_learns = 1;\n' >> /etc/rspamd/local.d/classifier-bayes.conf
ctl restart rspamd || exit 1
runuser -u kumod -- python3 -B /tmp/native_filter.py ready || exit 1
python3 -B /tmp/native_smtp.py projection || exit 1
mkdir -p /tmp/scan-kumo/{data,meta,log} || exit 1
chown -R kumod /tmp/scan-kumo || exit 1
runuser -u kumod -- /opt/kumomta/sbin/kumod --policy /tmp/kumo-scan-fixture.lua --user kumod > /tmp/kumo.log 2>&1 &
kumo_pid=$!
python3 -B /tmp/native_smtp.py ready || exit 1
t() {
    local -r label="$1"; shift
    printf '== %s: ' "$label"
    if out=$(timeout 70 python3 -B /tmp/native_smtp.py "$@" 2>&1); then printf 'PASS '; else printf 'FAIL '; failed=1; fi
    grep -m1 'DATA reply' <<<"$out" || tail -1 <<<"$out"
}
fault() { ctl restart valkey rspamd || exit 1; runuser -u kumod -- python3 -B /tmp/native_filter.py ready || exit 1; }
good() { cp /tmp/acl.good "$acl" || exit 1; cp /tmp/valkey.good /etc/jfm/valkey.conf || exit 1; fault; }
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
ctl stop valkey || exit 1; t outage 451; ctl start valkey || exit 1
runuser -u kumod -- python3 -B /tmp/native_filter.py ready || exit 1; t recovery 250
ctl signal STOP valkey || exit 1; t store-hung 451; ctl signal CONT valkey || exit 1
runuser -u kumod -- python3 -B /tmp/native_filter.py ready || exit 1; t store-resumed 250
sed -i '/^user rspamd/s/+@read/+@read -hget -hmget/' "$acl"; fault; t missing-read-right 451; good
sed -i 's/maxmemory 512mb/maxmemory 1mb/' /etc/jfm/valkey.conf; fault; t memory-limit 451; good
sed -i '/^user rspamd/s/+@write/+@write -hincrby -hset -hmset/' "$acl"; fault; t missing-write-right-degraded-learning 250; good
echo 'min-replicas-to-write 1' >> /etc/jfm/valkey.conf; fault; t write-refused-degraded-learning 250; good
ctl stop rspamd || exit 1; t scanner-down 451; ctl start rspamd || exit 1
runuser -u kumod -- python3 -B /tmp/native_filter.py ready || exit 1; t healthy-again 250
runuser -u jfm-filter -- python3 -B /tmp/native_filter.py train 2>&1 | tail -1 || exit 1
( for _ in {1..12}; do sleep 2; ctl signal KILL valkey || exit 1; done ) &
killer_pid=$!
runuser -u kumod -- python3 -B /tmp/race_probe.py 2>&1 | tail -1 || failed=1
wait "$killer_pid" || failed=1
killer_pid=""
exit "$failed"
BASH
result=$?
cut -c1-220 "$EVIDENCE/smtp.txt"
printf 'exit %s\n' "$result" | tee "$EVIDENCE/result.exit"
exit "$result"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
