#!/usr/bin/env bash
#
# tests/filter_core/run-smtp-scan.sh
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Purpose: Check the final SMTP DATA reply against Valkey and DNS faults in one isolated product container.
# Usage: tools/run-limited.sh bash tests/filter_core/run-smtp-scan.sh IMAGE
set -u -o pipefail
CONTAINER=""
EVIDENCE=""
DEPENDENCIES=(docker mktemp dirname tee cut tail rm sha256sum grep)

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
(cd "$ROOT" && sha256sum docker/rootfs/etc/jfm/kumo/{inbound_scan,local_delivery}.lua docker/rootfs/etc/rspamd/{rspamd.local.lua,jfm-dnsbl.inc,local.d/groups.conf,override.d/*} \
    tests/filter_core/{*.py,*.sh,*.lua,fixtures/jfm-dnsbl.inc}) | tee "$EVIDENCE/checksums.txt" || exit 1
CONTAINER="jfm-smtp-${EVIDENCE##*.}"
docker run -d --network none --name "$CONTAINER" --cpus 2 --memory 4g --pids-limit 512 \
    --security-opt no-new-privileges:true --cap-drop ALL \
    --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add FSETID --cap-add KILL \
    --cap-add NET_BIND_SERVICE --cap-add SETGID --cap-add SETUID --cap-add SYS_CHROOT \
    --sysctl net.ipv4.ip_unprivileged_port_start=1024 \
    --tmpfs /var/lib/jfm/staging:size=64m,nr_inodes=4096,mode=0755,nosuid,nodev,noexec "$1" >/dev/null || exit 1
for file in "$ROOT"/docker/rootfs/etc/jfm/kumo/{inbound_scan,local_delivery}.lua \
    "$ROOT"/tests/filter_core/{kumo-scan-fixture.lua,native_smtp.py,native_filter.py,race_probe.py,dns_fixture.py,fixtures/jfm-dnsbl.inc}; do
    docker cp "$file" "$CONTAINER:/tmp/" || exit 1
done
docker exec -e JFM_CREDENTIALS_ONLY="${2:-}" -i "$CONTAINER" bash > "$EVIDENCE/smtp.txt" 2>&1 <<'BASH'
set -u -o pipefail
chmod 644 /tmp/*.lua /tmp/*.py
failed=0
kumo_pid=""
killer_pid=""
dns_pid=""
cleanup_jobs() {
    local result=$?
    if [[ -n "$killer_pid" ]]; then kill "$killer_pid" 2>/dev/null || true; wait "$killer_pid" 2>/dev/null || true; fi
    if [[ -n "$kumo_pid" ]]; then kill "$kumo_pid" 2>/dev/null || true; wait "$kumo_pid" 2>/dev/null || true; fi
    if [[ -n "$dns_pid" ]]; then kill "$dns_pid" 2>/dev/null || true; wait "$dns_pid" 2>/dev/null || true; fi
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
start_dns() {
    python3 -I /tmp/dns_fixture.py /tmp/zone.json &
    dns_pid=$!
    python3 -I /tmp/dns_fixture.py /tmp/zone.json --ready || exit 1
}
# Two synthetic block lists; unknown names are NXDOMAIN, so both answer "not listed".
printf 'lists {\n  a { zone = "bl-a.example.test"; codes = ["127.0.0.2"]; ipv6 = true; }\n' > /tmp/two-lists.inc || exit 1
printf '  b { zone = "bl-b.example.test"; codes = ["127.0.0.2"]; ipv6 = true; }\n}\n' >> /tmp/two-lists.inc || exit 1
select_lists() { cp "$1" /etc/rspamd/jfm-dnsbl.inc && chmod 644 /etc/rspamd/jfm-dnsbl.inc || exit 1; }
cp /etc/rspamd/jfm-dnsbl.inc /tmp/shipped-lists.inc || exit 1
select_lists /tmp/two-lists.inc
printf '{"records": {}, "servfail": []}\n' > /tmp/zone.json
start_dns
python3 -I /tmp/dns_fixture.py /tmp/zone.json --point-rspamd || exit 1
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
# The scanner itself records which envelope recipient it was given for an alias.
cp /etc/rspamd/rspamd.local.lua /tmp/alias.good || exit 1
cat >> /etc/rspamd/rspamd.local.lua <<'EOF' || exit 1
rspamd_config:register_symbol { name = 'FIXTURE_SEEN_RCPT', type = 'prefilter', priority = 10, callback = function(task)
  local log = io.open('/tmp/seen-rcpt.log', 'a')
  log:write(task:get_recipients('smtp')[1].addr, '\n')
  log:close()
end }
EOF
fault; t alias-recipient 250 team@one.example.test
if [[ "$(tail -n 1 /tmp/seen-rcpt.log)" == team@one.example.test ]]; then echo '== alias-seen-as-accepted: PASS'
else echo '== alias-seen-as-accepted: FAIL'; cat /tmp/seen-rcpt.log; failed=1; fi
cp /tmp/alias.good /etc/rspamd/rspamd.local.lua || exit 1
fault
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
kill "$dns_pid" || exit 1; wait "$dns_pid"; dns_pid=""; t dns-unavailable 451; start_dns; t dns-recovery 250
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
# Block list outcomes (MP-ADR-025); the zone file is reread for every query.
a4=1.0.0.127.bl-a.example.test
b4=1.0.0.127.bl-b.example.test
listed='["127.0.0.2"]'
refused='["127.255.255.254"]'
write_zone() { printf '{"records": {%s}, "servfail": [%s], "drop": [%s]}\n' "$1" "$2" "$3" > /tmp/zone.json; }
format_record() { printf '"%s": {"A": %s}' "$1" "$2"; }
check_asked() {
    if grep -qx "$1" /tmp/zone.log && grep -qx "$2" /tmp/zone.log; then printf '== %s-both-asked: PASS\n' "$3"
    else printf '== %s-both-asked: FAIL\n' "$3"; failed=1; fi
}
run_lists_case() {
    local -r label="$1" code="$2"
    : >> /tmp/zone.log; cp /tmp/zone.log /tmp/before.log; cat /tmp/before.log >> /tmp/all.log; : > /tmp/zone.log
    t "$label" "$code"
    check_asked "$a4" "$b4" "$label"
    python3 -B /tmp/native_smtp.py probe 127.0.0.1 2>&1 | grep probe
}
write_zone '' '' ''; run_lists_case both-clean 250
write_zone "$(format_record "$a4" "$listed")" '' ''; run_lists_case one-hit 250
write_zone "$(format_record "$a4" "$listed"), $(format_record "$b4" "$listed")" '' ''; run_lists_case two-hits 250
write_zone '' '' "\"bl-b.example.test\""; run_lists_case one-timeout 250
write_zone '' '"bl-b.example.test"' ''; run_lists_case one-servfail 250
write_zone "$(format_record "$b4" "$refused")" '' ''; run_lists_case one-refused-other-clean 250
write_zone "$(format_record "$b4" "$refused"), $(format_record "$a4" "$listed")" '' ''; run_lists_case one-refused-other-listed 250
write_zone '' '"bl-a.example.test"' '"bl-b.example.test"'; run_lists_case all-servfail-timeout 451
write_zone "$(format_record "$a4" "$refused")" '"bl-b.example.test"' ''; run_lists_case all-refused-servfail 451
write_zone '' '' '"bl-a.example.test", "bl-b.example.test"'; run_lists_case all-timeout 451
r=(--helo remote.sender.example.test)
a_remote=25.2.0.192.bl-a.example.test
b_remote=25.2.0.192.bl-b.example.test
: > /tmp/zone.log; write_zone '' '' ''; fault; t remote-client-clean "${r[@]}" 250
check_asked "$a_remote" "$b_remote" remote-client
write_zone '' '"sender.example.test"' ''; fault; t spf-dnsfail-healthy-lists "${r[@]}" 451 # restart drops the SPF cache
check_asked "$a_remote" "$b_remote" spf-dnsfail
cat /tmp/zone.log >> /tmp/all.log
write_zone "\"$b4\": {}" '' ''; run_lists_case one-empty-reply 250
write_zone "\"$b4\": {}" '"bl-a.example.test"' ''; run_lists_case all-empty-servfail 451
write_zone '' '' ''; run_lists_case lists-recovery 250
a6="1.$(printf '0.%.0s' {1..31})bl-a.example.test"
b6="1.$(printf '0.%.0s' {1..31})bl-b.example.test"
: > /tmp/zone.log
t ipv6-clean --host ::1 250
check_asked "$a6" "$b6" ipv6
write_zone '' '"bl-a.example.test", "bl-b.example.test"' ''; t ipv6-all-failed --host ::1 451
write_zone '' '' ''
cat /tmp/zone.log >> /tmp/all.log
sed '/^  b {/d' /tmp/two-lists.inc > /tmp/one-list.inc || exit 1
select_lists /tmp/one-list.inc; fault; t one-list-configured 451
select_lists /tmp/shipped-lists.inc; fault; t no-list-configured 451
if grep -q 'fewer than two DNS block lists' /tmp/kumo.log; then echo '== defer-logged: PASS'; else echo '== defer-logged: FAIL'; failed=1; fi
select_lists /tmp/two-lists.inc; fault; t lists-reconfigured 250
cat /tmp/zone.log >> /tmp/all.log
t no-peer-address --helo nopeer.sender.example.test 451
# Rejected entries are named at start and never queried.
cat > /tmp/bad-lists.inc <<'EOF' || exit 1
lists {
  a { zone = "bl-a.example.test"; codes = ["127.0.0.2"]; ipv6 = true; }
  dot { zone = "bl-a.example.test."; codes = ["127.0.0.2"]; ipv6 = true; }
  extra { zone = "bad-key.example.test"; codes = ["127.0.0.2"]; ipv6 = true; helo = true; }
  refusal { zone = "bad-code.example.test"; codes = ["127.255.255.254"]; ipv6 = true; }
}
EOF
select_lists /tmp/bad-lists.inc; fault; : > /tmp/zone.log; t rejected-entries 451
if grep -qE 'bad-|test\.$' /tmp/zone.log; then echo '== rejected-not-queried: FAIL'; failed=1; else echo '== rejected-not-queried: PASS'; fi
# The query for list b is refused at submission: no callback and no _FAIL symbol.
cp /etc/rspamd/rspamd.local.lua /tmp/local.good || exit 1
select_lists /tmp/two-lists.inc
cat >> /etc/rspamd/rspamd.local.lua <<'EOF' || exit 1
local broken = false
rspamd_config:register_symbol { name = 'FIXTURE_NO_SUBMIT', type = 'prefilter', priority = 10, callback = function(task)
  if broken then return end
  local methods = getmetatable(task:get_resolver()).__index
  local resolve_a = methods.resolve_a
  methods.resolve_a = function(self, params, ...)
    if tostring(params.name):find('bl-b.example.test', 1, true) then return nil end
    return resolve_a(self, params, ...)
  end
  broken = true
end }
EOF
fault; : > /tmp/zone.log; t submission-failure 451
python3 -B /tmp/native_smtp.py probe 127.0.0.1 2>&1 | grep probe
if grep -q 'bl-b' /tmp/zone.log; then echo '== submission-suppressed: FAIL'; failed=1; else echo '== submission-suppressed: PASS'; fi
cp /tmp/local.good /etc/rspamd/rspamd.local.lua || exit 1
# A task cut off by its own timeout while one list hangs.
cp /etc/jfm/rspamd/options.inc /tmp/options.good || exit 1
sed -i 's/^task_timeout = .*/task_timeout = 3s;/' /etc/jfm/rspamd/options.inc || exit 1
grep -qx 'task_timeout = 3s;' /etc/jfm/rspamd/options.inc || exit 1
write_zone '' '' '"bl-b.example.test"'; fault; t late-task 451
cp /tmp/options.good /etc/jfm/rspamd/options.inc || exit 1
write_zone '' '' ''; fault; t after-faults 250
cat /tmp/zone.log >> /tmp/all.log
echo '== queried names:'; sort -u /tmp/all.log
if grep -vE '(^|\.)(example\.test|in-addr\.arpa|ip6\.arpa)$' /tmp/all.log; then echo '== external-names: FAIL'; failed=1
else echo '== external-names: PASS'; fi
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
docker logs "$CONTAINER" 2>&1 | grep -E 'jfm_dnsbl' > "$EVIDENCE/dnsbl.txt" || result=1
grep -m1 'configuration error' "$EVIDENCE/dnsbl.txt" || result=1
for name in dot extra refusal; do grep -m1 "rejected list $name:" "$EVIDENCE/dnsbl.txt" || result=1; done
grep -m3 'failed_lists' "$EVIDENCE/dnsbl.txt" || result=1
printf 'exit %s\n' "$result" | tee "$EVIDENCE/result.exit"
exit "$result"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
