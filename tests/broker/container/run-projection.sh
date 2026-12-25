#!/usr/bin/env bash
#
# tests/broker/container/run-projection.sh
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Usage: tests/broker/container/run-projection.sh IMAGE — store commands to native engine lookups.
set -euo pipefail

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)"
[[ "${JFM_RUN_LIMITED:-}" == 1 ]] || { printf 'Run through tools/run-limited.sh.\n' >&2; exit 2; }
readonly run_name="jfm-projection-proof-$$"
name=""
evidence="${2:-}"
if [[ -z "$evidence" ]]; then
    evidence=$(mktemp -d "$root/.agents/tasks/projection-proof.XXXXXXXX")
else
    mkdir -p -- "$evidence"
fi
readonly check=/opt/jfm-test/check_projection.py
readonly password=synthetic-proof-password

cleanup() {
    local result=$? owner
    trap - EXIT
    if [[ -n "$name" ]]; then
        owner=$(timeout 10 docker inspect --format '{{index .Config.Labels "org.jfm.test-run"}}' "$name") || result=1
        if [[ "$owner" == "$run_name" ]]; then
            timeout 10 docker logs "$name" > "$evidence/container.log" 2>&1 || true
            timeout 10 docker inspect "$name" > "$evidence/inspect.json" || true
            timeout 30 docker rm -f -v "$name" > "$evidence/removal.log" 2>&1 || result=1
        else
            printf 'Refusing cleanup of unconfirmed container %s\n' "$name" >&2
            result=1
        fi
    fi
    printf '%s\n' "$result" > "$evidence/result.exit"
    printf 'Projection evidence: %s\n' "$evidence"
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

as_user() { # <user> <command...>
    local -r user="$1"
    shift
    docker exec "$name" setpriv --reuid="$user" --regid="$user" --init-groups "$@"
}

manager() {
    timeout 150 docker exec "$name" setpriv --reuid=jfm-manager --regid=jfm-manager --init-groups \
        python3 -I -B "$check" "$@"
}

expect() { # <label> <expected> <actual>
    printf '%s: %s\n' "$1" "$3"
    [[ "$2" == "$3" ]] || { printf 'FAIL %s: expected %s\n' "$1" "$2" >&2; exit 1; }
}

name=$(docker create --name "$run_name" --label "org.jfm.test-run=$run_name" \
    --network none --cpus 2 --memory 4g --memory-swap 4g --pids-limit 512 \
    --security-opt no-new-privileges:true --cap-drop ALL \
    --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add FSETID \
    --cap-add KILL --cap-add NET_BIND_SERVICE --cap-add SETGID --cap-add SETUID --cap-add SYS_CHROOT \
    --sysctl net.ipv4.ip_unprivileged_port_start=1024 -v /var/lib/jfm \
    --tmpfs /var/lib/jfm/staging:size=64m,nr_inodes=4096,mode=0755,nosuid,nodev,noexec \
    -v "$root/tests/broker/container:/opt/jfm-test:ro" \
    "${1:?usage: run-projection.sh IMAGE [EVIDENCE]}")
printf '%s\n' "$name" > "$evidence/container-id.txt"
timeout 30 docker start "$name" > "$evidence/start.log"

for _ in {1..60}; do
    docker exec "$name" test -S /run/jfm/broker/broker.sock -a -S /run/jfm/auth/client 2>/dev/null && break
    sleep 1
done

# First ownership through the real broker, as the manager identity.
token="$(docker exec "$name" python3 -I -B /opt/jfm/app/broker/claim_cli.py issue)"
printf '%s' "$token" | docker exec -i "$name" setpriv --reuid=jfm-manager --regid=jfm-manager --init-groups \
    python3 -I -B -c 'import sys; sys.path.insert(0, "/opt/jfm")
from app.manager.broker import BrokerClient
reply = BrokerClient().consume_claim(sys.stdin.read().strip(), "projection-proof")
print("claim:", reply.status)'

hash="$(docker exec "$name" doveadm -c /etc/jfm/dovecot/dovecot.conf pw -s ARGON2ID -p "$password")"
supervisor() {
    timeout 60 docker exec "$name" supervisorctl -c /etc/jfm/supervisord.conf "$@"
}

ready() {
    for _ in {1..60}; do
        docker exec "$name" test -S /run/jfm/broker/broker.sock -a -S /run/jfm/auth/client 2>/dev/null && return 0
        sleep 1
    done
    return 1
}

# A change committed while no manager runs stays pending and is completed after a container restart.
started=$(date +%s%N)
supervisor stop manager
printf 'manager stopped in %s ms\n' "$(( ($(date +%s%N) - started) / 1000000 ))"
manager create "$hash"
docker restart -t 90 "$name" >/dev/null
ready
manager wait
printf 'pending jobs completed by the restarted manager\n'

for tenant in one two; do
    expect "userdb $tenant" "/var/lib/jfm/mail/$tenant/$tenant-user" \
        "$(docker exec "$name" doveadm -c /etc/jfm/dovecot/dovecot.conf user -f home "user@$tenant.test")"
    docker exec "$name" doveadm -c /etc/jfm/dovecot/dovecot.conf auth test "user@$tenant.test" "$password" >/dev/null
    printf 'passdb %s: authenticated\n' "$tenant"
done
expect "kumo recipients" "roles@one.test,roles@two.test,user@one.test,user@two.test" \
    "$(as_user kumod python3 -I -B "$check" recipients)"
readonly role_aliases="abuse@one.test>roles@one.test,abuse@two.test>roles@two.test,\
postmaster@one.test>roles@one.test,postmaster@two.test>roles@two.test"
expect "kumo role aliases" "$role_aliases" "$(as_user kumod python3 -I -B "$check" aliases)"

docker exec "$name" doveconf -c /etc/jfm/dovecot/dovecot.conf -a | grep '^shutdown_clients'
manager enabled 0
# The reload signal is asynchronous; measure until a new login is refused.
started=$(date +%s%N)
while docker exec "$name" doveadm -c /etc/jfm/dovecot/dovecot.conf auth test user@one.test "$password" >/dev/null 2>&1; do
    (( $(date +%s%N) - started < 60000000000 )) || break
    sleep 0.1
done
printf 'login refused %s ms after the job completed\n' "$(( ($(date +%s%N) - started) / 1000000 ))"
expect "kumo recipients after disable" "roles@one.test,roles@two.test,user@two.test" \
    "$(as_user kumod python3 -I -B "$check" recipients)"
expect "kumo role aliases after disable" "$role_aliases" "$(as_user kumod python3 -I -B "$check" aliases)"
if docker exec "$name" doveadm -c /etc/jfm/dovecot/dovecot.conf auth test user@one.test "$password" >/dev/null 2>&1; then
    printf 'FAIL disabled mailbox still authenticates\n' >&2
    exit 1
fi
if docker exec "$name" doveadm -c /etc/jfm/dovecot/dovecot.conf user user@one.test >/dev/null 2>&1; then
    printf 'FAIL disabled mailbox is still in the userdb\n' >&2
    exit 1
fi
docker exec "$name" doveadm -c /etc/jfm/dovecot/dovecot.conf auth test user@two.test "$password" >/dev/null
printf 'disabled mailbox gone, other tenant still authenticates\n'
since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
# Kill the broker as soon as the worker stages the next generation, so the transfer is under way.
timeout 90 docker exec "$name" python3 -I -c 'import os, signal, subprocess, time
pid = int(subprocess.check_output(["supervisorctl", "-c", "/etc/jfm/supervisord.conf", "pid", "broker"]))
staging = "/var/lib/jfm/staging/manager"
seen = set(os.listdir(staging))
print("armed", flush=True)
deadline = time.monotonic() + 60
while not set(os.listdir(staging)) - seen:
    if time.monotonic() > deadline:
        raise SystemExit("nothing was staged")
os.kill(pid, signal.SIGKILL)
print("broker killed during the transfer")' &
watcher=$!
sleep 2 # The watcher has to take its baseline before the commit.
manager enabled 1
wait "$watcher"
expect "kumo recipients after broker loss" "roles@one.test,roles@two.test,user@one.test,user@two.test" \
    "$(as_user kumod python3 -I -B "$check" recipients)"
docker logs --since "$since" "$name" 2>&1 | grep -E 'event=outbox_state state=(broker_unavailable|unconfirmed|apply_failed)' \
    || { printf 'FAIL the transfer was not interrupted\n' >&2; exit 1; }

timeout 300 docker exec "$name" python3 -I -B /opt/jfm-test/check_reload.py "$password"

# Exercise the current manager authority through the real broker before native delivery checks.
# The reload check leaves the mailbox disabled; send-only has to be observed on an enabled one.
manager enabled 1
manager reception
expect "catch-all/send-only projection" "reception-projected" \
    "$(as_user kumod python3 -I -B "$check" reception-policy)"

# Idle: CPU ticks of the manager and the database's write time over one minute.
idle() {
    docker exec "$name" sh -c 'pid=$(supervisorctl -c /etc/jfm/supervisord.conf pid manager)
        awk -v hz="$(getconf CLK_TCK)" "{print (\$14+\$15)/hz}" "/proc/$pid/stat"
        stat -c %y /var/lib/jfm/manager/management.sqlite*'
}
before="$(idle)"
sleep 60
printf 'idle before:\n%s\nidle after 60 s:\n%s\n' "$before" "$(idle)"
started=$(date +%s%N)
supervisor stop manager
printf 'manager stopped in %s ms\n' "$(( ($(date +%s%N) - started) / 1000000 ))"
printf 'PASS\n'
