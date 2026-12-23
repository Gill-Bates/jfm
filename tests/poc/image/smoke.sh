#!/usr/bin/env bash
#
# tests/poc/image/smoke.sh
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Purpose: Start a built image in one isolated container and check the supervised start and boundaries.
set -u -o pipefail

DEPENDENCIES=(docker cat sleep date mkdir mktemp rm timeout grep)
EVIDENCE=""
TEMPORARY=""
CONTAINER=""

usage() {
    cat <<'EOF'
Usage: bash tests/poc/image/smoke.sh IMAGE [EVIDENCE_DIR]
Runs IMAGE with no network, the Compose capability set and limits (CPU 2, memory 4g, PIDs 512)
and a 64 MiB staging tmpfs, then removes the container. Logs go to EVIDENCE_DIR, or to a
temporary directory that is removed afterwards. Local runs use tools/run-limited.sh.
EOF
    exit 1
}

cleanup() {
    local result=$?
    if [[ -n "$CONTAINER" ]]; then
        docker logs "$CONTAINER" > "$EVIDENCE/container.log" 2>&1
        docker stop --time 90 "$CONTAINER" > "$EVIDENCE/stop.log" 2>&1 || result=1
        docker rm --volumes "$CONTAINER" > "$EVIDENCE/remove.log" 2>&1 || result=1
    fi
    if (( result != 0 )); then
        cat "$EVIDENCE"/*.log "$EVIDENCE"/*.txt >&2
    fi
    if [[ -n "$TEMPORARY" ]]; then
        rm -rf -- "$TEMPORARY"
    fi
    trap - EXIT
    exit "$result"
}

start_container() {
    CONTAINER="jfm-runtime-smoke-$(date +%s)-$$"
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    docker run -d --name "$CONTAINER" --network none --cpus 2 --memory 4g --pids-limit 512 \
        --security-opt no-new-privileges:true --cap-drop ALL \
        --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add FSETID \
        --cap-add KILL --cap-add NET_BIND_SERVICE --cap-add SETGID --cap-add SETUID --cap-add SYS_CHROOT \
        --sysctl net.ipv4.ip_unprivileged_port_start=1024 -v /var/lib/jfm \
        --tmpfs /var/lib/jfm/staging:size=64m,nr_inodes=4096,mode=0755,nosuid,nodev,noexec \
        "$1" > "$EVIDENCE/container-id.txt" || exit 1
}

# Without the limited staging mount the container must not come up.
check_refusal_without_staging_limit() {
    if timeout 60 docker run --rm --name "jfm-runtime-refusal-$$" --network none --cpus 1 --memory 512m \
        --pids-limit 128 "$1" > "$EVIDENCE/refusal.txt" 2>&1; then
        return 1
    fi
    grep -q 'must be a tmpfs' "$EVIDENCE/refusal.txt"
}

wait_manager() {
    local attempt
    for attempt in {1..30}; do
        printf '%s\n' "$attempt" > "$EVIDENCE/probe-attempt.txt"
        if docker exec "$CONTAINER" python3 -I -c \
            'import http.client; c=http.client.HTTPConnection("127.0.0.1",8080,timeout=1); c.request("GET","/health/live"); r=c.getresponse(); print(r.read().decode()); raise SystemExit(r.status != 200)' \
            > "$EVIDENCE/manager-health.json" 2> "$EVIDENCE/manager-probe-error.txt"; then
            return 0
        fi
        [[ "$(docker inspect "$CONTAINER" --format '{{.State.Running}}')" == true ]] || return 1
        sleep 1 # Poll real supervised startup, bounded by 30 attempts.
    done
    return 1
}

wait_health() {
    local attempt
    for attempt in {1..30}; do
        if docker exec "$CONTAINER" /usr/local/sbin/jfm-health > "$EVIDENCE/health.txt" 2>&1; then
            return 0
        fi
        docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf status \
            > "$EVIDENCE/supervisor.txt" 2>&1
        grep -q 'FATAL' "$EVIDENCE/supervisor.txt" && return 1
        sleep 1 # Wait for supervisor's configured startsecs, not elapsed-time success.
    done
    return 1
}

inspect_runtime() {
    local result=0
    local supervisor_result=0
    docker top "$CONTAINER" -eo pid,uid,gid,args > "$EVIDENCE/processes.txt" || return 1
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf status \
        > "$EVIDENCE/supervisor.txt" 2>&1 || supervisor_result=$?
    [[ "$supervisor_result" == 0 || "$supervisor_result" == 3 ]] || result=1
    docker exec "$CONTAINER" /usr/local/sbin/jfm-health > "$EVIDENCE/health.txt" 2>&1 || result=1
    if ! docker exec -i "$CONTAINER" python3 -I - > "$EVIDENCE/runtime-checks.txt" 2>&1 <<'PY'
import http.client
import json
from pathlib import Path
import pwd
import stat

connection = http.client.HTTPConnection("127.0.0.1", 8080, timeout=2)
connection.request("GET", "/health/live")
reply = connection.getresponse()
assert reply.status == 200
assert json.loads(reply.read()) == {"manager": "alive", "mail": "unknown", "production_ready": False}
connection.close()
processes = []
for directory in Path("/proc").iterdir():
    if directory.name.isdigit():
        try:
            command = (directory / "cmdline").read_bytes().replace(b"\0", b" ").decode()
            if "/opt/jfm/app/manager/main.py" in command:
                status = (directory / "status").read_text()
                assert "Uid:\t10001\t10001\t10001\t10001" in status
                assert "CapEff:\t0000000000000000" in status
                assert "NoNewPrivs:\t1" in status
                processes.append(directory.name)
            assert "freshclam" not in command and "/clamd " not in command
        except FileNotFoundError:
            continue
assert len(processes) == 1, processes
for path, uid, mode in (("/var/lib/jfm/broker", 0, 0o700),
                        ("/var/lib/jfm/manager", 10001, 0o700),
                        ("/var/lib/jfm/manager/management.sqlite", 10001, 0o600),
                        ("/var/lib/jfm/staging/manager", 10001, 0o700),
                        ("/var/lib/jfm/staging/cert", 10002, 0o700)):
    info = Path(path).stat()
    assert info.st_uid == uid and stat.S_IMODE(info.st_mode) == mode, path
assert stat.S_ISSOCK(Path("/run/jfm/broker/broker.sock").stat().st_mode)
assert pwd.getpwnam("jfm-manager").pw_uid == 10001
print("Manager endpoint, process identity, capabilities, staging and broker socket verified")
PY
    then
        result=1
    fi
    return "$result"
}

check_manager_boundary() {
    if ! docker exec -i --user jfm-manager "$CONTAINER" python3 -I - \
        > "$EVIDENCE/manager-boundary.txt" 2>&1 <<'PY'
import json
from pathlib import Path
import socket
import struct

request = json.dumps({"protocol": 1, "request_id": "smoke-observe",
                      "operation": "generation.observe", "deadline_ms": 1000,
                      "params": {"engine": "dovecot"}}).encode()
with socket.socket(socket.AF_UNIX) as client:
    client.settimeout(3)
    client.connect("/run/jfm/broker/broker.sock")
    client.sendall(struct.pack("!I", len(request)) + request)
    header = bytearray()
    while len(header) < 4:
        chunk = client.recv(4 - len(header))
        assert chunk
        header.extend(chunk)
    length = struct.unpack("!I", header)[0]
    assert length <= 65536
    body = bytearray()
    while len(body) < length:
        chunk = client.recv(length - len(body))
        assert chunk
        body.extend(chunk)
    reply = json.loads(body)
    assert reply["status"] == "succeeded", reply
    print("Broker peer-UID observation succeeded")
for path in ("/run/jfm/supervisor.sock", "/run/jfm/valkey/valkey.sock"):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(1)
        try:
            client.connect(path)
        except PermissionError:
            print("Denied direct socket:", path)
        else:
            raise AssertionError(path)
try:
    Path("/var/lib/jfm/broker/manager-write-probe").write_text("must be denied")
except PermissionError:
    print("Denied privileged state write")
else:
    raise AssertionError("Manager could write broker state")
PY
    then
        return 1
    fi
}

check_manager_independence() {
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf stop manager \
        > "$EVIDENCE/manager-stop.txt" 2>&1 || return 1
    if docker exec "$CONTAINER" /usr/local/sbin/jfm-health > "$EVIDENCE/manager-down-health.txt" 2>&1; then
        printf 'Health falsely passed with manager stopped\n' >&2
        return 1
    fi
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf status \
        > "$EVIDENCE/manager-down-supervisor.txt" 2>&1
    local program
    for program in broker valkey rspamd dovecot kumod; do
        grep -qE "^${program} +RUNNING " "$EVIDENCE/manager-down-supervisor.txt" || return 1
    done
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf start manager \
        > "$EVIDENCE/manager-restart.txt" 2>&1 || return 1
    wait_manager && wait_health
}

# The manager fills its staging area by bytes and by inodes; broker and engines must not notice.
check_full_staging() {
    docker exec --user jfm-manager "$CONTAINER" sh -c \
        'd=/var/lib/jfm/staging/manager; ! dd if=/dev/zero of="$d/fill" bs=1M 2>/dev/null &&
         i=0; while true 2>/dev/null > "$d/n$i"; do i=$((i + 1)); done; ! test -e "$d/n$i"' \
        > "$EVIDENCE/staging-full.txt" 2>&1 || return 1
    wait_health && check_manager_boundary || return 1
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf restart broker \
        > "$EVIDENCE/broker-restart.txt" 2>&1 || return 1
    wait_health && check_manager_boundary || return 1
    docker exec --user jfm-manager "$CONTAINER" sh -c 'rm -f /var/lib/jfm/staging/manager/*'
}

main() {
    (( $# == 1 || $# == 2 )) || usage
    [[ "$1" != -* ]] || usage
    local dependency
    for dependency in "${DEPENDENCIES[@]}"; do
        command -v "$dependency" >/dev/null || exit 1
    done
    if (( $# == 2 )); then
        EVIDENCE=$2
        mkdir -p "$EVIDENCE" || exit 1
    else
        TEMPORARY=$(mktemp -d) || exit 1
        EVIDENCE=$TEMPORARY
    fi
    check_refusal_without_staging_limit "$1" || { cat "$EVIDENCE/refusal.txt" >&2; exit 1; }
    start_container "$1"
    wait_manager && wait_health || exit 1
    inspect_runtime || exit 1
    check_manager_boundary || exit 1
    check_manager_independence || exit 1
    check_full_staging || exit 1
    printf 'Start smoke test passed: %s\n' "$1"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
    exit 0
fi
