#!/usr/bin/env bash
#
# tests/tls_core/run-native-tls.sh
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Purpose: Verify native outbound TLS in one disposable network-none product container.
set -u -o pipefail

DEPENDENCIES=(docker mktemp mkdir dirname sleep cat tail rm sha256sum git)
CONTAINER=""
EVIDENCE=""
TEMPORARY=""
ROOT=""

usage() {
    cat <<'EOF'
Usage: bash tests/tls_core/run-native-tls.sh IMAGE [NEW_EVIDENCE_DIRECTORY]
Checks native certificate verification, required/opportunistic TLS and queued recovery.
Uses one network-none container, no published ports, CPU 2, RAM 4 GiB, PIDs 512.
Local runs require tools/run-limited.sh. No DANE or MTA-STS qualification is claimed.
An explicit evidence directory must be absolute and not yet exist; it is retained.
Without one, temporary evidence is removed after reporting the result.
Dependencies: docker, mktemp, mkdir, dirname, sleep, cat, tail, rm, sha256sum, git.
Example: tools/run-limited.sh bash tests/tls_core/run-native-tls.sh jfm-mail:tested
EOF
    exit 1
}

main() {
    (( $# >= 1 && $# <= 2 )) || usage
    [[ "$1" != -* ]] || usage
    [[ "${JFM_RUN_LIMITED:-}" == 1 ]] || {
        printf 'Error: Run this native gate through tools/run-limited.sh.\n' >&2
        exit 1
    }
    exit_on_missing_tools "${DEPENDENCIES[@]}"
    ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd) || exit 1
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    if (( $# == 2 )); then
        [[ "$2" == /* ]] || usage
        mkdir -m 0700 -- "$2" || exit 1
        EVIDENCE="$2"
    else
        TEMPORARY=$(mktemp -d "${TMPDIR:-/tmp}/jfm-native-tls.XXXXXX") || exit 1
        EVIDENCE="$TEMPORARY"
    fi
    local image
    image=$(docker image inspect "$1" --format '{{.Id}}') || exit 1
    printf '%s\n' "$image" > "$EVIDENCE/image-id.txt" || exit 1
    git -C "$ROOT" rev-parse HEAD > "$EVIDENCE/source-sha.txt" || exit 1
    sha256sum "$ROOT/tests/tls_core/"*.py "$ROOT/tests/tls_core/"*.lua \
        "$ROOT/tests/tls_core/run-native-tls.sh" > "$EVIDENCE/fixture-hashes.txt" || exit 1
    start_container "$image"
    configure_fixture > "$EVIDENCE/configure.log" 2>&1 || exit 1
    docker exec "$CONTAINER" python3 -I -B /run/jfm-tls/native_tls.py exercise \
        > "$EVIDENCE/native.log" 2>&1 || exit 1
    docker cp "$CONTAINER:/run/jfm-tls/summary.json" "$EVIDENCE/summary.json" || exit 1
    cat "$EVIDENCE/native.log" || exit 1
}

start_container() {
    local name="jfm-tls-${EVIDENCE##*/}-$$"
    docker create --name "$name" --network none --cpus 2 --memory 4g --pids-limit 512 \
        --security-opt no-new-privileges:true --cap-drop ALL \
        --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add FSETID \
        --cap-add KILL --cap-add NET_BIND_SERVICE --cap-add SETGID --cap-add SETUID --cap-add SYS_CHROOT \
        --sysctl net.ipv4.ip_unprivileged_port_start=1024 \
        --tmpfs /var/lib/jfm/staging:size=64m,nr_inodes=4096,mode=0755,nosuid,nodev,noexec \
        "$1" > "$EVIDENCE/container-id.txt" || exit 1
    CONTAINER=$(cat "$EVIDENCE/container-id.txt") || exit 1
    docker start "$CONTAINER" > "$EVIDENCE/start.log" || exit 1
}

configure_fixture() {
    local attempt
    for attempt in {1..30}; do
        if docker exec "$CONTAINER" test -S /run/jfm/supervisor.sock; then break; fi
        printf 'Supervisor readiness probe %s\n' "$attempt"
        sleep 1 # Wait for the real Supervisor control socket, bounded to 30 attempts.
    done
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf stop kumod || return 1
    docker exec "$CONTAINER" install -d -m 0755 /run/jfm-tls || return 1
    docker cp "$ROOT/tests/tls_core/native_tls.py" "$CONTAINER:/run/jfm-tls/native_tls.py" || return 1
    docker cp "$ROOT/tests/tls_core/kumo-fixture.lua" "$CONTAINER:/run/jfm-tls/kumo-fixture.lua" || return 1
    docker exec "$CONTAINER" chmod 0644 /run/jfm-tls/native_tls.py /run/jfm-tls/kumo-fixture.lua || return 1
    create_certificates || return 1
    docker exec "$CONTAINER" python3 -I -B /run/jfm-tls/native_tls.py prepare || return 1
}

create_certificates() {
    docker exec -i "$CONTAINER" bash -s <<'BASH'
set -u -o pipefail
umask 077
mkdir -m 0700 /run/jfm-tls/certs || exit 1
cd /run/jfm-tls/certs || exit 1
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=JFM isolated TLS fixture CA' \
    -addext 'basicConstraints=critical,CA:TRUE' -keyout ca.key -out ca.crt || exit 1
for name in valid wrong-name; do
    host='*.tls.example.test'
    [[ "$name" == valid ]] || host=other.example.test
    openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$host" \
        -keyout "$name.key" -out "$name.csr" || exit 1
    printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$host" > "$name.ext" || exit 1
    openssl x509 -req -days 2 -in "$name.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
        -extfile "$name.ext" -out "$name.crt" || exit 1
done
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=*.tls.example.test' \
    -addext 'subjectAltName=DNS:*.tls.example.test' -keyout self-signed.key -out self-signed.crt || exit 1
install -m 0644 ca.crt /usr/local/share/ca-certificates/jfm-tls-fixture.crt || exit 1
update-ca-certificates || exit 1
BASH
}

cleanup() {
    local result=$?
    if [[ -n "$CONTAINER" ]]; then
        docker logs "$CONTAINER" > "$EVIDENCE/container.log" 2>&1
        docker inspect "$CONTAINER" > "$EVIDENCE/container.json" 2>&1
        docker cp "$CONTAINER:/var/log/kumomta" "$EVIDENCE/kumo-logs" > "$EVIDENCE/log-export.log" 2>&1
        docker stop --time 90 "$CONTAINER" > "$EVIDENCE/stop.log" 2>&1 || result=1
        docker rm --volumes "$CONTAINER" > "$EVIDENCE/remove.log" 2>&1 || result=1
    fi
    if [[ -n "$EVIDENCE" ]]; then
        printf '%s\n' "$result" > "$EVIDENCE/result.exit"
        if (( result != 0 )); then
            tail -n 80 "$EVIDENCE/configure.log" "$EVIDENCE/native.log" "$EVIDENCE/container.log" >&2
        fi
    fi
    if [[ -n "$TEMPORARY" ]]; then
        rm -rf -- "$TEMPORARY" || result=1
    elif [[ -n "$EVIDENCE" ]]; then
        printf 'Evidence: %s\n' "$EVIDENCE"
    fi
    trap - EXIT
    exit "$result"
}

exit_on_missing_tools() {
    local tool
    for tool in "$@"; do
        command -v "$tool" >/dev/null || {
            printf "Error: Required tool '%s' is unavailable.\n" "$tool" >&2
            exit 1
        }
    done
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; exit 0; fi
