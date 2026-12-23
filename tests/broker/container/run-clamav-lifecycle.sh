#!/usr/bin/env bash
#
# tests/broker/container/run-clamav-lifecycle.sh
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Purpose: Check real broker/Supervisor/native clamd and persisted intent in one offline container.
set -u -o pipefail

DEPENDENCIES=(docker mktemp mkdir dirname cat cp sed)
CONTAINER=""
EVIDENCE=""
ROOT=""

usage() {
    cat <<'EOF'
Usage: tools/run-limited.sh bash tests/broker/container/run-clamav-lifecycle.sh IMAGE
Uses current broker source over a built image, network none, no ports, CPU 2/RAM 4GiB/PIDs 512.
Native clamd uses a synthetic signature; freshclam is an offline idle stand-in, not updater proof.
Evidence is retained under .agents/tasks/broker-review-corrections. No live data or published image.
Dependencies: docker, mktemp, mkdir, dirname, cat, cp and sed.
EOF
    exit 1
}

main() {
    (( $# == 1 )) || usage
    [[ "$1" != -* && "${JFM_RUN_LIMITED:-}" == 1 ]] || usage
    local tool image
    for tool in "${DEPENDENCIES[@]}"; do command -v "$tool" >/dev/null || exit 1; done
    ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd) || exit 1
    mkdir -p "$ROOT/.agents/tasks/broker-review-corrections" || exit 1
    EVIDENCE=$(mktemp -d "$ROOT/.agents/tasks/broker-review-corrections/lifecycle.XXXXXX") || exit 1
    printf 'Evidence: %s\n' "$EVIDENCE"
    image=$(docker image inspect "$1" --format '{{.Id}}') || exit 1
    printf '%s\n' "$image" > "$EVIDENCE/image-id.txt"
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    create_container "$image"
    prepare_container || exit 1
    docker start "$CONTAINER" > "$EVIDENCE/start.txt" || exit 1
    docker exec "$CONTAINER" python3 -B /tmp/jfm-lifecycle/clamav_lifecycle.py enable \
        > "$EVIDENCE/enable.log" 2>&1 || exit 1
    docker restart --timeout 90 "$CONTAINER" > "$EVIDENCE/restart.log" 2>&1 || exit 1
    docker exec "$CONTAINER" python3 -B /tmp/jfm-lifecycle/clamav_lifecycle.py restore \
        > "$EVIDENCE/restore.log" 2>&1 || exit 1
    cat "$EVIDENCE/enable.log" "$EVIDENCE/restore.log" || exit 1
}

create_container() {
    docker create --name "jfm-clamav-${EVIDENCE##*.}" --network none --cpus 2 --memory 4g --pids-limit 512 \
        --security-opt no-new-privileges:true --cap-drop ALL \
        --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add FSETID --cap-add KILL \
        --cap-add NET_BIND_SERVICE --cap-add SETGID --cap-add SETUID --cap-add SYS_CHROOT \
        --tmpfs /var/lib/jfm/staging:size=64m,nr_inodes=4096,mode=0755,nosuid,nodev,noexec \
        "$1" > "$EVIDENCE/container-id.txt" || exit 1
    CONTAINER=$(cat "$EVIDENCE/container-id.txt") || exit 1
}

prepare_container() {
    local temporary="$EVIDENCE/fixture"
    mkdir "$temporary" || return 1
    cp "$ROOT/tests/broker/container/"{check_image.py,clamav_lifecycle.py} "$temporary/" || return 1
    printf 'import time\nwhile True: time.sleep(1)\n' > "$temporary/offline_updater.py" || return 1
    sed 's@^command=/usr/local/bin/freshclam.*@command=/usr/local/bin/python3 -I -B /tmp/jfm-lifecycle/offline_updater.py@' \
        "$ROOT/docker/rootfs/etc/jfm/supervisor/clamav.conf" > "$temporary/clamav.conf" || return 1
    docker cp "$temporary/." "$CONTAINER:/tmp/jfm-lifecycle" || return 1
    docker cp "$temporary/clamav.conf" "$CONTAINER:/etc/jfm/supervisor/clamav.conf" || return 1
    docker cp "$ROOT/app/." "$CONTAINER:/opt/jfm/app" || return 1
    # Docker preserves public source modes; no manager-owned data is copied into root-side paths.
}

cleanup() {
    local result=$?
    if [[ -n "$CONTAINER" ]]; then
        docker logs "$CONTAINER" > "$EVIDENCE/container.log" 2>&1
        docker inspect "$CONTAINER" > "$EVIDENCE/container.json" 2>&1
        docker stop --timeout 90 "$CONTAINER" > "$EVIDENCE/stop.txt" 2>&1 || result=1
        docker rm --volumes "$CONTAINER" > "$EVIDENCE/remove.txt" 2>&1 || result=1
    fi
    printf '%s\n' "$result" > "$EVIDENCE/result.exit"
    if (( result != 0 )); then cat "$EVIDENCE/enable.log" "$EVIDENCE/restore.log" >&2; fi
    trap - EXIT
    exit "$result"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; exit 0; fi