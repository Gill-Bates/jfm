#!/usr/bin/env bash
#
# tests/broker/container/run-clamav-lifecycle.sh
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Purpose: Check native ClamAV adoption and broker restart in an owned offline foreground fixture.
set -u -o pipefail

DEPENDENCIES=(docker mktemp mkdir dirname cat cp)
EVIDENCE=""
ROOT=""

usage() {
    cat <<'EOF'
Usage: JFM_SOURCE_SETTLED=1 tools/run-limited.sh bash tests/broker/container/run-clamav-lifecycle.sh IMAGE
Snapshots settled application source over an existing image; no build, pull or published ports.
Uses network none, CPU 2/RAM 4GiB/PIDs 512 and read-only jfm-test-clamav-db with volume-nocopy.
Native freshclam runs offline: successful downloads are not proven. No live state is mounted.
Evidence and snapshots stay in a private temporary directory; disposal needs separate authorization.
Dependencies: docker, mktemp, mkdir, dirname, cat and cp.
EOF
    exit 1
}

main() {
    (( $# == 1 )) || usage
    [[ "$1" != -* && "${JFM_RUN_LIMITED:-}" == 1 && "${JFM_SOURCE_SETTLED:-}" == 1 ]] || usage
    local tool image
    for tool in "${DEPENDENCIES[@]}"; do command -v "$tool" >/dev/null || exit 1; done
    ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd) || exit 1
    trap record_result EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    EVIDENCE=$(mktemp -d "${TMPDIR:-/tmp}/jfm-clamav-lifecycle.XXXXXX") || exit 1
    printf 'Evidence: %s\n' "$EVIDENCE"
    image=$(docker image inspect "$1" --format '{{.Id}}') || exit 1
    docker image inspect "$image" > "$EVIDENCE/image.json" || exit 1
    docker volume inspect jfm-test-clamav-db > "$EVIDENCE/seed-volume.json" || exit 1
    printf '%s\n' "$image" > "$EVIDENCE/image-id.txt"
    prepare_snapshot || exit 1
    run_container "$image" || exit 1
    cat "$EVIDENCE/results/observations.jsonl" || exit 1
}

run_container() {
    docker run --rm --pull never --cidfile "$EVIDENCE/container-id.txt" \
        --name "jfm-clamav-${EVIDENCE##*.}" --network none --cpus 2 --memory 4g --pids-limit 512 \
        --security-opt no-new-privileges:true --cap-drop ALL \
        --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add FSETID --cap-add KILL \
        --cap-add NET_BIND_SERVICE --cap-add SETGID --cap-add SETUID --cap-add SYS_CHROOT \
        --tmpfs /var/lib/jfm:size=1g,nr_inodes=16384,mode=0755,nosuid,nodev,noexec \
        --tmpfs /var/lib/jfm/staging:size=64m,nr_inodes=4096,mode=0755,nosuid,nodev,noexec \
        --mount "type=bind,src=$EVIDENCE/app,dst=/opt/jfm/app,readonly" \
        --mount "type=bind,src=$EVIDENCE/fixture,dst=/tmp/jfm-lifecycle,readonly" \
        --mount "type=bind,src=$EVIDENCE/results,dst=/run/jfm-fixture-evidence" \
        --mount type=volume,src=jfm-test-clamav-db,dst=/mnt/jfm-signature-seed,readonly,volume-nocopy \
        --entrypoint /usr/local/bin/python3 "$1" -I -u -B /tmp/jfm-lifecycle/clamav_lifecycle.py \
        > "$EVIDENCE/container.log" 2>&1
}

prepare_snapshot() {
    local temporary="$EVIDENCE/fixture"
    mkdir "$temporary" "$EVIDENCE/results" || return 1
    cp -R "$ROOT/app" "$EVIDENCE/app" || return 1
    cp "$ROOT/tests/broker/container/"{check_image.py,clamav_lifecycle.py} "$temporary/" || return 1
}

record_result() {
    local result=$? container
    [[ -n "$EVIDENCE" ]] || return "$result"
    if [[ -s "$EVIDENCE/container-id.txt" ]]; then
        container=$(cat "$EVIDENCE/container-id.txt") || return 1
        if docker container inspect "$container" > "$EVIDENCE/remaining-container.json" \
            2> "$EVIDENCE/container-inspect.log"; then
            printf 'Pending lifecycle cleanup for owned container %s; no stop/remove command issued.\n' \
                "$container" > "$EVIDENCE/pending-cleanup.txt"
            result=1
        elif docker info --format '{{json .ServerVersion}}' > "$EVIDENCE/daemon.json" 2>&1; then
            printf 'Owned container %s no longer exists after foreground --rm.\n' "$container" \
                > "$EVIDENCE/cleanup.txt"
        else
            printf 'Container cleanup unverified; daemon unavailable; owned ID %s.\n' "$container" \
                > "$EVIDENCE/pending-cleanup.txt"
            result=1
        fi
    fi
    printf 'Temporary evidence retained at %s; disposal requires separate authorization.\n' "$EVIDENCE" \
        >> "$EVIDENCE/pending-cleanup.txt"
    printf '%s\n' "$result" > "$EVIDENCE/result.exit"
    if (( result != 0 )) && [[ -f "$EVIDENCE/container.log" ]]; then cat "$EVIDENCE/container.log" >&2; fi
    trap - EXIT
    exit "$result"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; exit 0; fi
