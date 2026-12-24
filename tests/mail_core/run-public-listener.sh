#!/usr/bin/env bash
#
# tests/mail_core/run-public-listener.sh
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Purpose: Check the public SMTP listener natively; load comes from a second container in the same
# network-none namespace, so that it does not count against the measured limit.
# Usage: tools/run-limited.sh bash tests/mail_core/run-public-listener.sh IMAGE

# Uses main's limits, files, script and server.
load_run() {
    local image=$1 memory=$2 mode=$3 setup=${4:-} result=0
    docker run -d --network none --name "$server-load" "${limits[@]}" --memory "$memory" --cap-add NET_ADMIN \
        "${files[@]}" --entrypoint python3 "$image" -I -u "$script" serve > /dev/null || return 1
    if [[ -n "$setup" ]]; then
        sleep 5
        docker exec "$server-load" python3 -I "$script" "$setup" || result=1
    fi
    docker run --rm --network "container:$server-load" --name "$server-generator" "${limits[@]}" --memory 4g \
        "${files[@]}" --entrypoint python3 "$image" -I -u "$script" "$mode" || result=1
    docker exec "$server-load" python3 -I "$script" settled || { printf 'FAIL release-after-load\n'; result=1; }
    if [[ "$mode" == load ]]; then
        docker exec "$server-load" python3 -I "$script" verify || result=1
    fi
    if [[ "$mode" == load-largest ]]; then
        docker exec "$server-load" python3 -I "$script" alias-delivered || result=1
    fi
    docker rm -f "$server-load" > /dev/null || result=1
    return "$result"
}

main() {
    if (( $# < 1 || $# > 2 )) || [[ "${2:-}" != "" && "${2:-}" != --load-only ]]; then
        printf 'Usage: %s IMAGE [--load-only]\n' "$0" >&2
        return 1
    fi
    command -v docker > /dev/null || { printf 'docker is required\n' >&2; return 1; }
    local root
    root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)" || return 1
    local -a limits=(--cpus 2 --pids-limit 512) files=(
        -v "$root/docker/rootfs/etc/jfm/kumo:/etc/jfm/kumo:ro"
        -v "$root/tests/mail_core/public_listener_native.py:/tmp/public_listener_native.py:ro"
        -v "$root/docker/rootfs/usr/local/sbin/jfm-start:/tmp/jfm-start:ro"
    )
    local script=/tmp/public_listener_native.py server="jfm-public-listener-$$" result=0
    if [[ "${2:-}" == --load-only ]]; then
        load_run "$1" 4g load
        return
    fi
    # NET_ADMIN only adds a documentation address to loopback, as a second source.
    docker run --rm --network none --name "$server" "${limits[@]}" --memory 8g --cap-add NET_ADMIN "${files[@]}" \
        --entrypoint python3 "$1" -I -u "$script" || result=1
    # 4 GiB is the smallest supported limit; the second run covers a size above the default on 8 GiB.
    load_run "$1" 4g load || result=1
    load_run "$1" 8g load-largest largest || result=1
    return "$result"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
