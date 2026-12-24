#!/usr/bin/env bash
#
# tests/mail_core/run-public-listener.sh
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Purpose: Check the public SMTP listener natively; load comes from a second container in the same
# network-none namespace, so that it does not count against the measured limit.
# Usage: tools/run-limited.sh bash tests/mail_core/run-public-listener.sh IMAGE

main() {
    if (( $# != 1 )); then
        printf 'Usage: %s IMAGE\n' "$0" >&2
        return 1
    fi
    command -v docker > /dev/null || { printf 'docker is required\n' >&2; return 1; }
    local root
    root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)" || return 1
    local -a limits=(--cpus 2 --memory 4g --pids-limit 512) files=(
        -v "$root/docker/rootfs/etc/jfm/kumo:/etc/jfm/kumo:ro"
        -v "$root/tests/mail_core/public_listener_native.py:/tmp/public_listener_native.py:ro"
    )
    local script=/tmp/public_listener_native.py server="jfm-public-listener-$$" result=0
    # NET_ADMIN only adds a documentation address to loopback, as a second source.
    docker run --rm --network none --name "$server" "${limits[@]}" --cap-add NET_ADMIN "${files[@]}" \
        --entrypoint python3 "$1" -I -u "$script" || result=1
    docker run -d --network none --name "$server-load" "${limits[@]}" --cap-add NET_ADMIN "${files[@]}" \
        --entrypoint python3 "$1" -I -u "$script" serve > /dev/null || return 1
    docker run --rm --network "container:$server-load" --name "$server-generator" "${limits[@]}" "${files[@]}" \
        --entrypoint python3 "$1" -I -u "$script" load || result=1
    docker exec "$server-load" python3 -I "$script" settled || { printf 'FAIL release-after-load\n'; result=1; }
    docker rm -f "$server-load" > /dev/null || result=1
    return "$result"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
