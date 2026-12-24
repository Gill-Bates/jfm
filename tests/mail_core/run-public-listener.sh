#!/usr/bin/env bash
#
# tests/mail_core/run-public-listener.sh
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Purpose: Check the public SMTP listener module natively in one network-none container.
# Usage: tools/run-limited.sh bash tests/mail_core/run-public-listener.sh IMAGE

main() {
    if (( $# != 1 )); then
        printf 'Usage: %s IMAGE\n' "$0" >&2
        return 1
    fi
    command -v docker > /dev/null || { printf 'docker is required\n' >&2; return 1; }
    local root
    root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)" || return 1
    # NET_ADMIN only adds a documentation address to loopback, as a second source.
    docker run --rm --network none --name "jfm-public-listener-$$" --cpus 2 --memory 4g --pids-limit 512 \
        --cap-add NET_ADMIN -v "$root/docker/rootfs/etc/jfm/kumo:/etc/jfm/kumo:ro" \
        -v "$root/tests/mail_core/public_listener_native.py:/tmp/public_listener_native.py:ro" \
        --entrypoint python3 "$1" -I -u /tmp/public_listener_native.py
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
