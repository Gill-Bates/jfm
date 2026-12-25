#!/usr/bin/env bash
#
# tests/mail_core/run-submission.sh
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Purpose: Check authenticated submission natively, one group per throwaway container, one log per group.
# Usage: tools/run-limited.sh bash tests/mail_core/run-submission.sh IMAGE [GROUP...]
# GROUP ipv6net runs a server and a client on their own IPv6 Docker network.

readonly FORWARDING=/proc/sys/net/ipv6/conf/all/forwarding
# Only what Docker reports as created is removed, by its ID: a name may belong to somebody else.
IDS=()
NETWORK=""

cleanup() {
    local id
    for id in "${IDS[@]}"; do
        docker rm -f -v "$id" > /dev/null 2>&1
    done
    [[ -z "$NETWORK" ]] || docker network rm "$NETWORK" > /dev/null 2>&1
    IDS=()
    NETWORK=""
}

run_options() { # <root> <image>; fills OPTIONS
    OPTIONS=(--cpus 2 --memory 4g --pids-limit 512
        -v "$1/docker/rootfs/etc/jfm/kumo:/etc/jfm/kumo:ro"
        -v "$1/docker/rootfs/etc/jfm/dovecot/dovecot.conf:/etc/jfm/dovecot/dovecot.conf:ro"
        -v "$1/docker/rootfs/usr/local/sbin/jfm-start:/usr/local/sbin/jfm-start:ro"
        -v "$1/app/auth_bridge:/opt/jfm/app/auth_bridge:ro"
        -v "$1/tests/mail_core/public_listener_native.py:/tmp/public_listener_native.py:ro"
        -v "$1/tests/mail_core/submission_native.py:/tmp/submission_native.py:ro"
        --entrypoint python3)
}

addresses_of() { # <container>
    docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{.GlobalIPv6Address}}{{end}}' "$1"
}

ipv6_network_run() { # <image>
    local image=$1 before after server="jfm-submission-$$-server" client="jfm-submission-$$-client" result=0 _
    local -a server_addresses client_addresses
    before=$(< "$FORWARDING") || return 1
    [[ "$before" == 1 ]] || {
        printf 'FAIL IPv6 bridge requires pre-enabled host forwarding; refusing Docker network creation that could change %s\n' "$FORWARDING"
        return 1
    }
    local network="jfm-submission-$$-net" id
    NETWORK=$(docker network create --ipv6 --subnet "fd00:a5:$(( $$ % 9999 ))::/64" "$network") || return 1
    # The server waits for its addresses as arguments, so the client is created first and started later.
    id=$(docker create --network "$network" --name "$client" "${OPTIONS[@]}" "$image" -I -c 'import time; time.sleep(170)' \
) || return 1
    IDS+=("$id")
    docker start "$id" >/dev/null || return 1
    id=$(docker create --network "$network" --name "$server" --cap-add NET_ADMIN "${OPTIONS[@]}" "$image" -I -c \
        'import os, socket, subprocess, time
time.sleep(1)
found = subprocess.run(["hostname", "-I"], capture_output=True, text=True, check=True).stdout.split()
os.execv("/usr/local/bin/python3", ["python3", "-I", "-u", "/tmp/submission_native.py", "serve", *found])') || return 1
    IDS+=("$id")
    docker start "$id" >/dev/null || return 1
    for _ in $(seq 60); do
        docker exec "$server" test -e /run/jfm-submission/ready 2> /dev/null && break
        sleep 1
    done
    read -r -a server_addresses <<< "$(addresses_of "$server")"
    read -r -a client_addresses <<< "$(addresses_of "$client")"
    docker exec "$client" mkdir -p /run/jfm-submission || result=1
    docker exec "$server" cat /run/jfm-submission/cert.pem \
        | docker exec -i "$client" sh -c 'cat > /run/jfm-submission/cert.pem' || result=1
    docker exec "$client" python3 -I -u /tmp/submission_native.py remote "${server_addresses[@]}" || result=1
    docker exec "$server" python3 -I -u /tmp/submission_native.py verify-remote "${client_addresses[@]}" || result=1
    cleanup
    after=$(< "$FORWARDING") || return 1
    if [[ "$before" != "$after" ]]; then
        printf 'FAIL host %s changed from %s to %s; report it, do not change it\n' "$FORWARDING" "$before" "$after"
        result=1
    else
        printf 'host %s unchanged: %s\n' "$FORWARDING" "$after"
    fi
    return "$result"
}

# Records what the shipped Rspamd does today for a listed address, with and without a signed-in user.
dialup_case() { # <image> <root>
    local name="jfm-submission-$$-dialup" result=0 id _
    # The image predates the current block-list rules, so they are laid over it.
    id=$(docker create --network none --name "$name" --cpus 2 --memory 4g --pids-limit 512 \
        -v "$2/docker/rootfs/etc/rspamd/rspamd.local.lua:/etc/rspamd/rspamd.local.lua:ro" \
        --tmpfs /var/lib/jfm/staging:size=64m,mode=0755,nosuid,nodev,noexec "$1") || return 1
    IDS+=("$id")
    docker start "$id" >/dev/null || return 1
    for _ in $(seq 60); do
        docker exec "$name" test -S /run/jfm/scan/rspamd.sock 2> /dev/null && break
        sleep 1
    done
    docker cp "$2/tests/filter_core/dns_fixture.py" "$name:/tmp/" || result=1
    docker cp "$2/tests/mail_core/dialup_probe.py" "$name:/tmp/" || result=1
    docker exec "$name" python3 -I -u /tmp/dialup_probe.py || result=1
    cleanup
    return "$result"
}

run_group() { # <image> <group> <root>
    local name="jfm-submission-$$-$2" result=0 id
    if [[ "$2" == ipv6net ]]; then
        ipv6_network_run "$1"
        return
    fi
    if [[ "$2" == dialup ]]; then
        dialup_case "$1" "$3"
        return
    fi
    # NET_ADMIN only adds documentation addresses to loopback.
    id=$(docker create --network none --name "$name" --cap-add NET_ADMIN \
        --sysctl net.ipv6.conf.all.disable_ipv6=0 "${OPTIONS[@]}" "$1" -I -u /tmp/submission_native.py "$2") || return 1
    IDS+=("$id")
    timeout 180 docker start -a "$id" || result=1
    cleanup
    return "$result"
}

main() {
    if (( $# < 1 )); then
        printf 'Usage: %s IMAGE [GROUP...]\n' "$0" >&2
        return 1
    fi
    command -v docker > /dev/null || { printf 'docker is required\n' >&2; return 1; }
    local root image="$1" group result=0 status
    shift
    root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)" || return 1
    local -r logs="$root/.agents/tasks/submission-auth/proof"
    mkdir -p "$logs" || return 1
    local -a groups=("$@") OPTIONS
    (( ${#groups[@]} )) || groups=(dropped handshake handshake-465 without-465 policy auth limits send-limits unavailable sender relay age disabled lists identity brute tempfail
        restart memory outbound outbound-without-bundle ipv6net dialup)
    run_options "$root"
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    for group in "${groups[@]}"; do
        printf '== %s\n' "$group"
        run_group "$image" "$group" "$root" > "$logs/native-$group.log" 2>&1
        status=$?
        cat "$logs/native-$group.log"
        printf 'exit %s\n' "$status" | tee -a "$logs/native-$group.log"
        (( status == 0 )) || result=1
    done
    return "$result"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
