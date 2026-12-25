#!/usr/bin/env bash
#
# tests/resolver_core/run-native-resolver.sh
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Purpose: Check the internal resolver and its consumers in one isolated product container.
set -u -o pipefail
DEPENDENCIES=(docker mktemp mkdir dirname sleep cat grep tail rm sed date)
CONTAINER=""
EVIDENCE=""
ROOT=""
KEEP=false

usage() {
    cat <<'USAGE'
Usage: bash tests/resolver_core/run-native-resolver.sh IMAGE [EVIDENCE_DIR]
One network-none container, no ports. Only the resolver's root hints, trust anchor and loopback
query ban are overridden (plus the default "test." local zone, and the cache cap for the outage
phase), so a synthetic authority on
127.0.0.2 takes the root's place. Shipping DNS observation source is installed only into this
ephemeral container and runs as UID 10001 with no groups or capabilities.
Requires Docker, mktemp, mkdir, dirname, sleep, cat, grep, tail, rm, sed and date. Local runs use
tools/run-limited.sh.
USAGE
    exit 1
}

cleanup() {
    local result=$?
    if [[ -n "$CONTAINER" ]]; then
        docker logs "$CONTAINER" > "$EVIDENCE/container.log" 2>&1
        docker cp "$CONTAINER:/tmp/jfm-resolver/queries.log" "$EVIDENCE/queries.log" > /dev/null 2>&1
        docker cp "$CONTAINER:/tmp/jfm-resolver/transport.log" "$EVIDENCE/transport.log" > /dev/null 2>&1
        docker stop --time 90 "$CONTAINER" > "$EVIDENCE/stop.txt" 2>&1 || result=1
        docker rm --volumes "$CONTAINER" > "$EVIDENCE/remove.txt" 2>&1 || result=1
    fi
    if (( result != 0 )); then tail -n 60 "$EVIDENCE"/*.txt "$EVIDENCE/container.log" >&2; fi
    if [[ "$KEEP" == false ]]; then rm -rf -- "$EVIDENCE"; fi
    trap - EXIT
    exit "$result"
}

control() {
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf "$@"
}

phase() {
    docker exec "$CONTAINER" python3 -B /tmp/jfm-resolver/native_resolver.py "$@"
}

wait_started() {
    local _
    for _ in {1..60}; do
        docker exec "$CONTAINER" /usr/local/sbin/jfm-health > "$EVIDENCE/health.txt" 2>&1 \
            && docker exec "$CONTAINER" test -S /run/jfm/scan/rspamd.sock && return 0
        sleep 1 # Bounded wait for the real supervised start.
    done
    return 1
}

install_fixture() {
    local file
    docker exec "$CONTAINER" mkdir -p /tmp/jfm-resolver || return 1
    for file in resolver_core/authority.py resolver_core/native_resolver.py filter_core/dns_fixture.py; do
        docker cp "$ROOT/tests/$file" "$CONTAINER:/tmp/jfm-resolver/" || return 1
    done
    docker exec "$CONTAINER" mkdir -p /tmp/jfm-resolver/source/app/manager /tmp/jfm-resolver/source/app/broker || return 1
    for file in app/__init__.py app/manager/__init__.py app/manager/dns.py \
        app/broker/__init__.py app/broker/fields.py app/broker/strictjson.py; do
        docker cp "$ROOT/$file" "$CONTAINER:/tmp/jfm-resolver/source/$file" || return 1
    done
    for file in dns-observe.lua dns-observe.conf; do
        docker cp "$ROOT/docker/rootfs/etc/jfm/$file" "$CONTAINER:/etc/jfm/$file" || return 1
    done
    docker exec "$CONTAINER" chmod -R a+rX /tmp/jfm-resolver/source || return 1
    docker exec "$CONTAINER" chmod 644 /etc/jfm/dns-observe.lua /etc/jfm/dns-observe.conf || return 1
    phase setup || return 1
    docker exec -i "$CONTAINER" bash -s <<'BASH'
set -euo pipefail
cd /tmp/jfm-resolver
printf '. 3600 IN NS a.root-servers.test.\na.root-servers.test. 3600 IN A 127.0.0.2\n' > root.hints
python3 -B authority.py . --anchor > root.key
chmod 755 . && chmod 644 root.hints root.key
sed -i -e 's@"/usr/share/dns/root.hints"@"/tmp/jfm-resolver/root.hints"@' \
    -e 's@"/usr/share/dns/root.key"@"/tmp/jfm-resolver/root.key"@' \
    -e 's@^server:$@server:\n    do-not-query-localhost: no\n    local-zone: "test." nodefault@' /etc/jfm/unbound/unbound.conf
unbound-checkconf /etc/jfm/unbound/unbound.conf
supervisorctl -c /etc/jfm/supervisord.conf restart unbound
BASH
}

# Named test override: the product's one-hour cache cap, shortened so an outage surfaces in seconds.
shorten_ttl_cap() {
    docker exec "$CONTAINER" grep -qE '^ *cache-max-ttl: 3600$' /etc/jfm/unbound/unbound.conf || return 1
    docker exec "$CONTAINER" sed -i 's/cache-max-ttl: 3600$/cache-max-ttl: 5/' /etc/jfm/unbound/unbound.conf || return 1
    control restart unbound
}

# The unique sender domain can reach the authority only through the local resolver.
check_rspamd() {
    docker exec "$CONTAINER" rspamadm configdump -c /etc/jfm/rspamd/rspamd.conf options \
        > "$EVIDENCE/rspamd-options.txt" 2>&1 || return 1
    grep -A3 -E '^ *dns \{|nameserver' "$EVIDENCE/rspamd-options.txt" | grep -q '127.0.0.1:5335' || return 1
    control restart rspamd || return 1
    wait_started || return 1
    docker exec --user kumod "$CONTAINER" python3 -B /tmp/jfm-resolver/native_resolver.py scan rspamd-adopt.test || return 1
    docker exec "$CONTAINER" grep -E '^rspamd-adopt\.test 16$' /tmp/jfm-resolver/queries.log || return 1
    printf 'Rspamd resolves through the internal resolver\n'
}

# Kumo validates on its own: the unsigned synthetic root is refused, and accepted only without validation.
kumo_lookup() {
    docker exec "$CONTAINER" sed -i -E "/DNS-ADOPT/d; s/validate = (true|false)/validate = $1/; /configure_resolver/a\\
  local t = os.time(); local ok, r = pcall(function() return kumo.dns.lookup_addr('kumo.test')[1] end); print('DNS-ADOPT $1', ok, tostring(r):match('%C*'), 'after=' .. (os.time() - t) .. 's')" /etc/jfm/kumo/init.lua || return 1
    local _ since
    since=$(date +%s)
    control restart kumod || return 1
    for _ in {1..30}; do
        docker logs --since "$since" "$CONTAINER" 2>&1 | grep "DNS-ADOPT $1" | tail -n 1 > "$EVIDENCE/kumo-$1.txt"
        [[ -s "$EVIDENCE/kumo-$1.txt" ]] && return 0
        sleep 1 # The init handler logs once Kumo has started.
    done
    return 1
}

# Kumo's own timeout must end a lookup that the resolver never answers.
check_kumo_silent() {
    control signal STOP unbound || return 1
    kumo_lookup true || return 1
    control signal CONT unbound || return 1
    cat "$EVIDENCE/kumo-true.txt"
    local seconds
    seconds=$(sed -n 's/.*after=\([0-9]*\)s.*/\1/p' "$EVIDENCE/kumo-true.txt")
    [[ -n "$seconds" ]] && (( seconds <= 30 )) && grep -q 'false' "$EVIDENCE/kumo-true.txt"
}

check_kumo() {
    kumo_lookup true || return 1
    docker exec "$CONTAINER" grep -E '^kumo\.test 1$' /tmp/jfm-resolver/queries.log || return 1
    grep -q 'DNSSEC validation failed' "$EVIDENCE/kumo-true.txt" || return 1
    control restart unbound || return 1
    kumo_lookup false || return 1
    grep -q '192\.0\.2\.40' "$EVIDENCE/kumo-false.txt" || return 1
    cat "$EVIDENCE/kumo-true.txt" "$EVIDENCE/kumo-false.txt"
}

main() {
    (( $# == 1 || $# == 2 )) || usage
    [[ "$1" != -* ]] || usage
    [[ "${JFM_RUN_LIMITED:-}" == 1 ]] || { printf 'Error: Run this gate through tools/run-limited.sh.\n' >&2; exit 1; }
    local image dependency name
    for dependency in "${DEPENDENCIES[@]}"; do command -v "$dependency" >/dev/null || exit 1; done
    ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd) || exit 1
    if (( $# == 2 )); then
        EVIDENCE=$2
        KEEP=true
        mkdir -p "$EVIDENCE" || exit 1
    else
        EVIDENCE=$(mktemp -d "${TMPDIR:-/tmp}/jfm-native-resolver.XXXXXX") || exit 1
    fi
    trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
    image=$(docker image inspect "$1" --format '{{.Id}}') || exit 1
    printf '%s\n' "$image" > "$EVIDENCE/image-id.txt"
    name="jfm-resolver-$$-$RANDOM"
    docker create --network none --name "$name" --cpus 2 --memory 4g --pids-limit 512 \
        --security-opt no-new-privileges:true --cap-drop ALL \
        --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add FSETID --cap-add KILL \
        --cap-add NET_BIND_SERVICE --cap-add SETGID --cap-add SETUID --cap-add SYS_CHROOT \
        --sysctl net.ipv4.ip_unprivileged_port_start=1024 \
        --tmpfs /var/lib/jfm/staging:size=64m,nr_inodes=4096,mode=0755,nosuid,nodev,noexec "$image" \
        > "$EVIDENCE/container-id.txt" || exit 1
    CONTAINER=$(cat "$EVIDENCE/container-id.txt")
    [[ -n "$CONTAINER" ]] || exit 1
    docker inspect "$CONTAINER" --format '{{json .HostConfig.NetworkMode}} {{json .HostConfig.PortBindings}}' \
        > "$EVIDENCE/isolation.txt" || exit 1
    grep -qx '"none" {}' "$EVIDENCE/isolation.txt" || exit 1
    docker start "$CONTAINER" > "$EVIDENCE/start.txt" 2>&1 || exit 1
    wait_started || exit 1
    install_fixture > "$EVIDENCE/fixture.txt" 2>&1 || exit 1
    phase validation > "$EVIDENCE/validation.txt" 2>&1 || exit 1
    phase monitoring > "$EVIDENCE/monitoring.txt" 2>&1 || exit 1
    phase monitoring-outage > "$EVIDENCE/monitoring-outage.txt" 2>&1 || exit 1
    check_rspamd > "$EVIDENCE/rspamd.txt" 2>&1 || exit 1
    shorten_ttl_cap > "$EVIDENCE/ttl-cap.txt" 2>&1 || exit 1
    phase outage > "$EVIDENCE/outage.txt" 2>&1 || exit 1
    phase restart > "$EVIDENCE/restart.txt" 2>&1 || exit 1
    phase silent > "$EVIDENCE/silent.txt" 2>&1 || exit 1
    check_kumo > "$EVIDENCE/kumo.txt" 2>&1 || exit 1
    check_kumo_silent > "$EVIDENCE/kumo-silent.txt" 2>&1 || exit 1
    cat "$EVIDENCE/validation.txt" "$EVIDENCE/rspamd.txt" "$EVIDENCE/outage.txt" "$EVIDENCE/restart.txt" \
        "$EVIDENCE/silent.txt" "$EVIDENCE/kumo.txt" "$EVIDENCE/kumo-silent.txt" \
        "$EVIDENCE/monitoring.txt" "$EVIDENCE/monitoring-outage.txt" "$EVIDENCE/isolation.txt"
}
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; exit 0; fi
