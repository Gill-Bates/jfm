#!/usr/bin/env bash
#
# tests/mail_core/run-native-delivery.sh
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Purpose: Verify retained native engine routing against an isolated pinned product image.
set -u -o pipefail

DEPENDENCIES=(docker mktemp mkdir dirname sleep cat tail rm)
CONTAINER=""
EVIDENCE=""
ROOT=""

usage() {
    cat <<'EOF'
Usage: bash tests/mail_core/run-native-delivery.sh IMAGE [MODE]
Modes: --delivery, --report-crashes, --aliases, --dsn-safety, --spool-benchmark, --reports-only, --spool-enumeration, --dsn-loading, --spool-full
Runs one synthetic native delivery fixture with no external network, ports or volumes.
Local runs must use tools/run-limited.sh. Requires Docker, mktemp, mkdir, dirname, sleep and cat.
EOF
    exit 1
}

cleanup() {
    local result=$?
    if [[ -n "$CONTAINER" ]]; then
        docker logs "$CONTAINER" > "$EVIDENCE/container.log" 2>&1
        docker cp "$CONTAINER:/var/log/kumomta" "$EVIDENCE/kumo-logs" > "$EVIDENCE/log-export.txt" 2>&1
        docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf status > "$EVIDENCE/status.txt" 2>&1
        docker stop --timeout 90 "$CONTAINER" > "$EVIDENCE/stop.txt" 2>&1 || result=1
        docker logs "$CONTAINER" > "$EVIDENCE/container-final.log" 2>&1
        docker inspect "$CONTAINER" > "$EVIDENCE/container.json" 2>&1
        docker rm --volumes "$CONTAINER" > "$EVIDENCE/remove.txt" 2>&1 || result=1
    fi
    if [[ -n "$EVIDENCE" ]]; then
        if (( result != 0 )); then tail -n 40 "$EVIDENCE"/*.txt "$EVIDENCE/container.log" >&2; fi
        printf 'Retained native delivery evidence: %s\n' "$EVIDENCE"
    fi
    trap - EXIT
    exit "$result"
}

wait_broker() {
    local attempt
    for attempt in {1..30}; do
        if docker exec "$CONTAINER" test -S /run/jfm/broker/broker.sock; then return 0; fi
        printf 'Broker startup attempt %s\n' "$attempt" >> "$EVIDENCE/startup.txt"
        sleep 1 # Real process/socket readiness, bounded to 30 attempts.
    done
    return 1
}

configure_fixture() {
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf stop kumod dovecot \
        > "$EVIDENCE/engine-stop.txt" 2>&1 || exit 1
    docker cp "$ROOT/docker/rootfs/etc/jfm/kumo/init.lua" "$CONTAINER:/etc/jfm/kumo/init.lua" || exit 1
    docker exec "$CONTAINER" chmod 644 /etc/jfm/kumo/init.lua || exit 1
    docker exec "$CONTAINER" /opt/kumomta/sbin/kumod --validate --user kumod --policy /etc/jfm/kumo/init.lua \
        > "$EVIDENCE/base-policy.txt" 2>&1 || exit 1
    docker cp "$ROOT/docker/rootfs/etc/jfm/dovecot/dovecot.conf" "$CONTAINER:/etc/jfm/dovecot/dovecot.conf" || exit 1
    docker cp "$ROOT/docker/rootfs/etc/jfm/kumo/local_delivery.lua" "$CONTAINER:/etc/jfm/kumo/local_delivery.lua" || exit 1
    docker cp "$ROOT/tests/mail_core/kumo-fixture.lua" "$CONTAINER:/etc/jfm/kumo/fixture.lua" || exit 1
    docker cp "$ROOT/docker/rootfs/etc/jfm/kumo/delivery_reports.lua" "$CONTAINER:/etc/jfm/kumo/delivery_reports.lua" || exit 1
    docker exec "$CONTAINER" chmod 644 /etc/jfm/kumo/delivery_reports.lua || exit 1
    docker exec "$CONTAINER" install -d -m 1777 /run/jfm-fixture || exit 1
    if [[ "${JFM_FIXTURE_MODE:-}" == --spool-full ]]; then
        docker exec "$CONTAINER" touch /run/jfm-fixture/spool-full || exit 1
    fi
    docker cp "$ROOT/tests/mail_core/native_delivery.py" "$CONTAINER:/tmp/native_delivery.py" || exit 1
    docker cp "$ROOT/tests/mail_core/local-policy-contract.lua" "$CONTAINER:/tmp/local-policy-contract.lua" || exit 1
    docker exec "$CONTAINER" chmod 644 /etc/jfm/dovecot/dovecot.conf /etc/jfm/kumo/local_delivery.lua \
        /etc/jfm/kumo/fixture.lua /tmp/native_delivery.py /tmp/local-policy-contract.lua || exit 1
    docker exec --user jfm-manager "$CONTAINER" python3 -I /tmp/native_delivery.py stage \
        > "$EVIDENCE/projections.txt" 2>&1 || exit 1
    docker exec --user kumod "$CONTAINER" /opt/kumomta/sbin/kumod --script --policy /tmp/local-policy-contract.lua \
        > "$EVIDENCE/policy-contract.txt" 2>&1 || exit 1
    docker exec -i "$CONTAINER" /bin/bash -s <<'BASH' || exit 1
set -euo pipefail
cat >> /etc/jfm/dovecot/dovecot.conf <<'EOF'
# Network-isolated fixture only; production stays TLS-gated and listener-free.
protocols = imap lmtp
auth_allow_cleartext = yes
service imap-login {
  inet_listener imap {
    listen = 127.0.0.1
    port = 1143
  }
}
EOF
sed -i 's@--policy /etc/jfm/kumo/init.lua@--policy /etc/jfm/kumo/fixture.lua@' /etc/jfm/supervisord.conf
/usr/bin/doveconf -n -c /etc/jfm/dovecot/dovecot.conf
/opt/kumomta/sbin/kumod --validate --user kumod --policy /etc/jfm/kumo/fixture.lua
supervisorctl -c /etc/jfm/supervisord.conf reread
supervisorctl -c /etc/jfm/supervisord.conf update
supervisorctl -c /etc/jfm/supervisord.conf start dovecot
BASH
}

verify_aliases() {
    docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py aliases \
        > "$EVIDENCE/aliases.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py alias-reports \
        > "$EVIDENCE/alias-reports.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py alias-report-retry \
        > "$EVIDENCE/alias-report-retry.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py contradictory-report \
        > "$EVIDENCE/contradictory-report.txt" 2>&1 || exit 1
    docker logs "$CONTAINER" 2>&1 | grep -E 'not sent: contradictory sender rows' \
        >> "$EVIDENCE/contradictory-report.txt" || exit 1
    [[ "$(grep -c 'not sent: contradictory sender rows' "$EVIDENCE/contradictory-report.txt")" == 1 ]] || exit 1
    docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py alias-faults \
        > "$EVIDENCE/alias-faults.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py alias-sender-reports \
        > "$EVIDENCE/alias-sender-reports.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf stop dovecot \
        > "$EVIDENCE/disabled-outage.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf restart kumod \
        >> "$EVIDENCE/disabled-outage.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py disabled-accept \
        > "$EVIDENCE/disabled-accept.txt" 2>&1 || exit 1
    docker exec --user jfm-manager "$CONTAINER" python3 -I /tmp/native_delivery.py disabled-activate \
        > "$EVIDENCE/disabled-activate.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf start dovecot \
        > "$EVIDENCE/disabled-recovery.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py disabled-verify \
        > "$EVIDENCE/disabled-verify.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py alias-limits \
        > "$EVIDENCE/alias-limits.txt" 2>&1 || exit 1
    cat "$EVIDENCE/aliases.txt" "$EVIDENCE/alias-reports.txt" "$EVIDENCE/alias-faults.txt" \
        "$EVIDENCE/alias-sender-reports.txt" "$EVIDENCE/disabled-verify.txt" \
        "$EVIDENCE/alias-report-retry.txt" "$EVIDENCE/alias-limits.txt" \
        "$EVIDENCE/contradictory-report.txt"
}

verify_delivery() {
    docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py exercise > "$EVIDENCE/delivery.txt" 2>&1 || exit 1
    docker exec --user kumod "$CONTAINER" python3 -I /tmp/native_delivery.py kumo-boundary \
        > "$EVIDENCE/kumo-boundary.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py missing-projection \
        > "$EVIDENCE/missing-projection.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf stop dovecot \
        > "$EVIDENCE/dovecot-outage.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf restart kumod \
        >> "$EVIDENCE/dovecot-outage.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py outage-accept \
        > "$EVIDENCE/outage-accept.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf restart kumod \
        > "$EVIDENCE/kumo-spool-restart.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf start dovecot \
        > "$EVIDENCE/dovecot-recovery.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py outage-recover \
        > "$EVIDENCE/outage-recovered.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py mixed \
        > "$EVIDENCE/mixed-disposition.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py partial-recovery \
        > "$EVIDENCE/partial-recovery.txt" 2>&1 || exit 1
    docker exec --user vmail "$CONTAINER" python3 -I /tmp/native_delivery.py prepare-sieve \
        > "$EVIDENCE/sieve-script.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py sieve-fileinto \
        > "$EVIDENCE/sieve-fileinto.txt" 2>&1 || exit 1
    docker exec --user jfm-manager "$CONTAINER" python3 -I /tmp/native_delivery.py quota-limit \
        > "$EVIDENCE/quota-limit.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf restart dovecot \
        > "$EVIDENCE/quota-reload.txt" 2>&1 || exit 1
    # Open LMTP sessions survive a Dovecot restart with the old quota.
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf restart kumod \
        >> "$EVIDENCE/quota-reload.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py quota-failure \
        > "$EVIDENCE/quota-failure.txt" 2>&1 || exit 1
    docker exec --user jfm-manager "$CONTAINER" python3 -I /tmp/native_delivery.py quota-increase \
        > "$EVIDENCE/quota-increase.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf restart dovecot \
        >> "$EVIDENCE/quota-reload.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf restart kumod \
        >> "$EVIDENCE/quota-reload.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py quota-recovery \
        > "$EVIDENCE/quota-recovery.txt" 2>&1 || exit 1
    cat "$EVIDENCE/delivery.txt"
    cat "$EVIDENCE/outage-accept.txt" "$EVIDENCE/outage-recovered.txt" "$EVIDENCE/mixed-disposition.txt"
    cat "$EVIDENCE/partial-recovery.txt"
    cat "$EVIDENCE/sieve-fileinto.txt" "$EVIDENCE/quota-failure.txt" "$EVIDENCE/quota-recovery.txt"
}

verify_reports() {
    docker exec -d "$CONTAINER" python3 -I /tmp/native_delivery.py sink || exit 1
    docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py delivery-reports \
        > "$EVIDENCE/delivery-reports.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py delivery-report-crashes \
        > "$EVIDENCE/delivery-report-crashes.txt" 2>&1 || exit 1
    cat "$EVIDENCE/delivery-reports.txt" "$EVIDENCE/delivery-report-crashes.txt"
}

main() {
    (( $# >= 1 && $# <= 2 )) || usage
    [[ "$1" != -* ]] || usage
    [[ "${JFM_RUN_LIMITED:-}" == 1 ]] || { printf 'Error: Run this gate through tools/run-limited.sh.\n' >&2; exit 1; }
    if (( $# == 2 )); then
        case "$2" in
            --delivery|--report-crashes|--aliases|--dsn-safety|--spool-benchmark|--reports-only|--spool-enumeration|--dsn-loading|--spool-full) ;;
            *) usage ;;
        esac
    fi
    local image dependency
    JFM_FIXTURE_MODE="${2:-}"
    local -a spool_mount=()
    if [[ "${2:-}" == --spool-full ]]; then
        spool_mount=(--tmpfs "/var/spool/kumomta:size=32m,nr_inodes=4096,mode=0750,uid=10010,gid=10010")
    fi
    for dependency in "${DEPENDENCIES[@]}"; do command -v "$dependency" >/dev/null || exit 1; done
    ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd) || exit 1
    trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
    EVIDENCE=$(mktemp -d "${TMPDIR:-/tmp}/jfm-native-delivery.XXXXXX") || exit 1
    printf 'Evidence: %s\n' "$EVIDENCE"
    image=$(docker image inspect "$1" --format '{{.Id}}') || exit 1
    printf '%s\n' "$image" > "$EVIDENCE/image-id.txt"
    local name="jfm-native-${EVIDENCE##*.}"
    CONTAINER=$(docker create --network none --name "$name" --cpus 2 --memory 4g --memory-swap 4g --pids-limit 512 \
        "${spool_mount[@]}" \
        --tmpfs /var/lib/jfm/staging:size=64m,nr_inodes=4096,mode=0755,nosuid,nodev,noexec \
        --security-opt no-new-privileges:true --cap-drop ALL \
        --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add FSETID \
        --cap-add KILL --cap-add NET_BIND_SERVICE --cap-add SETGID --cap-add SETUID --cap-add SYS_CHROOT \
        --sysctl net.ipv4.ip_unprivileged_port_start=1024 \
        "$image") || exit 1
    printf '%s\n' "$CONTAINER" > "$EVIDENCE/container-id.txt"
    docker start "$CONTAINER" > "$EVIDENCE/start.txt" || exit 1
    wait_broker || exit 1
    configure_fixture > "$EVIDENCE/configure.txt" 2>&1
    if [[ "${2:-}" == --spool-full ]]; then
        docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py spool-full \
            > "$EVIDENCE/spool-full.txt" 2>&1
        local result=$?
        docker cp "$CONTAINER:/run/jfm-fixture/spool-full.json" "$EVIDENCE/spool-full.json" || exit 1
        cat "$EVIDENCE/spool-full.txt"
        exit "$result"
    fi
    if [[ "${2:-}" == --dsn-loading ]]; then
        docker exec -d "$CONTAINER" python3 -I /tmp/native_delivery.py sink || exit 1
        docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py delivery-report-loading \
            > "$EVIDENCE/dsn-loading.txt" 2>&1
        local result=$?
        docker cp "$CONTAINER:/run/jfm-fixture/dsn-loading.json" "$EVIDENCE/dsn-loading.json" || exit 1
        cat "$EVIDENCE/dsn-loading.txt"
        exit "$result"
    fi
    if [[ "${2:-}" == --spool-enumeration ]]; then
        docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py spool-enumeration \
            > "$EVIDENCE/spool-enumeration.txt" 2>&1
        local result=$?
        docker cp "$CONTAINER:/run/jfm-fixture/enumerated-ids" "$EVIDENCE/enumerated-ids" || exit 1
        cat "$EVIDENCE/spool-enumeration.txt"
        exit "$result"
    fi
    if [[ "${2:-}" == --spool-benchmark ]]; then
        docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py spool-benchmark \
            > "$EVIDENCE/spool-benchmark.txt" 2>&1
        local result=$?
        docker cp "$CONTAINER:/run/jfm-fixture/spool-benchmark.json" "$EVIDENCE/spool-benchmark.json"
        cat "$EVIDENCE/spool-benchmark.txt"
        exit "$result"
    fi
    if [[ "${2:-}" == --dsn-safety ]]; then
        docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py delivery-report-safety \
            > "$EVIDENCE/dsn-safety.txt" 2>&1
        local result=$?
        docker cp "$CONTAINER:/run/jfm-fixture/dsn-safety.json" "$EVIDENCE/dsn-safety.json"
        cat "$EVIDENCE/dsn-safety.txt"
        exit "$result"
    fi
    if [[ "${2:-}" == --reports-only ]]; then
        docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py exercise > "$EVIDENCE/delivery.txt" 2>&1 || exit 1
        docker exec -d "$CONTAINER" python3 -I /tmp/native_delivery.py sink || exit 1
        docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py delivery-reports \
            > "$EVIDENCE/delivery-reports.txt" 2>&1 || exit 1
        cat "$EVIDENCE/delivery.txt" "$EVIDENCE/delivery-reports.txt"
        exit 0
    fi
    case "${2:-}" in
        --aliases) verify_aliases ;;
        --delivery) verify_delivery ;;
        --report-crashes)
            docker exec "$CONTAINER" python3 -I /tmp/native_delivery.py exercise > "$EVIDENCE/delivery.txt" 2>&1 || exit 1
            verify_reports ;;
        *) verify_delivery; verify_reports ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
