#!/usr/bin/env bash
#
# tests/filter_core/run-native-filter.sh
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Purpose: Check native per-tenant Bayes training and persistence in one isolated product container.
set -u -o pipefail
DEPENDENCIES=(docker mktemp mkdir dirname sleep cat grep tail rm)
CONTAINER=""
EVIDENCE=""
ROOT=""

usage() {
    cat <<'EOF'
Usage: bash tests/filter_core/run-native-filter.sh IMAGE
Local checks use tools/run-limited.sh. One network-none container, no ports or volumes.
Native learning threshold is lowered only in the synthetic fixture; production stays unchanged.
EOF
    exit 1
}

cleanup() {
    local result=$?
    if [[ -n "$CONTAINER" ]]; then
        docker logs "$CONTAINER" > "$EVIDENCE/container.log" 2>&1
        docker inspect "$CONTAINER" > "$EVIDENCE/container.json" 2>&1
        docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf status > "$EVIDENCE/status.txt" 2>&1
        docker stop --timeout 90 "$CONTAINER" > "$EVIDENCE/stop.txt" 2>&1 || result=1
        docker logs "$CONTAINER" > "$EVIDENCE/container-final.log" 2>&1
        docker rm --volumes "$CONTAINER" > "$EVIDENCE/remove.txt" 2>&1 || result=1
    fi
    if [[ -n "$EVIDENCE" ]]; then
        if (( result != 0 )); then tail -n 80 "$EVIDENCE/antivirus.txt" "$EVIDENCE/auth.txt" "$EVIDENCE/container.log" >&2; fi
        rm -rf -- "$EVIDENCE" || result=1
    fi
    trap - EXIT; exit "$result"
}

wait_scan() {
    local attempt
    for attempt in {1..30}; do
        if docker exec "$CONTAINER" test -f /tmp/native_filter.py; then
            docker exec --user kumod "$CONTAINER" python3 -I /tmp/native_filter.py ready \
                > "$EVIDENCE/ready.txt" 2>&1 && return 0
        elif docker exec "$CONTAINER" test -S /run/jfm/scan/rspamd.sock; then return 0; fi
        printf 'Scan worker startup %s\n' "$attempt" >> "$EVIDENCE/startup.txt"
        sleep 1 # Bound native process/socket startup only.
    done
    return 1
}

in_container() {
    local -r user="$1"; shift
    docker exec --user "$user" "$CONTAINER" python3 -B "$@"
}

restart_rspamd() {
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf restart rspamd >> "$EVIDENCE/rspamd-stop.txt" || return 1
    wait_scan
}

# Learning the other class for the same message is the native correction path.
check_correction() {
    local mode
    for mode in learn-spam learn-ham learn-spam; do
        in_container jfm-filter /tmp/native_filter.py "$mode" corrected >> "$EVIDENCE/correction.txt" 2>&1 || return 1
    done
    (( $(grep -c 'success=True' "$EVIDENCE/correction.txt") == 3 )) || return 1
    cat "$EVIDENCE/correction.txt"
}

check_antivirus() {
    local -r ctl=(docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf)
    local -r av=/tmp/native_antivirus.py
    docker cp "$ROOT/tests/filter_core/native_antivirus.py" "$CONTAINER:$av" || return 1
    docker exec "$CONTAINER" chmod 644 "$av" || return 1
    { "${ctl[@]}" status clamd freshclam; in_container kumod "$av" off; } > "$EVIDENCE/antivirus.txt" 2>&1
    grep -q 'ClamAV off' "$EVIDENCE/antivirus.txt" || return 1
    (( $(grep -c STOPPED "$EVIDENCE/antivirus.txt") == 2 )) || return 1
    in_container clamav "$av" signature || return 1
    docker cp "$ROOT/docker/rootfs/etc/jfm/clamav/rspamd-antivirus.conf" \
        "$CONTAINER:/etc/rspamd/local.d/antivirus.conf" || return 1
    docker exec "$CONTAINER" chmod 644 /etc/rspamd/local.d/antivirus.conf || return 1
    # The product start waits for signed main and daily sets; unsigned synthetic ones do not load.
    docker exec -d --user clamav "$CONTAINER" /usr/local/sbin/clamd -F -c /etc/jfm/clamav/clamd.conf || return 1
    local attempt
    for attempt in {1..60}; do
        docker exec "$CONTAINER" test -S /run/jfm/clamd/clamd.sock && break
        sleep 1 # Signature load has no earlier observable completion.
    done
    docker exec "$CONTAINER" test -S /run/jfm/clamd/clamd.sock || return 1
    restart_rspamd || return 1
    in_container kumod "$av" on >> "$EVIDENCE/antivirus.txt" 2>&1 || return 1
    docker exec "$CONTAINER" sh -c 'kill -STOP "$(pidof clamd)"' || return 1
    in_container kumod "$av" unavailable >> "$EVIDENCE/antivirus.txt" 2>&1 || return 1
    docker exec "$CONTAINER" sh -c 'kill -CONT "$(pidof clamd)"' || return 1
    docker exec "$CONTAINER" sh -c 'kill -TERM "$(pidof clamd)"' || return 1
    in_container kumod "$av" unavailable >> "$EVIDENCE/antivirus.txt" 2>&1 || return 1
    cat "$EVIDENCE/antivirus.txt"
}

check_authentication() {
    local file mode
    for file in native_filter.py native_auth.py auth_setup.sh dns_fixture.py fixtures; do
        docker cp "$ROOT/tests/filter_core/$file" "$CONTAINER:/tmp/" || return 1
    done
    docker exec "$CONTAINER" chmod -R a+rX /tmp/native_filter.py /tmp/native_auth.py /tmp/dns_fixture.py /tmp/fixtures || return 1
    docker exec "$CONTAINER" bash /tmp/auth_setup.sh > "$EVIDENCE/auth.txt" 2>&1 || return 1
    docker exec -d "$CONTAINER" python3 -I /tmp/dns_fixture.py /tmp/jfm-auth/zone.json || return 1
    docker exec "$CONTAINER" python3 -I /tmp/dns_fixture.py /tmp/jfm-auth/zone.json --ready || return 1
    restart_rspamd || return 1
    for mode in verdicts identity signing phishing; do
        in_container kumod /tmp/native_auth.py "$mode" >> "$EVIDENCE/auth.txt" 2>&1 || return 1
    done
    cat "$EVIDENCE/auth.txt"
}

main() {
    (( $# == 1 )) || usage
    [[ "$1" != -* ]] || usage
    [[ "${JFM_RUN_LIMITED:-}" == 1 ]] || { printf 'Error: Run this gate through tools/run-limited.sh.\n' >&2; exit 1; }
    local image dependency
    for dependency in "${DEPENDENCIES[@]}"; do command -v "$dependency" >/dev/null || exit 1; done
    ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd) || exit 1
    trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
    EVIDENCE=$(mktemp -d "${TMPDIR:-/tmp}/jfm-native-filter.XXXXXX") || exit 1
    printf 'Evidence: %s\n' "$EVIDENCE"
    image=$(docker image inspect "$1" --format '{{.Id}}') || exit 1
    printf '%s\n' "$image" > "$EVIDENCE/image-id.txt"
    CONTAINER="jfm-filter-${EVIDENCE##*.}"
    docker run -d --network none --name "$CONTAINER" --cpus 2 --memory 4g --pids-limit 512 \
        --security-opt no-new-privileges:true --cap-drop ALL \
        --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add FSETID --cap-add KILL \
        --cap-add NET_BIND_SERVICE --cap-add SETGID --cap-add SETUID --cap-add SYS_CHROOT \
        --sysctl net.ipv4.ip_unprivileged_port_start=1024 \
        --tmpfs /var/lib/jfm/staging:size=64m,nr_inodes=4096,mode=0755,nosuid,nodev,noexec "$image" \
        > "$EVIDENCE/container-id.txt" || exit 1
    wait_scan || exit 1
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf stop rspamd > "$EVIDENCE/rspamd-stop.txt" || exit 1
    docker cp "$ROOT/docker/rootfs/etc/rspamd/local.d/." "$CONTAINER:/etc/rspamd/local.d/" || exit 1
    docker cp "$ROOT/tests/filter_core/native_filter.py" "$CONTAINER:/tmp/native_filter.py" || exit 1
    docker exec "$CONTAINER" chmod 644 /tmp/native_filter.py || exit 1
    docker exec -i "$CONTAINER" /bin/bash -s > "$EVIDENCE/configure.txt" 2>&1 <<'BASH' || exit 1
set -euo pipefail
chmod 644 /etc/rspamd/local.d/*.conf
printf '\nmin_learns = 1;\n' >> /etc/rspamd/local.d/classifier-bayes.conf
rspamadm --var=DBDIR=/var/lib/jfm/rspamd configtest -c /etc/jfm/rspamd/rspamd.conf
supervisorctl -c /etc/jfm/supervisord.conf start rspamd
BASH
    wait_scan || exit 1
    docker exec --user kumod "$CONTAINER" python3 -I /tmp/native_filter.py cold > "$EVIDENCE/cold.txt" 2>&1 || exit 1
    docker exec --user jfm-filter "$CONTAINER" python3 -I /tmp/native_filter.py train > "$EVIDENCE/learn.txt" 2>&1 || exit 1
    docker exec --user kumod "$CONTAINER" python3 -I /tmp/native_filter.py scan > "$EVIDENCE/scan.txt" 2>&1 || exit 1
    docker exec --user kumod "$CONTAINER" python3 -I /tmp/native_filter.py parallel > "$EVIDENCE/parallel.txt" 2>&1 || exit 1
    docker exec --user kumod "$CONTAINER" python3 -I /tmp/native_filter.py trusted-scope > "$EVIDENCE/trusted-scope.txt" 2>&1 || exit 1
    docker exec --user jfm-filter "$CONTAINER" python3 -I /tmp/native_filter.py learncache > "$EVIDENCE/learn-cache.txt" 2>&1 || exit 1
    docker exec --user jfm-manager "$CONTAINER" python3 -I /tmp/native_filter.py manager-denied > "$EVIDENCE/manager-denied.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf stop rspamd valkey \
        > "$EVIDENCE/store-stop.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf start valkey rspamd \
        > "$EVIDENCE/store-restart.txt" 2>&1 || exit 1
    wait_scan || exit 1
    docker exec --user kumod "$CONTAINER" python3 -I /tmp/native_filter.py scan > "$EVIDENCE/persisted.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf stop valkey > "$EVIDENCE/outage-stop.txt" || exit 1
    docker exec --user kumod "$CONTAINER" python3 -I /tmp/native_filter.py outage > "$EVIDENCE/outage.txt" 2>&1 || exit 1
    docker exec --user jfm-filter "$CONTAINER" python3 -I /tmp/native_filter.py learn-outage > "$EVIDENCE/learn-outage.txt" 2>&1 || exit 1
    docker exec "$CONTAINER" supervisorctl -c /etc/jfm/supervisord.conf start valkey > "$EVIDENCE/outage-recover.txt" || exit 1
    docker exec --user kumod "$CONTAINER" python3 -I /tmp/native_filter.py scan > "$EVIDENCE/recovered.txt" 2>&1 || exit 1
    docker restart --timeout 90 "$CONTAINER" > "$EVIDENCE/container-restart.txt" || exit 1
    wait_scan || exit 1
    docker exec --user kumod "$CONTAINER" python3 -I /tmp/native_filter.py scan > "$EVIDENCE/container-persisted.txt" 2>&1 || exit 1
    check_correction || exit 1
    check_antivirus || exit 1
    check_authentication || exit 1
    cat "$EVIDENCE/cold.txt" "$EVIDENCE/learn.txt" "$EVIDENCE/scan.txt" "$EVIDENCE/persisted.txt" "$EVIDENCE/outage.txt"
    cat "$EVIDENCE/learn-cache.txt" "$EVIDENCE/manager-denied.txt" "$EVIDENCE/container-persisted.txt"
    cat "$EVIDENCE/parallel.txt" "$EVIDENCE/learn-outage.txt"
    cat "$EVIDENCE/trusted-scope.txt"
}
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; exit 0; fi
