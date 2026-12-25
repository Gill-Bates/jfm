#!/usr/bin/env bash
# Purpose: Prove the closed GUI-to-SMTP-to-IMAPS flow on an unmodified built product image.
set -u -o pipefail

DEPENDENCIES=(docker mktemp openssl timeout node bash)
CID="" EVIDENCE="" LABEL=""
ROOT=$(realpath "$(dirname "${BASH_SOURCE[0]}")/../..")

usage() {
    printf 'Usage: tools/run-limited.sh bash tests/first_testrun/run.sh IMAGE\n' >&2
    exit 2
}

cleanup() {
    local result=$? actual
    trap - EXIT INT TERM
    if [[ -n "$CID" ]]; then
        actual=$(timeout 10 docker inspect --format '{{.Id}} {{index .Config.Labels "org.jfm.first-testrun"}}' "$CID") || result=1
        if [[ "$actual" == "$CID $LABEL" ]]; then
            timeout 10 docker logs "$CID" > "$EVIDENCE/container.log" 2>&1 || result=1
            timeout 10 docker inspect "$CID" > "$EVIDENCE/inspect.json" 2>&1 || result=1
            timeout 230 docker stop --time 210 "$CID" > "$EVIDENCE/stop.log" 2>&1 || result=1
            timeout 20 docker rm --volumes "$CID" > "$EVIDENCE/remove.log" 2>&1 || result=1
        else
            printf 'Cleanup refused: container identity mismatch\n' >&2
            result=1
        fi
    fi
    printf '%s\n' "$result" > "$EVIDENCE/result.exit"
    printf 'Closed product-image evidence: %s\n' "$EVIDENCE"
    exit "$result"
}

main() {
    [[ $# == 1 && "${JFM_RUN_LIMITED:-}" == 1 ]] || usage
    local dependency ready=0 port
    for dependency in "${DEPENDENCIES[@]}"; do command -v "$dependency" >/dev/null || exit 1; done
    EVIDENCE=$(mktemp -d "${TMPDIR:-/tmp}/jfm-first-testrun.XXXXXXXX") || exit 1
    LABEL="jfm-first-${EVIDENCE##*.}"
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$EVIDENCE/ca.key" -out "$EVIDENCE/ca.pem" \
        -days 2 -subj '/CN=JFM synthetic closed test CA' > "$EVIDENCE/ca.log" 2>&1 || exit 1
    openssl req -newkey rsa:2048 -nodes -keyout "$EVIDENCE/leaf.key" -out "$EVIDENCE/leaf.csr" \
        -subj '/CN=mail.fixture.jfmfixture' > "$EVIDENCE/leaf.log" 2>&1 || exit 1
    printf 'subjectAltName=DNS:mail.fixture.jfmfixture\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' > "$EVIDENCE/leaf.ext"
    openssl x509 -req -in "$EVIDENCE/leaf.csr" -CA "$EVIDENCE/ca.pem" -CAkey "$EVIDENCE/ca.key" \
        -CAcreateserial -out "$EVIDENCE/chain.pem" -days 1 -extfile "$EVIDENCE/leaf.ext" >> "$EVIDENCE/leaf.log" 2>&1 || exit 1
    chmod 600 "$EVIDENCE/leaf.key"
    CID=$(timeout 30 docker create --name "$LABEL" --label "org.jfm.first-testrun=$LABEL" \
        --network none --cpus 2 --memory 4g --memory-swap 4g --pids-limit 512 \
        --security-opt no-new-privileges:true --cap-drop ALL \
        --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add FSETID --cap-add KILL \
        --cap-add NET_BIND_SERVICE --cap-add SETGID --cap-add SETUID --cap-add SYS_CHROOT \
        --sysctl net.ipv4.ip_unprivileged_port_start=1024 --publish 127.0.0.1::8080 \
        --volume /var/lib/jfm --volume /var/spool/kumomta \
        --tmpfs /var/lib/jfm/staging:size=64m,nr_inodes=4096,mode=0755,nosuid,nodev,noexec "$1") || exit 1
    printf '%s\n' "$CID" > "$EVIDENCE/cid"
    # Only the isolated test container trusts this synthetic root; production settings are not changed.
    docker cp "$EVIDENCE/ca.pem" "$CID:/etc/ssl/certs/ca-certificates.crt" || exit 1
    docker cp "$ROOT/tests/first_testrun/mail_flow.py" "$CID:/tmp/mail_flow.py" || exit 1
    timeout 30 docker start "$CID" > "$EVIDENCE/start.log" || exit 1
    for _ in {1..30}; do
        if timeout 5 docker exec "$CID" test -S /run/jfm/broker/broker.sock; then ready=1; break; fi
        sleep 1 # Wait for the broker socket, not an arbitrary browser delay.
    done
    (( ready == 1 )) || exit 1
    timeout 30 docker exec "$CID" python3 -I /tmp/mail_flow.py closed > "$EVIDENCE/pre-setup.txt" || exit 1
    timeout 30 docker exec "$CID" python3 -I /opt/jfm/app/broker/claim_cli.py issue > "$EVIDENCE/claim-token" || exit 1
    port=$(timeout 10 docker port "$CID" 8080/tcp) || exit 1
    export JFM_FIRST_URL="http://localhost:${port##*:}" JFM_FIRST_OUTPUT="$EVIDENCE"
    node "$ROOT/node_modules/@playwright/test/cli.js" test --config "$ROOT/tests/first_testrun/playwright.config.mjs" \
        > "$EVIDENCE/gui.log" 2>&1 || exit 1
    timeout 90 docker exec "$CID" python3 -I /tmp/mail_flow.py delivery > "$EVIDENCE/delivery.txt" 2>&1 || exit 1
    timeout 230 docker restart --time 210 "$CID" > "$EVIDENCE/restart.txt" 2>&1 || exit 1
    timeout 90 docker exec "$CID" python3 -I /tmp/mail_flow.py persisted > "$EVIDENCE/persisted.txt" 2>&1 || exit 1
    timeout 30 docker exec "$CID" supervisorctl -c /etc/jfm/supervisord.conf stop rspamd > "$EVIDENCE/scanner-stop.txt" || exit 1
    timeout 40 docker exec "$CID" python3 -I /tmp/mail_flow.py scanner-down > "$EVIDENCE/scanner-down.txt" 2>&1 || exit 1
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
