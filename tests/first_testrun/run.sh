#!/usr/bin/env bash
#
# tests/first_testrun/run.sh
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Purpose: Prove the closed GUI-to-SMTP-to-IMAPS flow on an unmodified built product image.
set -u -o pipefail

DEPENDENCIES=(docker mktemp openssl timeout node bash)
CID="" EVIDENCE="" LABEL="" NETWORK=""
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
            timeout 10 docker exec "$CID" python3 -I -c 'import sqlite3,json; c=sqlite3.connect("file:/var/lib/jfm/manager/management.sqlite?mode=ro",uri=True); print(json.dumps(c.execute("SELECT engine,generation,expected_generation,sequence,state,reason FROM generation_attempts ORDER BY engine,generation").fetchall())); c.close()' > "$EVIDENCE/generation-attempts.json" 2>&1 || result=1
            timeout 10 docker exec "$CID" python3 -I -c 'import json; from pathlib import Path; [print(json.dumps({"operation": d.get("operation"), "status": d.get("status"), "error": d.get("error")})) for p in Path("/var/lib/jfm/broker/operations/10001").glob("*.json") for d in [json.loads(p.read_bytes())]]' > "$EVIDENCE/broker-outcomes.jsonl" 2>&1 || result=1
            timeout 15 docker exec "$CID" python3 -I -c 'import sys,json; sys.path.insert(0,"/opt/jfm"); from app.broker.service import image_config; from app.broker.setup import Setup; from app.broker.services import Services; from app.broker.certificates import Certificates; from app.broker.ownership import Ownership; c=image_config(); s=Setup(c.state_dir,Ownership(c.state_dir),Services(c),Certificates(c),c); print("setup",json.dumps(s.observe())); print("projections",s._projection_inputs()); print("applied",s.applied_revision()); print("engines",s._services.observe_engines())' > "$EVIDENCE/setup-status.txt" 2>&1 || result=1
            timeout 10 docker exec "$CID" python3 -I -c 'from pathlib import Path; import json; root=Path("/var/lib/jfm/projections"); print([(str(p.relative_to(root)),oct(p.lstat().st_mode&511),p.lstat().st_uid,p.lstat().st_gid) for p in root.rglob("*")]); [print(str(p),p.read_text()) for p in root.glob("*/current/installed.json")]' > "$EVIDENCE/projections.txt" 2>&1 || result=1
            timeout 10 docker logs "$CID" > "$EVIDENCE/container.log" 2>&1 || result=1
            timeout 10 docker inspect "$CID" > "$EVIDENCE/inspect.json" 2>&1 || result=1
            timeout 230 docker stop --time 210 "$CID" > "$EVIDENCE/stop.log" 2>&1 || result=1
            timeout 20 docker rm --volumes "$CID" > "$EVIDENCE/remove.log" 2>&1 || result=1
        else
            printf 'Cleanup refused: container identity mismatch\n' >&2
            result=1
        fi
    fi
    if [[ -n "$NETWORK" ]]; then
        actual=$(timeout 10 docker network inspect --format '{{index .Labels "org.jfm.first-testrun"}}' "$NETWORK") || result=1
        if [[ "$actual" == "$LABEL" ]]; then timeout 20 docker network rm "$NETWORK" > "$EVIDENCE/network-remove.log" || result=1; fi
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
        -days 40 -subj '/CN=JFM synthetic closed test CA' \
        -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
        > "$EVIDENCE/ca.log" 2>&1 || exit 1
    openssl req -newkey rsa:2048 -nodes -keyout "$EVIDENCE/leaf.key" -out "$EVIDENCE/leaf.csr" \
        -subj '/CN=mail.fixture.jfmfixture' > "$EVIDENCE/leaf.log" 2>&1 || exit 1
    printf 'subjectAltName=DNS:mail.fixture.jfmfixture\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' > "$EVIDENCE/leaf.ext"
    openssl x509 -req -in "$EVIDENCE/leaf.csr" -CA "$EVIDENCE/ca.pem" -CAkey "$EVIDENCE/ca.key" \
        -CAcreateserial -out "$EVIDENCE/chain.pem" -days 30 -extfile "$EVIDENCE/leaf.ext" >> "$EVIDENCE/leaf.log" 2>&1 || exit 1
    chmod 600 "$EVIDENCE/leaf.key"
    openssl req -newkey rsa:2048 -nodes -keyout "$EVIDENCE/renewal.key" -out "$EVIDENCE/renewal.csr" \
        -subj '/CN=mail.fixture.jfmfixture' > "$EVIDENCE/renewal.log" 2>&1 || exit 1
    openssl x509 -req -in "$EVIDENCE/renewal.csr" -CA "$EVIDENCE/ca.pem" -CAkey "$EVIDENCE/ca.key" \
        -CAserial "$EVIDENCE/ca.srl" -out "$EVIDENCE/renewal.pem" -days 35 -extfile "$EVIDENCE/leaf.ext" \
        >> "$EVIDENCE/renewal.log" 2>&1 || exit 1
    NETWORK=$(timeout 30 docker network create --internal --label "org.jfm.first-testrun=$LABEL" "$LABEL") || exit 1
    CID=$(timeout 30 docker create --name "$LABEL" --label "org.jfm.first-testrun=$LABEL" \
        --network "$NETWORK" --cpus 2 --memory 4g --memory-swap 4g --pids-limit 512 \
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
    docker cp "$EVIDENCE/renewal.pem" "$CID:/run/jfm/expected-cert.pem" || exit 1
    timeout 30 docker exec "$CID" python3 -I /tmp/mail_flow.py closed > "$EVIDENCE/pre-setup.txt" || exit 1
    timeout 30 docker exec "$CID" python3 -I /opt/jfm/app/broker/claim_cli.py issue > "$EVIDENCE/claim-token" || exit 1
    port=$(timeout 10 docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$CID") || exit 1
    [[ -n "$port" ]] || exit 1
    export JFM_FIRST_URL="http://localhost:8080" JFM_FIRST_IP="$port" JFM_FIRST_OUTPUT="$EVIDENCE"
    node "$ROOT/node_modules/@playwright/test/cli.js" test --config "$ROOT/tests/first_testrun/playwright.config.mjs" \
        > "$EVIDENCE/gui.log" 2>&1 || exit 1
    timeout 90 docker exec "$CID" python3 -I /tmp/mail_flow.py delivery > "$EVIDENCE/delivery.txt" 2>&1 || exit 1
    timeout 90 docker exec "$CID" python3 -I /tmp/mail_flow.py ipv6 > "$EVIDENCE/ipv6.txt" 2>&1 || exit 1
    if [[ "${JFM_FIRST_DKIM:-}" == 1 ]]; then
        docker cp "$EVIDENCE/dkim-record.txt" "$CID:/tmp/dkim-record.txt" || exit 1
        docker cp "$ROOT/tests/first_testrun/verify-dkim.lua" "$CID:/tmp/verify-dkim.lua" || exit 1
        timeout 30 docker exec "$CID" /opt/kumomta/sbin/kumod --user root --script --policy /tmp/verify-dkim.lua > "$EVIDENCE/dkim-verification.txt" 2>&1 || exit 1
    fi
    timeout 230 docker restart --time 210 "$CID" > "$EVIDENCE/restart.txt" 2>&1 || exit 1
    docker cp "$EVIDENCE/renewal.pem" "$CID:/run/jfm/expected-cert.pem" || exit 1
    timeout 90 docker exec "$CID" python3 -I /tmp/mail_flow.py persisted > "$EVIDENCE/persisted.txt" 2>&1 || exit 1
    if [[ "${JFM_FIRST_DKIM:-}" == 1 ]]; then
        timeout 30 docker exec "$CID" /opt/kumomta/sbin/kumod --user root --script --policy /tmp/verify-dkim.lua > "$EVIDENCE/dkim-persisted-verification.txt" 2>&1 || exit 1
    fi
    timeout 30 docker exec "$CID" supervisorctl -c /etc/jfm/supervisord.conf stop rspamd > "$EVIDENCE/scanner-stop.txt" || exit 1
    timeout 40 docker exec "$CID" python3 -I /tmp/mail_flow.py scanner-down > "$EVIDENCE/scanner-down.txt" 2>&1 || exit 1
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
