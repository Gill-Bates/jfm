#!/usr/bin/env bash
#
# tests/poc/image/verify.sh
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Purpose: Check a built image's pinned inputs, protected content and ELF dependencies.
set -u -o pipefail

DEPENDENCIES=(docker uv mktemp rm dirname cat)
TEMP_DIR=""

usage() {
    cat <<'EOF'
Usage: bash tests/poc/image/verify.sh IMAGE
Checks the repository input digests and static rootfs, then runs image-content
checks in one network-isolated container (CPU 1, memory 512m, PIDs 128).
Requires Docker, uv, mktemp, rm and dirname. Local runs use tools/run-limited.sh.
Example: tools/run-limited.sh bash tests/poc/image/verify.sh jfm-mail:review-test
EOF
    exit 1
}

cleanup() {
    local result=$?
    if [[ -n "$TEMP_DIR" ]]; then
        rm -rf -- "$TEMP_DIR"
    fi
    return "$result"
}

main() {
    (( $# == 1 )) || usage
    [[ "$1" != -* ]] || usage
    local dependency root image
    for dependency in "${DEPENDENCIES[@]}"; do
        command -v "$dependency" >/dev/null || exit 1
    done
    root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd) || exit 1
    uv run --project "$root" --no-sync python "$root/tests/poc/image/verify_image.py" --inputs "$root" || exit 1
    image=$(docker image inspect "$1" --format '{{.Id}}') || exit 1
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    TEMP_DIR=$(mktemp -d) || exit 1
    docker run --rm -i --network none --cpus 1 --memory 512m --pids-limit 128 \
        --entrypoint python3 "$image" -I - < "$root/tests/poc/image/verify_image.py" \
        > "$TEMP_DIR/verify.log" 2>&1 || { cat "$TEMP_DIR/verify.log" >&2; exit 1; }
    printf 'Image content and linkage verified: %s\n' "$image"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
    exit 0
fi