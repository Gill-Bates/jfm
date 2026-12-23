#!/usr/bin/env bash
#
# tests/broker/container/run.sh
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Usage: tests/broker/container/run.sh IMAGE — checks the broker the image contains; build the image first.
set -euo pipefail

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)"

exec timeout 300 docker run --rm --name "jfm-broker-boundary-$$" --network none \
    --cpus 2 --memory 1g --pids-limit 256 \
    --security-opt no-new-privileges:true --cap-drop ALL \
    --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add FSETID --cap-add KILL \
    --cap-add NET_BIND_SERVICE --cap-add SETGID --cap-add SETUID --cap-add SYS_CHROOT \
    --tmpfs /var/lib/jfm/staging:size=64m,nr_inodes=4096,mode=0755,nosuid,nodev,noexec \
    -v "$root/tests/broker/container:/opt/jfm-test:ro" \
    --entrypoint /usr/local/bin/python3 \
    "${1:?usage: run.sh IMAGE}" -I -B /opt/jfm-test/check_image.py
