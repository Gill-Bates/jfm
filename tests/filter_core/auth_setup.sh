#!/usr/bin/env bash
#
# tests/filter_core/auth_setup.sh
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

# Purpose: Inside the disposable container, install synthetic keys, zones and the loopback resolver.
set -euo pipefail

mkdir -p /tmp/jfm-auth
chmod 755 /tmp/jfm-auth
for selector in sel arcsel; do
    rspamadm dkim_keygen -d pass.example.test -s "$selector" -b 2048 -k "/tmp/jfm-auth/$selector.key" \
        > "/tmp/jfm-auth/$selector.txt"
    chown rspamd "/tmp/jfm-auth/$selector.key"
    chmod 400 "/tmp/jfm-auth/$selector.key"
done
python3 -I -c 'import sys; sys.path.insert(0, "/tmp"); import native_auth; native_auth.write_zone()'
printf 'nameserver 127.0.0.1\n' > /etc/resolv.conf
cp /tmp/fixtures/local.d/*.conf /etc/rspamd/local.d/
chmod 644 /etc/rspamd/local.d/*.conf
