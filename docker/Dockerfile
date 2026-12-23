# syntax=docker/dockerfile:1
#
# docker/Dockerfile
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#
# Both digests must equal docker/engine-artifacts.json; tests/poc/image/verify.sh checks it.
ARG PYTHON_BASE=python@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0
ARG VALKEY_IMAGE=valkey/valkey@sha256:4f4df4329a2987d49cc51196136f523cbba2f8bd331cca23a7d85ca058e2d28d

FROM ${PYTHON_BASE} AS fetch-base
COPY docker/fetch.py docker/engine-artifacts.json /lock/

FROM fetch-base AS fetch-kumomta
ARG TARGETARCH
RUN python /lock/fetch.py /lock/engine-artifacts.json kumomta "$TARGETARCH" /out

FROM fetch-base AS fetch-rspamd
ARG TARGETARCH
RUN python /lock/fetch.py /lock/engine-artifacts.json rspamd "$TARGETARCH" /out

FROM fetch-base AS fetch-clamav
ARG TARGETARCH
RUN python /lock/fetch.py /lock/engine-artifacts.json clamav "$TARGETARCH" /out

FROM fetch-base AS fetch-supervisor
RUN python /lock/fetch.py /lock/engine-artifacts.json supervisor any /out

FROM fetch-base AS manager-wheels
COPY docker/manager-requirements.txt /lock/manager-requirements.txt
RUN pip download --require-hashes --only-binary=:all: --no-deps \
    -r /lock/manager-requirements.txt --dest /out

FROM fetch-base AS fetch-dovecot
RUN python /lock/fetch.py /lock/engine-artifacts.json dovecot source /src \
    && python /lock/fetch.py /lock/engine-artifacts.json pigeonhole source /src

FROM ${PYTHON_BASE} AS dovecot-build
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends \
        g++ gcc libbz2-dev libcap-dev libicu-dev liblz4-dev liblzma-dev libpcre2-dev \
        libsodium-dev libsqlite3-dev libssl-dev libzstd-dev make pkg-config zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*
COPY --from=fetch-dovecot /src /src
RUN set -eu; \
    cd /src; \
    tar -xzf dovecot-2.*.tar.gz; \
    tar -xzf dovecot-pigeonhole-*.tar.gz; \
    cd /src/dovecot-2.*/; \
    ./configure --prefix=/usr --sysconfdir=/etc --localstatedir=/var --libexecdir=/usr/libexec \
        --with-sqlite --with-sodium --without-ldap --without-gssapi --disable-static \
        > /tmp/dovecot-configure.log; \
    make -j"$(nproc)" > /tmp/make.log; \
    make install > /tmp/install.log; \
    make install DESTDIR=/out >> /tmp/install.log; \
    cd /src/dovecot-pigeonhole-*/; \
    ./configure --prefix=/usr --sysconfdir=/etc --localstatedir=/var --libexecdir=/usr/libexec \
        --with-dovecot=/usr/lib/dovecot > /tmp/pigeonhole-configure.log; \
    make -j"$(nproc)" >> /tmp/make.log; \
    make install DESTDIR=/out >> /tmp/install.log; \
    install -d /out/usr/share/jfm/build /out/usr/share/doc/dovecot /out/usr/share/doc/pigeonhole; \
    cp /tmp/dovecot-configure.log /tmp/pigeonhole-configure.log /out/usr/share/jfm/build/; \
    cp /src/dovecot-2.*/COPYING* /out/usr/share/doc/dovecot/; \
    cp /src/dovecot-pigeonhole-*/COPYING* /out/usr/share/doc/pigeonhole/; \
    rm -rf /out/usr/include; \
    find /out -name '*.la' -delete; \
    find /out -type f \( -name '*.so*' -o -path '*/bin/*' -o -path '*/sbin/*' -o -path '*/libexec/*' \) \
        -exec sh -c 'for f; do strip --strip-unneeded "$f" 2>/dev/null || true; done' sh {} +

FROM ${VALKEY_IMAGE} AS valkey

FROM ${PYTHON_BASE} AS runtime
# Pinned identities come first, so vendor package scripts find and keep them.
RUN set -eu; \
    for g in g-broker:11001 g-quarantine:11002 g-filter:11003 g-doveadm:11004 g-valkey:11005 \
             g-proj-rspamd:11006 g-lmtp:11007 g-auth:11008 g-scan:11009 g-tls-smtp:11010 \
             g-proj-kumo:11011 g-proj-dovecot:11012 g-tls-imap:11013 g-clamd:11014 g-dkim:11015; do \
        groupadd --gid "${g#*:}" "${g%:*}"; \
    done; \
    add() { \
        groupadd --gid "$2" "$1"; \
        useradd --uid "$2" --gid "$2" --no-create-home --home-dir /nonexistent \
            --shell /usr/sbin/nologin ${3:+--groups "$3"} "$1"; \
    }; \
    add jfm-manager 10001 g-broker,g-quarantine,g-filter,g-doveadm; \
    add jfm-cert 10002 g-broker; \
    add jfm-quarantine 10003 g-quarantine,g-filter; \
    add jfm-filter 10004 g-filter,g-valkey,g-proj-rspamd; \
    add jfm-backup 10005 g-valkey; \
    add jfm-build 10006; \
    add jfm-bridge 10007 g-auth; \
    add kumod 10010 g-lmtp,g-auth,g-scan,g-quarantine,g-tls-smtp,g-proj-kumo; \
    add vmail 10020 g-proj-dovecot; \
    add dovecot 10021 g-tls-imap,g-proj-dovecot; \
    add dovenull 10022 g-tls-imap; \
    add rspamd 10030 g-scan,g-valkey,g-clamd,g-dkim,g-proj-rspamd; \
    add valkey 10031 g-valkey; \
    add clamav 10040 g-clamd
RUN --mount=type=bind,from=fetch-kumomta,source=/out,target=/tmp/kumomta \
    --mount=type=bind,from=fetch-rspamd,source=/out,target=/tmp/rspamd \
    --mount=type=bind,from=fetch-clamav,source=/out,target=/tmp/clamav \
    set -eu; \
    export DEBIAN_FRONTEND=noninteractive; \
    printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d; chmod 755 /usr/sbin/policy-rc.d; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        libbz2-1.0 libcap2 libicu76 liblz4-1 liblzma5 libpcre2-8-0 libpcre2-32-0 libsodium23 libsqlite3-0 \
        libzstd1 zlib1g /tmp/kumomta/*.deb /tmp/rspamd/*.deb /tmp/clamav/*.deb; \
    ldconfig; \
    dpkg-query -W -f '${Package} ${Version}\n' > /usr/share/jfm-packages.txt; \
    rm -rf /var/lib/apt/lists/* /usr/sbin/policy-rc.d /usr/local/include/clam* /var/log/apt/*
RUN --mount=type=bind,from=fetch-supervisor,source=/out,target=/tmp/supervisor \
    --mount=type=bind,from=manager-wheels,source=/out,target=/tmp/manager-wheels \
    --mount=type=bind,from=manager-wheels,source=/lock/manager-requirements.txt,target=/tmp/manager-requirements.txt \
    PIP_NO_CACHE_DIR=1 pip install --no-deps --no-index /tmp/supervisor/*.whl \
    && PIP_NO_CACHE_DIR=1 pip install --no-deps --no-index --require-hashes \
        --find-links=/tmp/manager-wheels -r /tmp/manager-requirements.txt \
    && pip uninstall -y pip
COPY --from=dovecot-build /out/ /
COPY --from=valkey /usr/local/bin/valkey-server /usr/local/bin/valkey-cli \
    /usr/local/bin/valkey-check-rdb /usr/local/bin/valkey-check-aof /usr/local/bin/
COPY docker/engine-artifacts.json /usr/share/jfm/engine-artifacts.json
COPY --chmod=u=rwX,go=rX docker/rootfs/ /
COPY --chmod=u=rwX,go=rX runtime/broker/ /opt/jfm/runtime/broker/
COPY --chmod=u=rwX,go=rX management/ /opt/jfm/management/
RUN set -eu; \
    ldconfig; \
    chmod 755 /usr/local/sbin/jfm-start /usr/local/sbin/jfm-health
ENTRYPOINT ["/usr/local/sbin/jfm-start"]
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD ["/usr/local/sbin/jfm-health"]
STOPSIGNAL SIGTERM
