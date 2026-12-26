# syntax=docker/dockerfile:1
#
# docker/Dockerfile
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#
# Both digests must equal docker/engine-artifacts.json; tests/poc/image/verify.sh checks it.
ARG PYTHON_BASE=python:3.14.11-slim-trixie@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0
ARG VALKEY_IMAGE=valkey/valkey:9.2.2-trixie@sha256:4f4df4329a2987d49cc51196136f523cbba2f8bd331cca23a7d85ca058e2d28d

# Replaced by --build-context wheels=<checked-artifact>; never compile private source here.
FROM scratch AS wheels

FROM --platform=$BUILDPLATFORM ${PYTHON_BASE} AS fetch-base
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

FROM fetch-base AS fetch-clamav-source
RUN python /lock/fetch.py /lock/engine-artifacts.json clamav source /src

FROM fetch-base AS fetch-clamav-notices
RUN --mount=type=bind,from=fetch-clamav-source,source=/src,target=/src python - <<'PY'
import json
import tarfile
from pathlib import Path

entry = json.loads(Path('/lock/engine-artifacts.json').read_text())['engines']['clamav']
source = entry['artifacts']['source']
root = f"clamav-{entry['version']}"
with tarfile.open(f'/src/{root}.tar.gz', 'r:gz') as archive:
    members = archive.getmembers()
    for name in entry['notice_files']:
        matches = [member for member in members if member.name == f'{root}/{name}']
        if len(matches) != 1 or not matches[0].isfile() or not 0 < matches[0].size <= 1048576:
            raise ValueError(f'Invalid ClamAV notice: {name}')
        target = Path('/notices') / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(archive.extractfile(matches[0]).read())
Path('/notices/SOURCE').write_text(
    f"ClamAV {entry['version']} upstream source (not included in this image):\n"
    f"{source['url']}\nSHA-256: {source['sha256']}\nRevision: {entry['source_revision']}\n"
    'This reference is not a written offer to provide corresponding source.\n'
)
PY

FROM fetch-base AS fetch-supervisor
RUN python /lock/fetch.py /lock/engine-artifacts.json supervisor any /out

FROM fetch-base AS fetch-age
ARG TARGETARCH
RUN python /lock/fetch.py /lock/engine-artifacts.json age "$TARGETARCH" /src
RUN python - <<'PY'
import hashlib
import json
import os
import tarfile
from pathlib import Path

entry = json.loads(Path('/lock/engine-artifacts.json').read_text())['runtime_tools']['age']
architecture = os.environ['TARGETARCH']
machine = {'amd64': 62, 'arm64': 183}[architecture]
artifact = entry['artifacts'][architecture]
source = Path(f"/src/age-v{entry['version']}-linux-{architecture}.tar.gz")
with source.open('rb') as stream:
    if source.stat().st_size != artifact['size'] or hashlib.file_digest(stream, 'sha256').hexdigest() != artifact['sha256']:
        raise ValueError('Invalid age archive size or SHA-256')
names = {
    'age', 'age/age', 'age/age-keygen', 'age/LICENSE', 'age/age-inspect',
    'age/age-plugin-tag', 'age/age-plugin-pq', 'age/age-plugin-batchpass', 'age/age-plugin-tagpq',
}
outputs = {'age/age': '/out/bin/age', 'age/age-keygen': '/out/bin/age-keygen', 'age/LICENSE': '/out/doc/LICENSE'}
with tarfile.open(source, 'r:gz') as archive:
    members = {}
    total = 0
    for member in archive:
        if len(members) >= len(names) or member.name not in names or member.name in members:
            raise ValueError('Invalid age archive member name or count')
        limit = 65536 if member.name == 'age/LICENSE' else 16777216
        valid_type = member.type == tarfile.DIRTYPE if member.name == 'age' else member.type == tarfile.REGTYPE
        valid_size = member.size == 0 if member.name == 'age' else 0 < member.size <= limit
        if not valid_type or not valid_size or member.issparse() or member.linkname or member.mode & 0o7000:
            raise ValueError('Invalid age archive member type, size or mode')
        total += member.size
        if total > 67108864:
            raise ValueError('Invalid age archive expanded size')
        members[member.name] = member
    if set(members) != names:
        raise ValueError('Missing age archive member')
    content = {}
    for name in outputs:
        with archive.extractfile(members[name]) as stream:
            data = stream.read(members[name].size + 1)
        if len(data) != members[name].size:
            raise ValueError('Invalid age archive member content')
        if name != 'age/LICENSE':
            if len(data) < 64 or data[:7] != b'\x7fELF\x02\x01\x01' or int.from_bytes(data[18:20], 'little') != machine:
                raise ValueError('Invalid age binary ELF architecture')
        content[name] = data
    for directory in ('/out', '/out/bin', '/out/doc'):
        path = Path(directory)
        path.mkdir(parents=True, exist_ok=True)
        path.chmod(0o755)
    for name, target in outputs.items():
        path = Path(target)
        path.write_bytes(content[name])
        path.chmod(0o444 if name == 'age/LICENSE' else 0o755)
PY

FROM ${PYTHON_BASE} AS manager-wheels
COPY docker/manager-requirements.txt /lock/manager-requirements.txt
RUN PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_ROOT_USER_ACTION=ignore \
    pip download --require-hashes --only-binary=:all: --no-deps \
    -r /lock/manager-requirements.txt --dest /out

# The ACME client has its own directory, so the manager cannot import it. No venv: its links fail the image check.
FROM ${PYTHON_BASE} AS certificate-env
COPY docker/certificate-requirements.txt /lock/certificate-requirements.txt
RUN --mount=type=bind,from=wheels,target=/tmp/private-artifact \
    --mount=type=bind,source=tools/private_wheels.py,target=/tmp/private_wheels.py \
    --mount=type=bind,source=uv.lock,target=/tmp/uv.lock \
    set -eu; export PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_ROOT_USER_ACTION=ignore; \
    pip install --require-hashes --only-binary=:all: --no-deps --no-compile --target /opt/jfm/cert-lib \
        -r /lock/certificate-requirements.txt; \
    python /tmp/private_wheels.py --lock /tmp/uv.lock verify /tmp/private-artifact > /dev/null; \
    python /tmp/private_wheels.py --lock /tmp/uv.lock expected | grep '^gillbates-acme-client==' > /tmp/private-expected; \
    pip install --no-deps --no-index --no-compile --target /opt/jfm/cert-lib \
        /tmp/private-artifact/wheels/gillbates_acme_client-*.whl; \
    python /tmp/private-artifact/checker/check_private_packages.py tree /opt/jfm/cert-lib \
        --expected /tmp/private-expected --local-wheel-prefix file:///tmp/private-artifact/wheels/; \
    PYTHONPATH=/opt/jfm/cert-lib python /tmp/private_wheels.py imports /opt/jfm/cert-lib; \
    PYTHONPATH=/opt/jfm/cert-lib pip check; \
    rm /tmp/private-expected; \
    rm -rf /opt/jfm/cert-lib/bin

FROM fetch-base AS fetch-dovecot
RUN python /lock/fetch.py /lock/engine-artifacts.json dovecot source /src \
    && python /lock/fetch.py /lock/engine-artifacts.json pigeonhole source /src

FROM fetch-base AS fetch-valkey-notices
RUN python -c 'import json,sys; from pathlib import Path; sys.path.insert(0,"/lock"); from fetch import download; item=json.loads(Path("/lock/engine-artifacts.json").read_text())["engines"]["valkey"]["fallback_source_build"]["artifact"]; download(item["url"],item["size"],item["sha256"],Path("/src"))' \
    && tar -xzf /src/*.tar.gz -C /src \
    && install -d /notices \
    && cp /src/valkey-*/COPYING /notices/ \
    && cp -r /src/valkey-*/LICENSES /notices/ \
    && cp /src/valkey-*/deps/jemalloc/COPYING /notices/jemalloc-COPYING

FROM ${PYTHON_BASE} AS debian-base
# The mirror is mutable; share the upgrade result, and verify linked package versions below.
RUN set -eu; export DEBIAN_FRONTEND=noninteractive; \
    printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d; chmod 755 /usr/sbin/policy-rc.d; \
    apt-get update; apt-get upgrade -y; rm -rf /var/lib/apt/lists/* /usr/sbin/policy-rc.d

FROM debian-base AS dovecot-build
RUN export DEBIAN_FRONTEND=noninteractive; apt-get update \
    && apt-get install -y --no-install-recommends \
        g++ gcc libbz2-dev libcap-dev libicu-dev liblz4-dev liblzma-dev libpcre2-dev \
        libsodium-dev libsqlite3-dev libssl-dev libzstd-dev make pkg-config zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*
COPY --from=fetch-dovecot /src /src
RUN set -eu; \
    trap 'result=$?; if [ "$result" -ne 0 ]; then for f in /tmp/*configure.log /tmp/make.log /tmp/install.log; do if [ -f "$f" ]; then printf "=== %s ===\n" "$f" >&2; tail -n 50 "$f" >&2; fi; done; fi; exit "$result"' EXIT; \
    cd /src; \
    tar -xzf dovecot-2.*.tar.gz; \
    tar -xzf dovecot-pigeonhole-*.tar.gz; \
    cd /src/dovecot-2.*/; \
    ./configure --prefix=/usr --sysconfdir=/etc --localstatedir=/var --libexecdir=/usr/libexec \
        --with-sqlite --with-sodium --without-ldap --without-gssapi --disable-static \
        > /tmp/dovecot-configure.log 2>&1; \
    make -j"$(nproc)" > /tmp/make.log 2>&1; \
    make install > /tmp/install.log 2>&1; \
    make install DESTDIR=/out >> /tmp/install.log 2>&1; \
    cd /src/dovecot-pigeonhole-*/; \
    ./configure --prefix=/usr --sysconfdir=/etc --localstatedir=/var --libexecdir=/usr/libexec \
        --with-dovecot=/usr/lib/dovecot > /tmp/pigeonhole-configure.log 2>&1; \
    make -j"$(nproc)" >> /tmp/make.log 2>&1; \
    make install DESTDIR=/out >> /tmp/install.log 2>&1; \
    install -d /out/usr/share/jfm/build /out/usr/share/doc/dovecot /out/usr/share/doc/pigeonhole; \
    cp /tmp/dovecot-configure.log /tmp/pigeonhole-configure.log /out/usr/share/jfm/build/; \
    cp /src/dovecot-2.*/COPYING* /out/usr/share/doc/dovecot/; \
    cp /src/dovecot-pigeonhole-*/COPYING* /out/usr/share/doc/pigeonhole/; \
    dpkg-query -W -f '${Package} ${Version}\n' libc6 libcap2 libssl3t64 libsqlite3-0 libicu76 libsodium23 \
        libpcre2-32-0 libbz2-1.0 liblz4-1 liblzma5 libzstd1 zlib1g > /out/usr/share/jfm/build/linked-packages.txt; \
    rm -rf /out/usr/include /out/usr/share/man; \
    find /out -name '*.la' -delete; \
    find /out -type f \( -name '*.so*' -o -path '*/bin/*' -o -path '*/sbin/*' -o -path '*/libexec/*' \) \
        -exec sh -c 'for f; do strip --strip-unneeded "$f" 2>/dev/null || true; done' sh {} +; \
    trap - EXIT

FROM ${VALKEY_IMAGE} AS valkey

FROM debian-base AS runtime
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
# Product identities are pinned; Rspamd also installs its unused vendor _rspamd account.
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
    add unbound 10032; \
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
        libzstd1 zlib1g openssl unbound dns-root-data /tmp/kumomta/*.deb /tmp/rspamd/*.deb /tmp/clamav/*.deb; \
    dpkg-query -W -f '${Package} ${Version}\n' > /usr/share/jfm-packages.txt; \
    rm -rf /var/lib/apt/lists/* /usr/sbin/policy-rc.d /usr/local/include/clam* /var/log/apt/*
RUN --mount=type=bind,from=fetch-supervisor,source=/out,target=/tmp/supervisor \
    --mount=type=bind,from=manager-wheels,source=/out,target=/tmp/manager-wheels \
    --mount=type=bind,from=manager-wheels,source=/lock/manager-requirements.txt,target=/tmp/manager-requirements.txt \
    --mount=type=bind,from=wheels,target=/tmp/private-artifact \
    --mount=type=bind,source=tools/private_wheels.py,target=/tmp/private_wheels.py \
    --mount=type=bind,source=uv.lock,target=/tmp/uv.lock \
    set -eu; export PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_ROOT_USER_ACTION=ignore; \
    pip install --no-deps --no-index /tmp/supervisor/*.whl; \
    pip install --no-deps --no-index --require-hashes \
        --find-links=/tmp/manager-wheels -r /tmp/manager-requirements.txt; \
    python /tmp/private_wheels.py --lock /tmp/uv.lock verify /tmp/private-artifact > /tmp/private-paths; \
    python /tmp/private_wheels.py --lock /tmp/uv.lock expected > /tmp/private-expected; \
    python /tmp/private-artifact/checker/check_private_packages.py wheels /tmp/private-artifact/wheels \
        --expected /tmp/private-expected; \
    grep -v '/gillbates_acme_client-' /tmp/private-paths \
        | xargs -r pip install --no-deps --no-index --no-compile; \
    sed -i '/^gillbates-acme-client==/d' /tmp/private-expected; \
    pip check; \
    site=$(python -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])'); \
    python /tmp/private-artifact/checker/check_private_packages.py tree "$site" --expected /tmp/private-expected \
        --local-wheel-prefix file:///tmp/private-artifact/wheels/; \
    python /tmp/private_wheels.py imports "$site"; \
    python -c 'import gillbates_sqlite_toolkit'; \
    rm -f /tmp/private-paths /tmp/private-expected; \
    pip uninstall -y pip
COPY --from=dovecot-build /out/ /
COPY --from=certificate-env /opt/jfm/cert-lib /opt/jfm/cert-lib
COPY --from=valkey /usr/local/bin/valkey-server /usr/local/bin/valkey-cli \
    /usr/local/bin/valkey-check-rdb /usr/local/bin/valkey-check-aof /usr/local/bin/
COPY --from=valkey /usr/local/valkey.spdx.json /usr/share/doc/valkey/valkey.spdx.json
COPY --from=fetch-valkey-notices /notices/ /usr/share/doc/valkey/
COPY --from=fetch-clamav-notices /notices/ /usr/share/doc/clamav/
COPY --from=fetch-age --chmod=0755 /out/bin/age /out/bin/age-keygen /usr/local/bin/
COPY --from=fetch-age /out/doc/ /usr/share/doc/age/
COPY --chmod=0444 docker/engine-artifacts.json /usr/share/jfm/engine-artifacts.json
# Static rootfs is public configuration only: normalize checkout modes, never copy secrets here.
COPY --chmod=u=rwX,go=rX docker/rootfs/etc/ /etc/
COPY --chmod=u=rwX,go=rX docker/rootfs/usr/ /usr/
RUN set -eu; \
    ldconfig; \
    while read -r package version; do \
        actual=$(dpkg-query -W -f '${Version}' "$package"); \
        [ "$actual" = "$version" ] || { printf 'Linked library package mismatch: %s build=%s runtime=%s\n' "$package" "$version" "$actual" >&2; exit 1; }; \
    done < /usr/share/jfm/build/linked-packages.txt; \
    chmod 755 /usr/local/sbin/jfm-start /usr/local/sbin/jfm-health /usr/local/sbin/jfm-clamd /usr/local/sbin/jfm-rspamd
COPY --chmod=u=rwX,go=rX app/ /opt/jfm/app/
ENTRYPOINT ["/usr/local/sbin/jfm-start"]
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD ["/usr/local/sbin/jfm-health"]
STOPSIGNAL SIGTERM
