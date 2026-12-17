# The default sandbox image: Python 3.12 with pytest, and Node 22 (npm, npx, corepack), on Debian bookworm with git,
# curl, sudo and E2B's user-facing tools (iproute2 for ss, procps, jq, socat, less, iputils-ping; the same list built
# templates get), the kernel's own tools a container runtime or a FUSE file system needs (iptables, in its nft and
# legacy forms, fuse3 for fusermount3, and fuse-overlayfs), and E2B's default account: `user` (uid 1000, home
# /home/user, bash), in the sudo group (27) with passwordless sudo. Docker is not in it: the `docker` template has it.
# Every input is pinned (base images by digest, Debian packages by snapshot date), so a rebuild installs the same
# software (pip packages are pinned by version). To update, change the pins together and bump "version" in
# image.json. The snapshot serves the build only: the image's own apt sources are Debian's live mirrors, since a
# snapshot's Release files expire and a sandbox's `apt-get update` would fail on them.
FROM public.ecr.aws/docker/library/node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb AS node

FROM public.ecr.aws/docker/library/python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
ARG DEBIAN_SNAPSHOT=20261201T000000Z
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN set -eux; \
    ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm; \
    ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx; \
    ln -s ../lib/node_modules/corepack/dist/corepack.js /usr/local/bin/corepack; \
    printf '%s\n' \
      'Types: deb' "URIs: http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}" \
      'Suites: bookworm bookworm-updates' 'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg' '' \
      'Types: deb' "URIs: http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}" \
      'Suites: bookworm-security' 'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg' \
      > /etc/apt/sources.list.d/debian.sources; \
    apt-get -o Acquire::Check-Valid-Until=false -o Acquire::Retries=5 update; \
    apt-get install -y --no-install-recommends git curl ca-certificates sudo \
      iproute2 procps jq socat less iputils-ping iptables fuse3 fuse-overlayfs; \
    useradd -m -u 1000 -U -s /bin/bash -G sudo user; \
    printf '%s\n' 'user ALL=(ALL:ALL) NOPASSWD:ALL' '%sudo ALL=(ALL:ALL) NOPASSWD:ALL' > /etc/sudoers.d/90-sandbox-user; \
    chmod 0440 /etc/sudoers.d/90-sandbox-user; \
    visudo -c; \
    test "$(id -u user):$(id -g user):$(getent group sudo | cut -d: -f3)" = 1000:1000:27; \
    pip install --no-cache-dir --disable-pip-version-check \
      pytest==8.3.4 pluggy==1.5.0 iniconfig==2.0.0 packaging==24.2; \
    rm -rf /var/lib/apt/lists/* /root/.npm; \
    printf '%s\n' \
      'Types: deb' 'URIs: http://deb.debian.org/debian' \
      'Suites: bookworm bookworm-updates' 'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg' '' \
      'Types: deb' 'URIs: http://deb.debian.org/debian-security' \
      'Suites: bookworm-security' 'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg' \
      > /etc/apt/sources.list.d/debian.sources; \
    grep -q 'URIs: http://deb.debian.org/debian-security' /etc/apt/sources.list.d/debian.sources; \
    test "$(grep -c snapshot.debian.org /etc/apt/sources.list.d/debian.sources)" = 0; \
    node --version; npm --version; python3 --version; python3 -m pytest --version; git --version; \
    su user -c 'sudo -n true && ss -ltn >/dev/null && jq --version && socat -V >/dev/null && ping -V && less --version'; \
    iptables-nft --version; iptables-legacy --version; fusermount3 --version; fuse-overlayfs --version
LABEL org.opencontainers.image.title="sandbox-default" \
      org.opencontainers.image.description="Default sandbox image: Python 3.12, Node 22, E2B's tools and a sudo user"
