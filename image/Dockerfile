# check=skip=InvalidDefaultArgInFrom
# BUILD_BASE is mandatory and validated by the launcher; there is no floating default.
ARG BUILD_BASE
FROM ${BUILD_BASE} AS apt-worker

# Shared by explicit lock resolution and builder installation. This stage only
# materializes the worker; it never resolves or installs packages during its build.
COPY <<'APT_WORKER' /usr/local/libexec/nodekit-apt
#!/bin/sh
# Trusted image implementation, not a manifest-supplied program. No guest builds.
set -eu
export LC_ALL=C TZ=UTC DEBIAN_FRONTEND=noninteractive
umask 022
inputs=/build-inputs
state=/apt-state

inventory() {
    dpkg-query -W -f='${Package}\t${Architecture}\t${Version}\t${db:Status-Status}\n' > "$state/raw.tsv"
    awk -F '\t' 'NF != 4 || $4 != "installed" { exit 1 } { print $1 "\t" $2 "\t" $3 }' "$state/raw.tsv" > "$state/rows.tsv"
    sort "$state/rows.tsv"
}

archives() {
    : > "$state/unsorted.tsv"
    for file in "$state/archives/"*.deb; do
        if [ ! -e "$file" ] && [ ! -L "$file" ]; then continue; fi
        test -f "$file" && test ! -L "$file"
        name=$(dpkg-deb -f "$file" Package)
        architecture=$(dpkg-deb -f "$file" Architecture)
        version=$(dpkg-deb -f "$file" Version)
        case "$name" in ''|*[!a-z0-9+.-]*) exit 1;; esac
        case "$architecture" in amd64|all) ;; *) exit 1;; esac
        case "$version" in ''|*[!a-zA-Z0-9.+:~\-]*) exit 1;; esac
        case "$version" in [0-9]*) ;; *) exit 1;; esac
        digest=$(sha256sum "$file")
        digest=${digest%% *}
        test "${#digest}" -eq 64
        case "$digest" in *[!a-f0-9]*) exit 1;; esac
        printf '%s\t%s\t%s\t%s\n' "$name" "$architecture" "$version" "$digest" >> "$state/unsorted.tsv"
    done
    sort "$state/unsorted.tsv" > "$state/archives.tsv"
}

mkdir -p "$state/archives/partial"
test "$(dpkg --print-architecture)" = amd64
grep -qx 'VERSION_CODENAME=trixie' /etc/os-release
case "${1-}" in
    resolve|acquire)
        # The launcher pins the image digest. Capture its inventory at runtime,
        # not as a second copy of all image packages in the manifest.
        inventory > "$state/base.tsv"
        # Keep Debian signature/expiry checks; verify EVERY downloaded archive
        # before installation. No snapshots or bootstrap installation exception.
        rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
        rm -rf /var/lib/apt/lists/*
        install -m 0644 "$inputs/apt.sources" /etc/apt/sources.list.d/nodekit.sources
        apt-get -o APT::Update::Error-Mode=any update
        xargs -r apt-get --download-only --yes --no-install-recommends --no-remove \
            -o Dir::Cache::archives="$state/archives" install -- < "$inputs/requests.txt"
        archives
        if [ "$1" = acquire ]; then cmp "$inputs/archives.tsv" "$state/archives.tsv"; fi
        ;;
    install)
        inventory > "$state/before-install.tsv"
        cmp "$state/base.tsv" "$state/before-install.tsv"
        archives
        cmp "$inputs/archives.tsv" "$state/archives.tsv"
        # The only permitted changes are the locked added/replaced packages.
        # No removals, unrelated upgrades, or redundant image package pins.
        awk -F '\t' '
            FILENAME == ARGV[1] { rows[$1] = $0; next }
            { row = $1 "\t" $2 "\t" $3; if (rows[$1] == row) exit 1; rows[$1] = row }
            END { for (name in rows) print rows[name] }
        ' "$state/base.tsv" "$inputs/archives.tsv" > "$state/expected-unsorted.tsv"
        sort "$state/expected-unsorted.tsv" > "$state/expected.tsv"
        printf 'path-include=/usr/share/man/*\n' > /etc/dpkg/dpkg.cfg.d/zz-nodekit-manpages
        # Preserve APT cache filenames; request every locked version, not just
        # the roots. The caller also removes networking for this phase.
        xargs -r apt-get --no-download --yes --no-install-recommends --no-remove \
            -o Dir::Cache::archives="$state/archives" install -- < "$inputs/requests.txt"
        inventory > "$state/final.tsv"
        cmp "$state/expected.tsv" "$state/final.tsv"
        mkdir -p /usr/local/share/nodekit
        install -m 0644 "$state/base.tsv" /usr/local/share/nodekit/base-packages.tsv
        install -m 0644 "$state/final.tsv" /usr/local/share/nodekit/build-packages.tsv
        install -m 0644 "$inputs/apt-lock.sha256" /usr/local/share/nodekit/apt-lock.sha256
        ;;
    *) echo 'invalid APT worker operation' >&2; exit 1;;
esac
APT_WORKER

FROM apt-worker AS builder
COPY apt.sources requests.txt archives.tsv apt-lock.sha256 /build-inputs/

# BUILD_BASE is the digest-pinned buildpack image, including GCC/common tools.
# Verify the added/replaced package lock before ANY installation. No snapshots,
# implicit lock updates, or unverified bootstrap packages.
RUN /bin/sh /usr/local/libexec/nodekit-apt acquire
RUN --network=none /bin/sh /usr/local/libexec/nodekit-apt install
RUN rm -rf /usr/local/libexec/nodekit-apt /build-inputs /apt-state /var/lib/apt/lists/*

ARG RUST_VERSION
ARG RUST_HOST
ARG RUST_SHA256

RUN set -eu; \
    test -n "$RUST_VERSION"; \
    test -n "$RUST_HOST"; \
    test -n "$RUST_SHA256"; \
    archive="rust-${RUST_VERSION}-${RUST_HOST}"; \
    curl --fail --silent --show-error --location \
        --proto '=https' --proto-redir '=https' \
        --connect-timeout 20 --max-time 900 --retry 2 \
        "https://static.rust-lang.org/dist/${archive}.tar.xz" \
        --output /tmp/rust.tar.xz; \
    printf '%s  %s\n' "$RUST_SHA256" /tmp/rust.tar.xz | sha256sum --check -; \
    tar -xJf /tmp/rust.tar.xz --no-same-owner -C /tmp; \
    "/tmp/${archive}/install.sh" \
        --prefix=/opt/rust \
        --components="rustc,cargo,rust-std-${RUST_HOST}" \
        --disable-ldconfig; \
    actual="$(/opt/rust/bin/rustc --version | cut -d ' ' -f 2)"; \
    test "$actual" = "$RUST_VERSION"; \
    rm -rf /tmp/rust.tar.xz "/tmp/${archive}"

ENV PATH="/opt/rust/bin:${PATH}" \
    CARGO_HOME=/cargo \
    CARGO_TARGET_DIR=/target \
    HOME=/tmp \
    LC_ALL=C \
    TZ=UTC

WORKDIR /work

CMD ["cargo", "run", "--locked", "--release", "-p", "image", "--", "--internal-build"]
