#!/bin/bash
set -e
export DEBIAN_FRONTEND=noninteractive
export RUST_VERSION=stable

sudo mkdir -p /var/cache/apt/archives
mkdir -p ~/ci-cache/apt/
sudo cp -a ~/ci-cache/apt/. /var/cache/apt/archives/ 2>/dev/null || true

# Drop preinstalled third-party repos; all packages we install come from Ubuntu's base repositories.
if [ -f /etc/apt/sources.list.d/ubuntu.sources ] || [ -f /etc/apt/sources.list ]; then
     sudo find /etc/apt/sources.list.d -maxdepth 1 \( -type f -o -type l \) \
          \( -name '*.list' -o -name '*.sources' \) \
          ! -name 'ubuntu.sources' -delete
fi

# Short per-request timeout with 0 apt-level retries so mirror+file: fails over
# immediately instead of burning Retries*Timeout on a stalled cloud mirror.
APT_OPTS=(
     -o Acquire::http::Timeout=10
     -o Acquire::https::Timeout=10
     -o Acquire::Retries=0
     -o Acquire::Languages=none
)

APT_FALLBACK_MIRRORS=()
if [ "$(uname -m)" = "x86_64" ]; then
     APT_FALLBACK_MIRRORS=(
          "https://archive.ubuntu.com/ubuntu/"
          "https://mirrors.edge.kernel.org/ubuntu/"
     )
fi

APT_MIRROR_FILE=""
APT_FAILED_MIRRORS=()
APT_MIRROR_ROTATED=0

find_apt_mirror_file() {
     local src path
     for src in /etc/apt/sources.list.d/ubuntu.sources /etc/apt/sources.list; do
          [ -f "$src" ] || continue
          path=$(grep -Eo 'mirror\+file:[^[:space:]]+' "$src" | head -n1 | sed 's/^mirror+file://' || true)
          if [ -n "$path" ] && [ -f "$path" ]; then
               APT_MIRROR_FILE="$path"
               return 0
          fi
     done
}

current_primary_mirror() {
     if [ -n "$APT_MIRROR_FILE" ]; then
          awk 'NF && $1 !~ /^#/ {print $1; exit}' "$APT_MIRROR_FILE"
          return
     fi
     local src url
     for src in /etc/apt/sources.list.d/ubuntu.sources /etc/apt/sources.list; do
          [ -f "$src" ] || continue
          url=$(grep -Eo 'https?://[^[:space:]]+' "$src" | head -n1 || true)
          if [ -n "$url" ]; then
               echo "$url"
               return
          fi
     done
}

is_failed_mirror() {
     local target="${1%/}" m
     for m in "${APT_FAILED_MIRRORS[@]}"; do
          [ "$m" = "$target" ] && return 0
     done
     return 1
}

# Rotate away from the currently failing primary mirror without assuming its hostname.
rotate_apt_mirror() {
     local cur next="" line prio=1 src
     cur=$(current_primary_mirror)
     [ -n "$cur" ] && APT_FAILED_MIRRORS+=("${cur%/}")

     if [ -n "$APT_MIRROR_FILE" ]; then
          local candidates=() seen="" url
          while IFS= read -r url; do
               [ -n "$url" ] || continue
               is_failed_mirror "$url" && continue
               case " $seen " in *" ${url%/} "*) continue ;; esac
               candidates+=("$url")
               seen="$seen ${url%/}"
          done < <(awk 'NF && $1 !~ /^#/ {print $1}' "$APT_MIRROR_FILE")
          for url in "${APT_FALLBACK_MIRRORS[@]}"; do
               is_failed_mirror "$url" && continue
               case " $seen " in *" ${url%/} "*) continue ;; esac
               candidates+=("$url")
               seen="$seen ${url%/}"
          done
          [ "${#candidates[@]}" -gt 0 ] || return 1
          {
               for line in "${candidates[@]}"; do
                    printf '%s\tpriority:%d\n' "$line" "$prio"
                    prio=$((prio + 1))
               done
          } | sudo tee "$APT_MIRROR_FILE" >/dev/null
          echo "Rotated apt mirror list ($APT_MIRROR_FILE); new primary: ${candidates[0]}" >&2
          APT_MIRROR_ROTATED=1
          return 0
     fi

     for url in "${APT_FALLBACK_MIRRORS[@]}"; do
          is_failed_mirror "$url" && continue
          next="$url"
          break
     done
     [ -n "$next" ] || return 1
     for src in /etc/apt/sources.list.d/ubuntu.sources /etc/apt/sources.list; do
          [ -f "$src" ] || continue
          if [ "$src" = "/etc/apt/sources.list.d/ubuntu.sources" ]; then
               sudo sed -i -E "s#^(URIs:[[:space:]]+)https?://[^[:space:]]+#\1${next}#g" "$src"
          else
               sudo sed -i -E "s#^(deb(-src)?([[:space:]]+\[[^]]+\])?[[:space:]]+)https?://[^[:space:]]+#\1${next}#g" "$src"
          fi
     done
     echo "Switched apt sources to fallback mirror: $next" >&2
     APT_MIRROR_ROTATED=1
     return 0
}

probe_primary_mirror() {
     local primary codename
     primary=$(current_primary_mirror)
     case "$primary" in
          http://*|https://*)
               codename=$(awk -F= '$1=="VERSION_CODENAME"{gsub(/"/,"",$2); print $2; exit}' /etc/os-release 2>/dev/null || true)
               [ -n "$codename" ] || return 0
               if ! curl -fsSI --connect-timeout 3 --max-time 5 "${primary%/}/dists/${codename}/InRelease" >/dev/null 2>&1; then
                    echo "Primary apt mirror $primary failed 5s health probe; rotating" >&2
                    rotate_apt_mirror || true
               fi
               ;;
     esac
}

apt_update() {
     local attempt=1
     local max_attempts=3
     local rc=0
     while [ "$attempt" -le "$max_attempts" ]; do
          if sudo env DEBIAN_FRONTEND=noninteractive timeout --kill-after=15 60 \
               apt-get "${APT_OPTS[@]}" update; then
               return 0
          else
               rc=$?
          fi
          if [ "$attempt" -eq "$max_attempts" ]; then
               echo "apt-get update failed after $max_attempts attempts (rc=$rc)" >&2
               return "$rc"
          fi
          echo "apt-get update attempt $attempt/$max_attempts failed (rc=$rc)" >&2
          if ! rotate_apt_mirror; then
               sleep 5
          fi
          attempt=$((attempt + 1))
     done
}

# Download under a hard timeout with mirror failover (idempotent), then unpack
# offline so a stalled mirror can never leave dpkg interrupted mid-install.
apt_install() {
     local wrapper=()
     if [ "$1" = "--eatmydata" ]; then
          wrapper=(eatmydata)
          shift
     fi
     local attempt=1
     local max_attempts=3
     local timeout_secs=90
     if [ "$APT_MIRROR_ROTATED" -ne 0 ]; then
          timeout_secs=180
     fi
     local rc=0
     while [ "$attempt" -le "$max_attempts" ]; do
          if sudo env DEBIAN_FRONTEND=noninteractive timeout --kill-after=15 "$timeout_secs" \
               apt-get install --no-install-recommends --allow-unauthenticated -yy \
               --download-only \
               "${APT_OPTS[@]}" \
               -o APT::Keep-Downloaded-Packages=true \
               "$@"; then
               rc=0
               break
          else
               rc=$?
          fi
          if [ "$attempt" -eq "$max_attempts" ]; then
               echo "apt-get download failed after $max_attempts attempts (rc=$rc): $*" >&2
               return "$rc"
          fi
          echo "apt-get download attempt $attempt/$max_attempts failed (rc=$rc)" >&2
          if rotate_apt_mirror; then
               # Refresh indexes against the new mirror so version skew cannot 404.
               apt_update
          else
               sleep 5
          fi
          timeout_secs=180
          attempt=$((attempt + 1))
     done
     sudo env DEBIAN_FRONTEND=noninteractive "${wrapper[@]}" apt-get install --no-install-recommends --allow-unauthenticated -yy \
          --no-download \
          -o APT::Keep-Downloaded-Packages=true \
          "$@"
}

find_apt_mirror_file
probe_primary_mirror
apt_update

# Install eatmydata, then use it for the rest.
apt_install eatmydata

# Runtime packages needed to execute prebuilt binaries and integration tests.
TEST_PKGS=(
     git
     jq
     libpq-dev
     libsodium-dev
     libsqlite3-dev
     libssl-dev
     lowdown
     make
     net-tools
     postgresql
     python3
     python3-dev
     sudo
     tshark
     unzip
     valgrind
     wget
     wireshark-common
     zlib1g-dev
)

# Extra toolchain/lint packages only needed by build, lint, and fuzz jobs.
BUILD_PKGS=(
     autoconf
     automake
     build-essential
     clang
     cppcheck
     docbook-xml
     gettext
     gnupg
     libev-dev
     libevent-dev
     libffi-dev
     libicu-dev
     libprotobuf-c-dev
     pkg-config
     libtool
     libxml2-utils
     locales
     python3-pip
     python3-setuptools
     shellcheck
     software-properties-common
     tcl
     tclsh
     xsltproc
     systemtap-sdt-dev
)

if [ "${TEST_ONLY:-0}" = "1" ]; then
     PKGS=("${TEST_PKGS[@]}")
else
     PKGS=("${TEST_PKGS[@]}" "${BUILD_PKGS[@]}")
fi

if [ -n "${EXTRA_APT_PKGS:-}" ]; then
     read -r -a EXTRA_PKGS <<< "$EXTRA_APT_PKGS"
     PKGS+=("${EXTRA_PKGS[@]}")
fi

apt_install --eatmydata "${PKGS[@]}"

echo "tester ALL=(root) NOPASSWD:ALL" | sudo tee /etc/sudoers.d/tester
sudo chmod 0440 /etc/sudoers.d/tester

"$(dirname "$0")"/install-bitcoind.sh ~/ci-cache/

if [ "${TEST_ONLY:-0}" != "1" ]; then
     curl --proto '=https' --tlsv1.2 --connect-timeout 30 --max-time 120 --retry 3 --retry-delay 5 -sSf https://sh.rustup.rs | sh -s -- \
          -y --default-toolchain ${RUST_VERSION}
fi

uv sync --all-extras --all-groups
# required for reckless till poetry to uv migration
uv tool install poetry

# wireshark-common normally does this, but GH runners are special, so we
# do it explicitly
sudo groupadd -f wireshark
sudo chgrp wireshark /usr/bin/dumpcap
sudo chmod 750 /usr/bin/dumpcap
sudo setcap cap_net_raw,cap_net_admin=eip /usr/bin/dumpcap

# Add ourselves to the wireshark group (still need "sg wireshark..." for it to take effect)
sudo usermod -aG wireshark "$(id -nu)"

# Drop superseded .deb versions so rolling caches do not grow unboundedly.
sudo apt-get autoclean
rm -f ~/ci-cache/apt/*.deb
cp /var/cache/apt/archives/*.deb ~/ci-cache/apt/ 2>/dev/null || true
