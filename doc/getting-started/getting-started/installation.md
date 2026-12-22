---
title: Installation
slug: installation
content:
  excerpt: >-
    Core lightning is available on many platforms and environments. Learn how to install on your preferred platform.
privacy:
  view: public
---
# Binaries

If you're on Ubuntu, you need to install bitcoind:
```shell
sudo apt-get install -y software-properties-common
sudo snap install bitcoin-core
sudo snap refresh --hold bitcoin-core	# To prevent automated update of bitcoin-core
sudo ln -s /snap/bitcoin-core/current/bin/bitcoin{d,-cli} /usr/local/bin/
```

Then you can fetch a pre-compiled binary from the [releases](https://github.com/ElementsProject/lightning/releases) page on GitHub. There is **one binary tarball per architecture**, not one per distribution: the binaries are statically linked, so the same tarball works on any Linux distribution.

| Tarball | Architecture | Requires |
|---|---|---|
| `clightning-<version>-static-amd64.tar.xz` | x86-64 | any Linux |
| `clightning-<version>-static-arm64.tar.xz` | AArch64 (`arm64`) | any Linux, ARMv8-A or newer — Raspberry Pi 3, 4, 5 |
| `clightning-<version>-static-armhf.tar.xz` | 32-bit ARM (`armhf`) | any Linux, ARMv7-A hard-float or newer — Raspberry Pi 2 and newer, **not** Pi 1 / Zero / Zero W |

Unsure which one you want? `dpkg --print-architecture`, or `uname -m` (`x86_64` → amd64, `aarch64` → arm64, `armv7l` → armhf). On a Raspberry Pi 3, 4 or 5 prefer `arm64` even if your userland is 32-bit, since the hardware is ARMv8.

Normally these binaries are extracted into `/usr/local`:
```shell
sudo rm -R /usr/local/libexec/c-lightning/plugins # If you are upgrading run this first to avoid plugin conflicts
sudo tar -xvf clightning-<version>-static-<arch>.tar.xz -C /usr/local --strip-components=2
```

Both sqlite and PostgreSQL support are built in, and the binaries need no libraries from your distribution — not even a libc.

If you're on an OS other than Linux, or on 32-bit ARM older than ARMv7, you can compile the source by following the instructions from [Installing from Source](doc:installation#installing-from-source).

# Docker

To install the Docker image for the latest stable release:
```shell
docker pull elementsproject/lightningd:latest
```

To install for a specific version, for example, v26.06.6:
```shell
docker pull elementsproject/lightningd:v26.06.6
```

To run the Docker container:
```shell
docker run --rm --init -v /path/on/host/lightning-data:/root/.lightning -p 9735:9735 -p 9835:9835 lightningd
```

See all of the docker images for Core Lightning on [Docker Hub](https://hub.docker.com/r/elementsproject/lightningd/tags).

# Third-party apps

For a GUI experience, you can install and use Core Lightning via a variety of third-party applications such as [Ride the Lightning](https://www.ridethelightning.info/), [Umbrel](https://getumbrel.com/), [BTCPayServer](https://btcpayserver.org/), [Raspiblitz](https://raspiblitz.org/), and [Start9](https://start9.com/).

Core Lightning is also available on nixOS via the [nix-bitcoin](https://github.com/fort-nix/nix-bitcoin/) project.

# Installing from source

To build Core Lightning in a reproducible way, follow the steps at [Reproducible builds for Core Lightning](doc:repro).

## Library Requirements

You will need several development libraries:

- libsqlite3: for database support.
- zlib: for compression routines.

For actually doing development and running the tests, you will also need:

- pip3: to install python-bitcoinlib
- valgrind: for extra debugging checks

You will also need a version of bitcoind with segregated witness and `estimatesmartfee` with `ECONOMICAL` mode support. Version 25.0 or above should work.

## To Build on Ubuntu

OS version: Ubuntu 22.04 or above

Get dependencies:
```shell
sudo apt update
sudo apt install -y \
  curl autoconf jq libsecp256k1-dev libsodium-dev automake build-essential git libtool libsqlite3-dev libffi-dev python3 python3-pip net-tools zlib1g-dev gettext libssl-dev lowdown python3-mako
curl -LsSf https://astral.sh/uv/install.sh | sh
```
If installation halts on tzdata configuration, finish the setup of your OS and try again.

After installing uv, restart your shell or run `source ~/.local/bin/env` to ensure `uv` is in your PATH.

If you don't have Bitcoin installed locally you'll need to install that as well. It's now available via [snapd](https://snapcraft.io/bitcoin-core).
```shell
sudo apt install snapd
sudo snap install bitcoin-core
# Snap does some weird things with binary names; you'll
# want to add a link to them so everything works as expected
sudo ln -s /snap/bitcoin-core/current/bin/bitcoin{d,-cli} /usr/local/bin/
```

Clone lightning:
```shell
git clone https://github.com/ElementsProject/lightning.git
cd lightning
```

Checkout a release tag (optional):
```shell
git checkout v26.12
```
> 📘
>
> Note that docs are valid for the commit they are checked out with. If you checkout a release tag that had a different version of this document, please refer to that instead.

For development or running tests, get additional dependencies:
```shell
sudo apt install -y valgrind libpq-dev shellcheck cppcheck
```

If you want to build the Rust plugins (cln-grpc, clnrest, cln-bip353 and wss-proxy) make sure that you have Rust 1.85+ installed (included on Ubuntu 25.10 or higher):
```shell
sudo apt install -y cargo rustfmt
```

> 📘
>
> For Ubuntu <25.10, all details about installing Rust can be found at https://rustup.rs/.


There are two ways to build core lightning, and this depends on how you want use it.

To build CLN for production:
```shell
uv sync --all-extras --all-groups --frozen
./configure
RUST_PROFILE=release uv run make
sudo RUST_PROFILE=release make install
```

> 📘
>
> If you want to disable Rust because you don't need it or its plugins (cln-grpc, clnrest, cln-bip353 or wss-proxy), you can use `./configure --disable-rust`.

To build CLN for development:
```shell
uv sync --all-extras --all-groups --frozen
./configure
uv run make
uv run make check VALGRIND=0
```

Optionally, add `-j$(nproc)` after `make` to speed up compilation. (e.g. `make -j$(nproc)`)

Running lightning:
```shell
bitcoind &
./lightningd/lightningd &
./cli/lightning-cli help
```

## To Build on Fedora

OS version: Fedora 39 or above

Get dependencies:
```shell
sudo dnf update -y && \
        sudo dnf group install -y \
                'c-development' \
                'development-tools' && \
        sudo dnf install -y \
                clang \
                gettext \
                git \
                gmp-devel \
                libsq3-devel \
                python3-devel \
                python3-pip \
                python3-setuptools \
                net-tools \
                valgrind \
                wget \
                jq \
                zlib-devel \
                libsodium-devel \
                which \
                sed \
                postgresql-devel \
                python3-mako \
                openssl \
                openssl-devel && \
        sudo dnf clean all
```

Install Rust via rustup (required for Cargo lockfile v4 support):
```shell
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source $HOME/.cargo/env
```

Install uv (Python package manager, used by the build):
```shell
curl -LsSf https://astral.sh/uv/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
```

Install lowdown (for documentation generation):
```shell
cd /tmp && \
wget https://github.com/kristapsdz/lowdown/archive/refs/tags/VERSION_1_0_2.tar.gz && \
tar -xzf VERSION_1_0_2.tar.gz && \
cd lowdown-VERSION_1_0_2 && \
./configure && \
make && \
sudo make install && \
sudo ldconfig && \
cd ~ && \
rm -rf /tmp/VERSION_1_0_2.tar.gz /tmp/lowdown-VERSION_1_0_2
```

Make sure you have [bitcoind](https://github.com/bitcoin/bitcoin) available to run.

Clone lightning (including submodules):
```shell
git clone https://github.com/ElementsProject/lightning.git
cd lightning
```

Checkout a release tag (optional):
```shell
git checkout v24.05
```
> 📘
>
> Note that docs are valid for the commit they are checked out with. If you checkout a release tag that had a different version of this document, please refer to that instead.

Build and install lightning:
```shell
uv sync --all-extras --all-groups --frozen
./configure
RUST_PROFILE=release uv run make -j$(nproc)
sudo RUST_PROFILE=release make install
```

Running lightning (mainnet):
```shell
bitcoind &
lightningd --network=bitcoin
```

Running lightning on testnet:
```shell
bitcoind -testnet &
lightningd --network=testnet
```

## To Build on FreeBSD

OS version: FreeBSD 11.1-RELEASE or above
```shell
pkg install git python py39-pip gmake libtool gmp sqlite3 postgresql13-client gettext autotools lowdown libsodium
git clone https://github.com/ElementsProject/lightning.git
pip install --upgrade pip
pip3 install mako
./configure
gmake -j$(nproc)
gmake install
```

Alternatively, Core Lightning is in the FreeBSD ports, so install it as any other port (dependencies are handled automatically):
```shell
# pkg install c-lightning
```

If you want to compile locally and fiddle with compile time options:
```shell
# cd /usr/ports/net-p2p/c-lightning && make install
```

See `/usr/ports/net-p2p/c-lightning/Makefile` for instructions on how to build from an arbitrary git commit, instead of the latest release tag.

> 📘
>
> Make sure you've set an utf-8 locale, e.g. `export LC_CTYPE=en_US.UTF-8`, otherwise manpage installation may fail.

Running lightning:

Configure bitcoind, if not already: add `rpcuser=<foo>` and `rpcpassword=<bar>` to `/usr/local/etc/bitcoin.conf`, maybe also `testnet=1`.

Configure lightningd: copy `/usr/local/etc/lightningd-bitcoin.conf.sample` to `/usr/local/etc/lightningd-bitcoin.conf` and edit according to your needs.
```shell
# service bitcoind start
# service lightningd start
# lightning-cli --rpc-file /var/db/c-lightning/bitcoin/lightning-rpc --lightning-dir=/var/db/c-lightning help
```

## To Build on OpenBSD

OS version: OpenBSD 7.3

Install dependencies:
```shell
pkg_add git python gmake py3-pip libtool gettext-tools
pkg_add automake # (select highest version, automake1.16.2 at time of writing)
pkg_add autoconf # (select highest version, autoconf-2.69p2 at time of writing)
```

Install `mako` otherwise we run into build errors:
```shell
pip3 install --user poetry
poetry install
```

Add `/home/<username>/.local/bin` to your path:

`export PATH=$PATH:/home/<username>/.local/bin`

Needed for `configure`:
```shell
export AUTOCONF_VERSION=2.69
export AUTOMAKE_VERSION=1.16
./configure
```

Finally, build `c-lightning`:

`gmake`

## To Build on NixOS

Core Lightning ships a [Nix flake](https://wiki.nixos.org/wiki/Flakes), so on NixOS
you don't need to install any build dependencies by hand. Make sure the
`nix-command` and `flakes` features are enabled.

Build and run directly from the repository; the git submodules are fetched
automatically and the binaries are placed under `./result/bin`:
```shell
nix build github:ElementsProject/lightning

# Or run them straight away:
nix run github:ElementsProject/lightning#lightningd -- --version
nix run github:ElementsProject/lightning#lightning-cli -- --version
```

Build a specific release by appending the tag, or install into your profile:
```shell
nix build github:ElementsProject/lightning/v26.06.1
nix profile install github:ElementsProject/lightning
```

From a local checkout, append `?submodules=1` so the build sees the submodules:
```shell
git clone https://github.com/ElementsProject/lightning.git
cd lightning
git checkout v26.06.1
nix build ".?submodules=1"
./result/bin/lightningd --version
```

To build with PostgreSQL support use the `cln-postgres` package, and for a
development shell with the full toolchain use `nix develop`:
```shell
nix build ".?submodules=1#cln-postgres"
nix develop
```

## To Build on macOS Apple Silicon

Assuming you have Xcode and Homebrew installed.

First confirm which architecture of Mac you are running
```shell
arch
```

If you see this result: `arm64`

Continue with these instructions. If you see any other result switch to Build on macOS Intel instructions.

Confirm you are using Apple Silicon Homebrew
```shell
which brew
which pkg-config
```

If you see this result:
```
/opt/homebrew/bin/brew
/opt/homebrew/bin/pkg-config
```

You are using Apple Silicon Homebrew and can continue with the instructions, skip to "Install dependencies"

If you see this in the result: `/usr/local/bin/brew`

You are using brew in Intel compatibility mode. The simplest solution is to remove brew entirely, reinstall it, and start these instructions over.

Install dependencies:
```shell
brew install autoconf automake libtool python3 gnu-sed gettext libsodium lowdown pkgconf openssl make
export PATH="/opt/homebrew/opt/:$PATH"
export CPATH=/opt/homebrew/include
export LIBRARY_PATH=/opt/homebrew/lib
```

If you need SQLite (or get a SQLite mismatch build error):
```shell
brew install sqlite
```

Install uv for Python dependency management:
```shell
curl -LsSf https://astral.sh/uv/install.sh | sh
```

After installing uv, restart your shell or run `source ~/.zshrc` to ensure `uv` is in your PATH.

If you don't have bitcoind installed locally you'll need to install that as well:
```shell
brew install boost cmake pkg-config libevent
git clone https://github.com/bitcoin/bitcoin
cd bitcoin
cmake -B build
cmake --build build --target bitcoind bitcoin-cli
cmake --install build --component bitcoind && cmake --install build --component bitcoin-cli
```

Clone lightning:
```shell
git clone https://github.com/ElementsProject/lightning.git
cd lightning
```

Checkout a release tag (optional):
```shell
git checkout v26.12
```
> 📘
>
> Note that docs are valid for the commit they are checked out with. If you checkout a release tag that had a different version of this document, please refer to that instead.

Build lightning:
```shell
uv sync --all-extras --all-groups --frozen
./configure
```

If you see `/usr/local` in the log, an Intel compatibility dependency has been picked up. The simplest solution is to remove brew entirely, reinstall it, and start these instructions over.
```shell
uv run gmake
```

Running lightning:

> 📘
>
> Edit your `~/Library/Application\ Support/Bitcoin/bitcoin.conf` to include `rpcuser=<foo>` and `rpcpassword=<bar>` first, you may also need to include `testnet=1`.
```shell
bitcoind &
./lightningd/lightningd &
./cli/lightning-cli help
```

To install the built binaries into your system, you'll need to run `gmake install`:
```shell
gmake install
```

You may need to use this command instead. Confirm the exported PATH, CPATH, and LIBRARY_PATH environment variables set earlier are still present.
```shell
sudo gmake install
```

## To Build on macOS Intel

Assuming you have Xcode and Homebrew installed.

Install dependencies:
```shell
brew install autoconf automake libtool python3 gnu-sed gettext libsodium lowdown pkgconf openssl make
export PATH="/usr/local/opt/:$PATH"
export CPATH=/usr/local/include
export LIBRARY_PATH=/usr/local/lib
```

If you need SQLite (or get a SQLite mismatch build error):
```shell
brew install sqlite
```

Install uv for Python dependency management:
```shell
curl -LsSf https://astral.sh/uv/install.sh | sh
```

After installing uv, restart your shell or run `source ~/.zshrc` to ensure `uv` is in your PATH.

If you don't have bitcoind installed locally you'll need to install that as well:
```shell
brew install boost cmake pkg-config libevent
git clone https://github.com/bitcoin/bitcoin
cd bitcoin
cmake -B build
cmake --build build --target bitcoind bitcoin-cli
cmake --install build --component bitcoind && cmake --install build --component bitcoin-cli
```

Clone lightning:
```shell
git clone https://github.com/ElementsProject/lightning.git
cd lightning
```

Checkout a release tag (optional):
```shell
git checkout v26.12
```
> 📘
>
> Note that docs are valid for the commit they are checked out with. If you checkout a release tag that had a different version of this document, please refer to that instead.

Build lightning:
```shell
uv sync --all-extras --all-groups --frozen
./configure
uv run gmake
```

Running lightning:

> 📘
>
> Edit your `~/Library/Application\ Support/Bitcoin/bitcoin.conf` to include `rpcuser=<foo>` and `rpcpassword=<bar>` first, you may also need to include `testnet=1`.
```shell
bitcoind &
./lightningd/lightningd &
./cli/lightning-cli help
```

To install the built binaries into your system, you'll need to run `gmake install`:
```shell
gmake install
```

## To Build on Arch Linux

Install dependencies:
```shell
pacman -Sy autoconf automake gcc git make python-pip which libtool lowdown jq libsodium
curl -LsSf https://astral.sh/uv/install.sh | sh
```

After installing uv, restart your shell or run the command shown by the install output (usually `source $HOME/.local/bin/env`) to ensure `uv` is in your PATH.

Clone Core Lightning:
```shell
git clone https://github.com/ElementsProject/lightning.git
cd lightning
```

If you want to build the Rust plugins (cln-grpc, clnrest, cln-bip353 and wss-proxy):
```shell
pacman -Sy cargo rustfmt
```

Build Core Lightning:
```shell
uv sync --all-extras --all-groups --frozen
./configure
RUST_PROFILE=release uv run make
sudo RUST_PROFILE=release make install
```

Launch Core Lightning:
```
lightningd
```

## To cross-compile for Android

Make a standalone toolchain as per https://developer.android.com/ndk/guides/standalone_toolchain.html.

For Core Lightning you must target an API level of 24 or higher.

Depending on your toolchain location and target arch, source env variables such as:
```shell
export PATH=$PATH:/path/to/android/toolchain/bin
# Change next line depending on target device arch
target_host=arm-linux-androideabi
export AR=$target_host-ar
export AS=$target_host-clang
export CC=$target_host-clang
export CXX=$target_host-clang++
export LD=$target_host-ld
export STRIP=$target_host-strip
```

Two makefile targets should not be cross-compiled so we specify a native CC:
```shell
make CC=clang clean ccan/tools/configurator/configurator
make clean -C ccan/ccan/cdump/tools \
  && make CC=clang -C ccan/ccan/cdump/tools
```

Install the `qemu-user` package.

This will allow you to properly configure the build for the target device environment.

Build with:
```shell
BUILD=x86_64 MAKE_HOST=arm-linux-androideabi \
  make PIE=1 \
  CONFIGURATOR_CC="arm-linux-androideabi-clang -static"
```

## To cross-compile for Raspberry Pi

Obtain the [official Raspberry Pi toolchains](https://github.com/raspberrypi/tools). This document assumes compilation will occur towards the Raspberry Pi 3 (arm-linux-gnueabihf as of Mar. 2018).

Depending on your toolchain location and target arch, source env variables will need to be set. They can be set from the command line as such:
```shell
export PATH=$PATH:/path/to/arm-linux-gnueabihf/bin
# Change next line depending on specific Raspberry Pi device
target_host=arm-linux-gnueabihf
export AR=$target_host-ar
export AS=$target_host-as
export CC=$target_host-gcc
export CXX=$target_host-g++
export LD=$target_host-ld
export STRIP=$target_host-strip
```

Install the `qemu-user` package. This will allow you to properly configure the build for the target device environment.

Config the arm elf interpreter prefix:
```shell
export QEMU_LD_PREFIX=/path/to/raspberry/arm-bcm2708/arm-rpi-4.9.3-linux-gnueabihf/arm-linux-gnueabihf/sysroot/
```

Obtain and install cross-compiled versions of sqlite3 and zlib:

Download and build zlib:
```shell
wget https://zlib.net/fossils/zlib-1.2.13.tar.gz
tar xvf zlib-1.2.13.tar.gz
cd zlib-1.2.13
./configure --prefix=$QEMU_LD_PREFIX
make
make install
```

Download and build sqlite3:
```shell
wget https://www.sqlite.org/2018/sqlite-src-3260000.zip
unzip sqlite-src-3260000.zip
cd sqlite-src-3260000
./configure --enable-static --disable-readline --disable-threadsafe --disable-load-extension --host=$target_host --prefix=$QEMU_LD_PREFIX
make
make install
```

Then, build Core Lightning with the following commands:
```
./configure
make
```

## To compile for Armbian

For all the other Pi devices out there, consider using [Armbian](https://www.armbian.com).

You can compile in `customize-image.sh` using the instructions for Ubuntu.

A working example that compiles both bitcoind and Core Lightning for Armbian can be found [here](https://github.com/Sjors/armbian-bitcoin-core).

## To compile for Alpine

Get dependencies:
```shell
apk update
```

Install the runtime dependencies (these must stay installed to run `lightningd`):
```shell
apk add --no-cache libgcc libsodium sqlite-libs zlib libpq
```

Install the build dependencies as a virtual package so they can be removed later:
```shell
apk add --no-cache --virtual .build-deps \
  alpine-sdk autoconf automake libtool gmp-dev sqlite-dev python3 python3-dev \
  py3-pip py3-mako net-tools zlib-dev libsodium-dev gettext gettext-dev \
  musl-dev gcc git jq curl wget bash ca-certificates protobuf protobuf-dev \
  postgresql-dev lowdown
```

Install Rust via rustup (required for Cargo):
```shell
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
. $HOME/.cargo/env
```

> 📘
>
> The `rust`/`cargo` packages shipped by some Alpine releases can be older than Core Lightning's minimum supported Rust version (1.85.0), so installing the toolchain via rustup is recommended.

Install uv for Python dependency management:
```shell
curl -LsSf https://astral.sh/uv/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
```

Clone lightning:
```shell
git clone https://github.com/ElementsProject/lightning.git
cd lightning
git submodule update --init --recursive
```

Checkout a release tag:
```shell
git checkout v26.09
```

Build and install:
```shell
uv sync --all-extras --all-groups --frozen
./configure
RUST_PROFILE=release uv run make -j$(nproc)
RUST_PROFILE=release make install
```

> 📘
>
> If you want to disable Rust because you don't need it or its plugins (cln-grpc, clnrest, cln-bip353 or wss-proxy), you can use `./configure --disable-rust` and skip the rustup step above.

Clean up (recommended to keep a minimal Alpine image):
```shell
cd .. && rm -rf lightning
apk del .build-deps
rm -rf "$HOME/.rustup" "$HOME/.cargo" "$HOME/.local/share/uv" "$HOME/.cache/uv"
```

## Python plugins

Python plugins will be installed with the `poetry install` step mentioned above from development setup.

Other users will need some Python packages if python plugins are used. Unfortunately there are some Python packages which are not packaged in Ubuntu, and so forced installation will be needed (Flag `--user` is recommended which will install them in user's own .local directory, so at least the risk of breaking Python globally can be avoided!).
