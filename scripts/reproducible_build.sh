#!/usr/bin/env bash
# Builds the release binary from the committed source, in a way anyone can
# repeat byte for byte: the same commit, Rust toolchain and architecture
# give the same binary, whatever directory or machine builds it.
#
#   scripts/reproducible_build.sh [--check] [OUTDIR]
#
# Builds from `git archive HEAD` (the tracked files at HEAD; a checkout
# with uncommitted changes is refused) in a fresh directory, with:
#   * the lock file (`--locked`) and no incremental compilation;
#   * the rustflags from .cargo/config.toml plus path remapping, so neither
#     the build directory, CARGO_HOME nor the toolchain's own directory ends
#     up in the binary;
#   * BQPCOIN_BUILD_COMMIT set to the commit (`rpc getinfo` reports it) and
#     SOURCE_DATE_EPOCH to its commit time;
#   * GCC's startup files without the note of their package version.
# With --check it builds twice, in two differently named directories, and
# fails unless the binaries are identical.
#
# Writes to OUTDIR (default dist/): bqpcoin-VERSION-ARCH-linux, its
# .sha256, and a .buildinfo naming the commit, toolchain and flags.
set -euo pipefail

check=0
if [ "${1:-}" = "--check" ]; then
    check=1
    shift
fi
root=$(git rev-parse --show-toplevel)
out=$(realpath -m "${1:-$root/dist}")
cd "$root"

if ! git diff --quiet HEAD --; then
    echo "reproducible_build: uncommitted changes; build from a clean checkout" >&2
    exit 1
fi

commit=$(git rev-parse HEAD)
version=$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["package"]["version"])')
config_flags=$(python3 -c 'import tomllib; print(" ".join(tomllib.load(open(".cargo/config.toml", "rb"))["build"]["rustflags"]))')
arch=$(uname -m)
cargo_home=$(realpath -m "${CARGO_HOME:-$HOME/.cargo}")
# With the rust-src component installed, rustc records where the standard
# library's source is on this machine; without it, /rustc/COMMIT. Map the
# first to the second, so having the component doesn't change the binary.
rust_src=$(rustc --print sysroot)/lib/rustlib/src/rust
rust_commit=$(rustc -vV | sed -n 's/^commit-hash: //p')
name="bqpcoin-$version-$arch-linux"

export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct HEAD)
export BQPCOIN_BUILD_COMMIT=$commit
export CARGO_INCREMENTAL=0
export LC_ALL=C TZ=UTC
unset CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

# GCC links two startup files of its own into every binary, each with a note
# of the distribution's package version, so an update of that package
# changed the hash and nothing else. Link copies without the note.
mkdir "$work/crt"
for object in crtbeginS.o crtendS.o; do
    objcopy --remove-section .comment "$(cc -print-file-name="$object")" "$work/crt/$object"
done

# build DIR: builds HEAD under DIR and prints the binary's path.
build() {
    local dir=$1
    mkdir -p "$dir/src"
    git archive HEAD | tar -x -C "$dir/src"
    (
        cd "$dir/src"
        RUSTFLAGS="$config_flags --remap-path-prefix=$dir/src=/bqpcoin --remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$rust_src=/rustc/$rust_commit -C link-arg=-B$work/crt" \
            cargo build --quiet --locked --release --target-dir "$dir/target" >&2
    )
    echo "$dir/target/release/bqpcoin"
}

first=$(build "$work/a")
# As GCC writes it in the note: "GCC: (Ubuntu 13.3.0-...) 13.3.0".
gcc_note="GCC: $(cc --version | sed -n '1s/^[^ ]* //p')"
if readelf -p .comment "$first" | grep -F -- "$gcc_note" >/dev/null; then
    echo "reproducible_build: this machine's GCC package version is in the binary" >&2
    echo "($gcc_note), so a build elsewhere won't match" >&2
    exit 1
fi
if [ "$check" = 1 ]; then
    second=$(build "$work/second-build")
    a=$(sha256sum "$first" | cut -d' ' -f1)
    b=$(sha256sum "$second" | cut -d' ' -f1)
    if [ "$a" != "$b" ]; then
        echo "reproducible_build: two builds of $commit differ: $a vs $b" >&2
        exit 1
    fi
    echo "reproducible_build: two builds in different directories match"
fi

mkdir -p "$out"
cp "$first" "$out/$name"
(cd "$out" && sha256sum "$name" > "$name.sha256")
{
    echo "name:              $name"
    echo "sha256:            $(cut -d' ' -f1 < "$out/$name.sha256")"
    echo "commit:            $commit"
    echo "version:           $version"
    echo "source_date_epoch: $SOURCE_DATE_EPOCH"
    echo "rustflags:         $config_flags (+ path remapping, startup files without version notes)"
    if [ "$check" = 1 ]; then
        echo "reproduced:        yes (two builds in different directories matched)"
    else
        echo "reproduced:        not checked"
    fi
    # The newest glibc symbol version the binary needs.
    glibc=$(objdump -T "$out/$name" 2>/dev/null | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -1 || true)
    echo "glibc:             ${glibc#GLIBC_}"
    echo "linker:            $(ld --version 2>/dev/null | head -1 || echo unknown)"
    echo "cc:                $(cc --version 2>/dev/null | head -1 || echo unknown)"
    echo "cargo:             $(cargo -V)"
    rustc -vV | sed 's/^/rustc /'
} > "$out/$name.buildinfo"
cat "$out/$name.sha256"
