#!/usr/bin/env bash
# Makes the state in this directory with the code of v0.10.5. Needs Linux.
#
# It runs without a network and with a machine id of its own, so nothing of the
# machine it runs on ends up in the state. All keys in it are made here.
#
# usage: generate.sh <an empty directory to build in>
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(cd "$1" && pwd)
export OUT="$work/out"
mkdir "$work/src" "$OUT"
git -C "$(git -C "$here" rev-parse --show-toplevel)" archive v0.10.5 | tar x -C "$work/src"
cd "$work/src"

patch -p1 <"$here/stand-ins.patch"
cp "$here/seal.rs" crates/tunnet-core/src/secret_store/
echo '#[cfg(test)] mod seal;' >>crates/tunnet-core/src/secret_store/mod.rs
cp "$here/nodes.rs" crates/tunnet-agent/src/
echo '#[cfg(test)] mod nodes;' >>crates/tunnet-agent/src/lib.rs
cargo test -p tunnet-core -p tunnet-agent --lib --no-run

echo 00000000000000000000000000000105 >"$work/machine-id"
unshare --user --map-root-user --mount --net bash -euc '
    ip link set lo up
    mount --bind "$1/machine-id" /etc/machine-id
    TUNNET_NO_ENCRYPT_STATE=1 cargo test --offline -p tunnet-agent --lib nodes::
    cargo test --offline -p tunnet-core --lib seal::
' _ "$work"

for node in coordinator member managed; do
    tar cz --sort=name --owner=0 --group=0 --numeric-owner -C "$OUT" "$node" >"$here/$node.tar.gz"
done
rm -rf "$here/sealed"
cp -r "$OUT/sealed" "$here/"
