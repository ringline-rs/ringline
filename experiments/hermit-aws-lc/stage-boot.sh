#!/bin/bash
# stage-boot.sh CTX BUILD_EXPERIMENT ARM...: download a build round's out.tgz,
# upload its client, CA and the named images to the context under names
# carrying the build experiment's id, and submit boot.toml once per image.
set -euo pipefail
ctx=$1 exp=$2
shift 2
here=$(cd "$(dirname "$0")" && pwd)
tag=${exp:0:13}
w=$(mktemp -d)
art=$(systemslab artifact list --experiment "$exp" | awk '$NF == "out.tgz" {print $1}')
systemslab artifact download --artifact "$art" -o "$w/out.tgz" >/dev/null
tar xzf "$w/out.tgz" -C "$w"
cp "$w/out/probe-linux" "$w/client-$tag"
cp "$w/out/ca.pem" "$w/ca-$tag.pem"
systemslab artifact upload "$w/client-$tag" --context "$ctx" >/dev/null
systemslab artifact upload "$w/ca-$tag.pem" --context "$ctx" >/dev/null
# The data-subnet script is the rack's and is not in this repository.
subnet=$(base64 < "$HOME/workspace/brayniac/infra/host-setup/data-subnet" | tr -d '\n')
for arm in "$@"; do
  cp "$w/out/probe-$arm" "$w/image-$tag-$arm"
  sha256sum "$w/image-$tag-$arm" 2>/dev/null || shasum -a 256 "$w/image-$tag-$arm"
  systemslab artifact upload "$w/image-$tag-$arm" --context "$ctx" >/dev/null
  echo "submit $arm:"
  systemslab submit "$here/boot.toml" --context "$ctx" -p IMAGE="image-$tag-$arm" \
    -p CLIENT="client-$tag" -p CA="ca-$tag.pem" -p SUBNET_B64="$subnet" 2>&1 | tail -1
done
