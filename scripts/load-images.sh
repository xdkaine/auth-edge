#!/bin/sh
# Run from the extracted release or pass a directory containing downloaded release files.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
version=$(cat "$root/VERSION")
case "$version" in ''|*[!a-zA-Z0-9.-]*) echo "Invalid VERSION" >&2; exit 1;; esac
case "$(docker info --format '{{.OSType}}/{{.Architecture}}')" in
  linux/x86_64|linux/amd64) arch=amd64 ;;
  linux/aarch64|linux/arm64) arch=arm64 ;;
  *) echo "Release images require a Linux amd64 or arm64 Docker engine" >&2; exit 1 ;;
esac
name="auth-edge-images-v$version-linux-$arch.tar.gz"
stage=$(mktemp -d)
trap 'rm -f "$stage/$name" "$stage/SHA256SUMS" "$stage/check"; rmdir "$stage"' EXIT
if [ "$#" -eq 1 ]; then
  source_dir=$(CDPATH='' cd -- "$1" && pwd)
elif [ "$#" -eq 0 ]; then
  source_dir=$stage
  url="https://github.com/xdkaine/auth-edge/releases/download/v$version"
  for file in SHA256SUMS "$name"; do
    curl --fail --show-error --silent --location --retry 3 "$url/$file" -o "$stage/$file"
  done
else
  echo "Usage: sh scripts/load-images.sh [release-files-directory]" >&2; exit 1
fi
awk -v name="$name" '$2 == name && length($1) == 64 && $1 ~ /^[[:xdigit:]]+$/ { print $1 "  " name; count++ } END { if (count != 1) exit 1 }' "$source_dir/SHA256SUMS" > "$stage/check"
(cd "$source_dir" && sha256sum -c "$stage/check")
docker image load --input "$source_dir/$name"
for image in auth-edge auth-edge-migrate; do
  actual=$(docker image inspect --format '{{.Os}}/{{.Architecture}} {{index .Config.Labels "org.opencontainers.image.version"}}' "$image:$version")
  [ "$actual" = "linux/$arch $version" ] || { echo "Unexpected image metadata for $image" >&2; exit 1; }
done
echo "Loaded Auth Edge $version ($arch)."
