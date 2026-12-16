#!/bin/sh
# Assemble a clean, shareable package: <dest>/Recon-Lens-v<ver>/{chrome,firefox,test-lab,INSTALL.md} + .zip
# Usage: ./release.sh <destination-folder>
set -eu
cd "$(dirname "$0")"
dest="${1:?usage: ./release.sh <destination-folder>}"
./build.sh >/dev/null
ver=$(sed -n 's/.*"version": "\(.*\)".*/\1/p' manifest.chromium.json)
name="Recon-Lens-v$ver"
stage=$(mktemp -d)
mkdir -p "$stage/$name/test-lab"
cp -r dist/chromium "$stage/$name/chrome"
cp -r dist/firefox "$stage/$name/firefox"
cp testlab/lab.py "$stage/$name/test-lab/"
cp icons/icon-512.png "$stage/$name/recon-lens.png"
sed "s/@VERSION@/$ver/g" INSTALL.md > "$stage/$name/INSTALL.md"
(cd "$stage" && zip -qr "$name.zip" "$name")
mkdir -p "$dest"
rm -rf "${dest:?}/$name" "$dest/$name.zip"
cp -r "$stage/$name" "$stage/$name.zip" "$dest"/
rm -rf "$stage"
echo "$dest/$name/  and  $dest/$name.zip"
