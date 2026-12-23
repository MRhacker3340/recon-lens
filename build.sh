#!/bin/sh
# Builds loadable copies: dist/chromium and dist/firefox, each with a real manifest.json.
# Optional: ./build.sh <folder>  -> also copies the Chromium build to the folder Chrome loads unpacked.
set -eu
cd "$(dirname "$0")"
for browser in chromium firefox; do
  out="dist/$browser"
  rm -rf "$out"
  mkdir -p "$out"
  cp ./*.js ./*.html ./*.css "$out"/
  cp -r icons "$out"/ && rm -f "$out/icons/make_icons.py" "$out/icons/icon-512.png"
  cp -r third-party "$out"/ # licence of the bundled library list: must ship with it
  cp "manifest.$browser.json" "$out/manifest.json"
done
if [ "${1:-}" ]; then
  mkdir -p "$1"
  rm -rf "$1"/*.js "$1"/*.html "$1"/*.css "$1"/manifest.json "$1"/icons "$1"/third-party
  cp -r dist/chromium/* "$1"/
  echo "Chromium build copied to $1 (click reload on chrome://extensions)"
fi
echo "Built: $(pwd)/dist/chromium  $(pwd)/dist/firefox  (v$(sed -n 's/.*"version": "\(.*\)".*/\1/p' manifest.chromium.json))"
