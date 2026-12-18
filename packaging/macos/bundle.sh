#!/bin/sh
# Builds dist/Outweir.app. Set SIGN to a certificate name to sign it for other Macs;
# without it, the app only runs on this one.
set -eu
cd "$(dirname "$0")/../.."
(cd app && cargo build --release)
app=dist/Outweir.app
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" target/icon.iconset
for s in 16 32 128 256 512; do
  sips -z $s $s packaging/macos/icon.png --out target/icon.iconset/icon_${s}x$s.png >/dev/null
  sips -z $((s * 2)) $((s * 2)) packaging/macos/icon.png --out target/icon.iconset/icon_${s}x$s@2x.png >/dev/null
done
iconutil -c icns target/icon.iconset -o "$app/Contents/Resources/icon.icns"
cp packaging/macos/Info.plist "$app/Contents/"
cp app/target/release/outweir-app "$app/Contents/MacOS/"
codesign --force --options runtime --sign "${SIGN:--}" "$app"
codesign --verify --strict "$app" && echo "$app"
