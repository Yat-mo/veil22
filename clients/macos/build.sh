#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
MAC_DIR="$ROOT/clients/macos"
OUT_APP="$ROOT/dist/Veil22.app"
ARCH="${1:-$(uname -m)}"

GOARCH="arm64"
SWIFT_TARGET="arm64-apple-macosx13.0"
if [[ "$ARCH" == "x86_64" || "$ARCH" == "amd64" ]]; then
  GOARCH="amd64"
  SWIFT_TARGET="x86_64-apple-macosx13.0"
fi

echo "==> Building veil22 core engine (darwin/$GOARCH)..."
rm -rf "$OUT_APP"
mkdir -p "$OUT_APP/Contents/MacOS" "$OUT_APP/Contents/Resources"

(
  cd "$ROOT"
  CGO_ENABLED=0 GOOS=darwin GOARCH="$GOARCH" \
    go build -trimpath -ldflags="-s -w" -o "$OUT_APP/Contents/Resources/veil22" ./cmd/veil22
)
chmod +x "$OUT_APP/Contents/Resources/veil22"

echo "==> Compiling native SwiftUI app (main window + menu-bar, $SWIFT_TARGET)..."
swiftc \
  -O \
  -parse-as-library \
  -target "$SWIFT_TARGET" \
  -framework AppKit \
  -framework SwiftUI \
  -framework Security \
  -framework UniformTypeIdentifiers \
  -o "$OUT_APP/Contents/MacOS/Veil22" \
  "$MAC_DIR/ThemeAndModels.swift" \
  "$MAC_DIR/Controller.swift" \
  "$MAC_DIR/Components.swift" \
  "$MAC_DIR/MainWindowView.swift" \
  "$MAC_DIR/Veil22App.swift"

cp "$MAC_DIR/Info.plist" "$OUT_APP/Contents/Info.plist"
cp "$MAC_DIR/AppIcon.icns" "$OUT_APP/Contents/Resources/AppIcon.icns"
cp "$MAC_DIR/emblem.png" "$OUT_APP/Contents/Resources/emblem.png"
printf 'APPL????' > "$OUT_APP/Contents/PkgInfo"

echo "==> Ad-hoc signing Veil22.app..."
codesign --force --deep --sign - "$OUT_APP"

echo "==> Built: $OUT_APP"
du -sh "$OUT_APP" "$OUT_APP/Contents/MacOS/Veil22" "$OUT_APP/Contents/Resources/veil22"
