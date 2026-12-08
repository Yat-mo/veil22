#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
AND_DIR="$ROOT/clients/android"
OUT_APK="$ROOT/dist/veil22-android-arm64.apk"

SDK="${ANDROID_HOME:-/opt/homebrew/share/android-commandlinetools}"
BUILD_TOOLS="$SDK/build-tools/34.0.0"
PLATFORM_JAR="$SDK/platforms/android-34/android.jar"

if [[ -z "${JAVA_HOME:-}" ]]; then
  if [[ -d /opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home ]]; then
    export JAVA_HOME=/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home
  elif [[ -d /opt/homebrew/opt/openjdk@17 ]]; then
    export JAVA_HOME=/opt/homebrew/opt/openjdk@17
  fi
fi
export PATH="$JAVA_HOME/bin:$PATH"

KEYSTORE="${VEIL22_KEYSTORE:-$HOME/.android/debug.keystore}"
KS_PASS="${VEIL22_KS_PASS:-android}"
KEY_ALIAS="${VEIL22_KEY_ALIAS:-androiddebugkey}"

if [[ ! -f "$KEYSTORE" ]]; then
  mkdir -p "$(dirname "$KEYSTORE")"
  keytool -genkeypair -v -keystore "$KEYSTORE" -storepass "$KS_PASS" -keypass "$KS_PASS" \
    -alias "$KEY_ALIAS" -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=Veil22 Debug,O=Veil22,C=US" >/dev/null 2>&1
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/res_flat" "$STAGE/gen" "$STAGE/classes" "$STAGE/dex" "$STAGE/apk_root/lib/arm64-v8a" "$ROOT/dist"

echo "==> [1/5] Cross-compiling libveil22.so (linux/arm64 + androidtun gVisor)..."
(
  cd "$ROOT"
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
    go build -tags androidtun -trimpath -ldflags="-s -w" \
    -o "$STAGE/apk_root/lib/arm64-v8a/libveil22.so" ./cmd/veil22
)
chmod 755 "$STAGE/apk_root/lib/arm64-v8a/libveil22.so"

echo "==> [2/5] Compiling Android resources with aapt2..."
"$BUILD_TOOLS/aapt2" compile --dir "$AND_DIR/res" -o "$STAGE/res.zip"
"$BUILD_TOOLS/aapt2" link \
  -I "$PLATFORM_JAR" \
  --manifest "$AND_DIR/AndroidManifest.xml" \
  --java "$STAGE/gen" \
  -o "$STAGE/base.apk" \
  "$STAGE/res.zip"

echo "==> [3/5] Compiling Java sources & dexing with d8..."
find "$AND_DIR/src" "$STAGE/gen" -name '*.java' > "$STAGE/sources.txt"
javac --release 11 -classpath "$PLATFORM_JAR" -d "$STAGE/classes" @"$STAGE/sources.txt"
find "$STAGE/classes" -name '*.class' > "$STAGE/classes.txt"
"$BUILD_TOOLS/d8" --lib "$PLATFORM_JAR" --min-api 26 --release --output "$STAGE/dex" @"$STAGE/classes.txt"

echo "==> [4/5] Packaging & zipaligning APK..."
cp "$STAGE/base.apk" "$STAGE/unsigned.apk"
cp "$STAGE/dex/classes.dex" "$STAGE/apk_root/classes.dex"
(
  cd "$STAGE/apk_root"
  zip -q -r -9 "$STAGE/unsigned.apk" classes.dex
  # Pack native executable stored/compressed cleanly with extractNativeLibs=true
  zip -q -r -6 "$STAGE/unsigned.apk" lib/arm64-v8a/libveil22.so
)
"$BUILD_TOOLS/zipalign" -f -p 4 "$STAGE/unsigned.apk" "$STAGE/aligned.apk"

echo "==> [5/5] Signing & verifying APK..."
rm -f "$OUT_APK" "$OUT_APK.idsig"
"$BUILD_TOOLS/apksigner" sign \
  --ks "$KEYSTORE" \
  --ks-pass "pass:$KS_PASS" \
  --key-pass "pass:$KS_PASS" \
  --ks-key-alias "$KEY_ALIAS" \
  --out "$OUT_APK" \
  "$STAGE/aligned.apk"
rm -f "$OUT_APK.idsig"

"$BUILD_TOOLS/apksigner" verify --print-certs "$OUT_APK"
echo "==> Built: $OUT_APK"
ls -lh "$OUT_APK"
du -sh "$STAGE/apk_root/lib/arm64-v8a/libveil22.so"
