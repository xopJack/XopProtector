#!/usr/bin/env bash
# Build an unsigned macOS desktop distribution:
#   dist/XopProtector.app/
#   dist/XopProtector-<ver>-<rid>.zip
#
# Unsigned / free: no codesign, no notarization.
# First launch on macOS may require: right-click → Open, or:
#   xattr -cr dist/XopProtector.app
#
# Usage (from repo root, ideally on macOS for jlink):
#   ./scripts/release-desktop-mac.sh
#   ./scripts/release-desktop-mac.sh --skip-native-shell --skip-packer --skip-jlink
#   ./scripts/release-desktop-mac.sh --runtime osx-x64
#
# Flags:
#   --skip-native-shell   reuse executable/shell-files
#   --skip-packer         reuse packer/build/libs/protector-packer-*.jar
#   --skip-jlink          do not bundle JRE (machine needs java at runtime)
#   --runtime <rid>       osx-arm64 (default) | osx-x64
#   --configuration <c>   Release (default) | Debug

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

SKIP_NATIVE=0
SKIP_PACKER=0
SKIP_JLINK=0
CONFIGURATION="Release"
RUNTIME="osx-arm64"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-native-shell) SKIP_NATIVE=1; shift ;;
    --skip-packer) SKIP_PACKER=1; shift ;;
    --skip-jlink) SKIP_JLINK=1; shift ;;
    --runtime) RUNTIME="${2:?}"; shift 2 ;;
    --configuration) CONFIGURATION="${2:?}"; shift 2 ;;
    -h|--help)
      sed -n '2,25p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown arg: $1" >&2
      exit 1
      ;;
  esac
done

case "$RUNTIME" in
  osx-arm64|osx-x64) ;;
  *)
    echo "Unsupported --runtime '$RUNTIME' (use osx-arm64 or osx-x64)" >&2
    exit 1
    ;;
esac

# Portable (BSD grep / macOS Actions): avoid GNU-only grep -P
VERSION="$(grep -oE '<Version>[^<]+' desktop/Protector.Mac/Protector.Mac.csproj | head -1 | cut -d'>' -f2 || true)"
if [[ -z "${VERSION}" ]]; then
  VERSION="0.0.0"
fi

DIST_APP="$ROOT/dist/XopProtector.app"
MACOS_DIR="$DIST_APP/Contents/MacOS"
ENGINE="$MACOS_DIR/engine"
RUNTIME_DIR="$ENGINE/runtime"
ZIP_OUT="$ROOT/dist/XopProtector-${VERSION}-${RUNTIME}.zip"
PUBLISH_OUT="$ROOT/desktop/Protector.Mac/bin/publish/${RUNTIME}"
PLIST_SRC="$ROOT/desktop/Protector.Mac/Packaging/Info.plist"

# Invoke via bash so a checkout without the Unix +x bit still works
# (Windows clones often store gradlew as 100644).
if [[ -f "$ROOT/gradlew" ]]; then
  GRADLE=(bash "$ROOT/gradlew")
elif [[ -f "$ROOT/gradlew.bat" ]] && command -v cmd.exe >/dev/null 2>&1; then
  GRADLE=(cmd.exe /c gradlew.bat)
else
  echo "gradlew not found at $ROOT/gradlew" >&2
  exit 1
fi

if [[ "$SKIP_PACKER" -eq 0 ]]; then
  echo "==> :packer:jar"
  "${GRADLE[@]}" :packer:jar
else
  echo "==> Skip packer jar: reuse packer/build/libs"
fi

JAR="$(ls -t packer/build/libs/protector-packer-*.jar 2>/dev/null | head -1 || true)"
if [[ -z "$JAR" || ! -f "$JAR" ]]; then
  echo "protector-packer-*.jar not found (run :packer:jar or pass --skip-packer after staging the jar)" >&2
  exit 1
fi
echo "    $JAR"

SHELL_SRC="$ROOT/executable/shell-files"
if [[ "$SKIP_NATIVE" -eq 0 ]]; then
  echo "==> exportShellFiles"
  "${GRADLE[@]}" exportShellFiles
fi
if [[ ! -f "$SHELL_SRC/dex/classes.dex" ]]; then
  echo "Missing shell-files at $SHELL_SRC (run exportShellFiles or pass --skip-native-shell)" >&2
  exit 1
fi

echo "==> dotnet publish ($CONFIGURATION / $RUNTIME)"
dotnet publish desktop/Protector.Mac/Protector.Mac.csproj \
  -c "$CONFIGURATION" \
  -r "$RUNTIME" \
  --self-contained true \
  -p:PublishSingleFile=false \
  -o "$PUBLISH_OUT"

echo "==> assemble $DIST_APP"
rm -rf "$DIST_APP"
mkdir -p "$MACOS_DIR" "$DIST_APP/Contents/Resources"
cp -a "$PUBLISH_OUT"/. "$MACOS_DIR/"

# Ensure the apphost is executable and named for Info.plist
if [[ -f "$MACOS_DIR/XopProtector" ]]; then
  chmod +x "$MACOS_DIR/XopProtector"
elif [[ -f "$MACOS_DIR/Protector.Mac" ]]; then
  mv "$MACOS_DIR/Protector.Mac" "$MACOS_DIR/XopProtector"
  chmod +x "$MACOS_DIR/XopProtector"
fi

mkdir -p "$ENGINE"
cp -f "$JAR" "$ENGINE/protector-packer.jar"
rm -rf "$ENGINE/shell-files"
cp -a "$SHELL_SRC" "$ENGINE/shell-files"

if [[ -f "$PLIST_SRC" ]]; then
  sed "s/APP_VERSION/${VERSION}/g" "$PLIST_SRC" > "$DIST_APP/Contents/Info.plist"
else
  echo "WARN: Info.plist template missing at $PLIST_SRC" >&2
fi

if [[ "$SKIP_JLINK" -eq 0 ]]; then
  if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "WARN: jlink for macOS runtime should run on macOS (host=$(uname -s)). Skipping jlink." >&2
    echo "      Re-run on a Mac / macos Actions runner without --skip-jlink, or pass --skip-jlink intentionally." >&2
  else
    JAVA_HOME_RESOLVED="${JAVA_HOME:-}"
    if [[ -z "$JAVA_HOME_RESOLVED" ]]; then
      if command -v /usr/libexec/java_home >/dev/null 2>&1; then
        JAVA_HOME_RESOLVED="$(/usr/libexec/java_home 2>/dev/null || true)"
      fi
    fi
    if [[ -z "$JAVA_HOME_RESOLVED" ]] && command -v java >/dev/null 2>&1; then
      JAVA_BIN="$(command -v java)"
      JAVA_HOME_RESOLVED="$(cd "$(dirname "$JAVA_BIN")/.." && pwd)"
    fi
    JLINK="${JAVA_HOME_RESOLVED}/bin/jlink"
    if [[ ! -x "$JLINK" ]]; then
      echo "jlink not found (set JAVA_HOME). Use --skip-jlink to omit bundled JRE." >&2
      exit 1
    fi
    echo "==> jlink runtime -> $RUNTIME_DIR"
    rm -rf "$RUNTIME_DIR"
    MODULES="java.base,java.logging,java.xml,java.desktop,java.management,java.naming,java.security.jgss,java.sql,jdk.crypto.ec,jdk.unsupported,jdk.zipfs"
    "$JLINK" \
      --add-modules "$MODULES" \
      --strip-debug \
      --no-header-files \
      --no-man-pages \
      --compress=2 \
      --output "$RUNTIME_DIR"
  fi
else
  echo "==> Skip jlink: release will require java on PATH / JAVA_HOME at runtime"
fi

echo "==> zip $ZIP_OUT"
mkdir -p "$ROOT/dist"
rm -f "$ZIP_OUT"
(
  cd "$ROOT/dist"
  # Store .app as top-level entry inside the zip
  if command -v ditto >/dev/null 2>&1; then
    ditto -c -k --sequesterRsrc --keepParent XopProtector.app "$(basename "$ZIP_OUT")"
  else
    zip -qry "$(basename "$ZIP_OUT")" XopProtector.app
  fi
)

echo ""
echo "Done (unsigned macOS build):"
echo "  $DIST_APP"
echo "  $ZIP_OUT"
echo ""
echo "Layout:"
echo "  XopProtector.app/Contents/MacOS/XopProtector"
echo "  XopProtector.app/Contents/MacOS/engine/protector-packer.jar"
echo "  XopProtector.app/Contents/MacOS/engine/shell-files/"
if [[ -d "$RUNTIME_DIR" ]]; then
  echo "  XopProtector.app/Contents/MacOS/engine/runtime/"
fi
echo ""
echo "Gatekeeper (unsigned): right-click → Open, or: xattr -cr XopProtector.app"
