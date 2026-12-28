#!/usr/bin/env bash
# Build Terminus.framework (Dopamine exploit bundle) from the vendored Terminus
# sources. Works on macOS (Xcode SDK, arm64e) and Linux/WSL (SDK via IOS_SDK,
# arm64 because ld64.lld cannot link arm64e ObjC objects).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"   # .../Terminus
REPO="$(cd "$ROOT/.." && pwd)"
OUT_DIR="${OUT_DIR:-$REPO/Application}"
FW="$OUT_DIR/Terminus.framework"
OBJ="$ROOT/.build/obj"
CC="${CC:-clang}"
LDID="${LDID:-ldid}"
MIN_VER="${MIN_VER:-15.0}"

if [ "$(uname -s)" = "Darwin" ]; then
  ARCH="${TARGET_ARCH:-arm64e}"
  LINKER_FLAGS=()
  SDK="${IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
else
  ARCH="${TARGET_ARCH:-arm64}"
  LINKER_FLAGS=(-fuse-ld=lld)
  SDK="${IOS_SDK:-$(ls -d /root/.swiftpm/swift-sdks/darwin.artifactbundle/Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS[0-9]*.sdk 2>/dev/null | sort -V | tail -1)}"
fi
if [ -z "${SDK:-}" ] || [ ! -d "$SDK" ]; then
  echo "iPhoneOS SDK not found (set IOS_SDK)" >&2
  exit 1
fi

TARGET="$ARCH-apple-ios$MIN_VER"
rm -rf "$OBJ" "$FW"
mkdir -p "$OBJ" "$FW"

# libjailbreak headers for <libjailbreak/...>
INC="$ROOT/.build/include"
rm -rf "$INC"; mkdir -p "$INC/libjailbreak"
cp "$REPO"/BaseBin/libjailbreak/src/*.h "$INC/libjailbreak/"

INCLUDES=(
  -I"$ROOT/sources/krw"
  -I"$ROOT/sources/kaslr"
  -I"$ROOT/third_party/libgrabkernel2/include"
  -I"$ROOT/third_party/partial/include"
  -I"$INC"
  -I"$ROOT/Exploit"
)
COMMON=( -target "$TARGET" -isysroot "$SDK" -O2 -w "${INCLUDES[@]}" )

compile_objc() {
  local src="$1" out="$2" extra="${3:-}"
  if ! "$CC" "${COMMON[@]}" -fobjc-arc -fexceptions $extra -c "$src" -o "$out" 2>"$out.log"; then
    "$CC" "${COMMON[@]}" -fobjc-arc -fexceptions -x objective-c++ -std=gnu++20 $extra -c "$src" -o "$out"
  fi
  rm -f "$out.log"
}

OBJC_SRCS=(
  Exploit/Terminus.m
  sources/krw/krw.m
  sources/krw/krw_api.m
  sources/krw/krw_ane_read.m
  sources/krw/krw_ane_write.m
  sources/krw/krw_socket.m
  sources/krw/krw_util.m
  sources/krw/hwx_layout.m
  sources/krw/target.m
  sources/krw/transport.m
  third_party/libgrabkernel2/src/appledb.m
  third_party/libgrabkernel2/src/grabkernel.m
  third_party/libgrabkernel2/src/utils.m
  third_party/partial/src/partial.m
)
C_SRCS=(
  sources/kaslr/kaslr_slide.c
  sources/kaslr/kernel_layout.c
  sources/kaslr/leak.c
)

OBJS=()
index=0
for src in "${OBJC_SRCS[@]}"; do
  out="$OBJ/$(printf '%02d' $index)-$(basename "${src%.*}").o"; index=$((index+1))
  compile_objc "$ROOT/$src" "$out"
  OBJS+=("$out")
  echo "  CC  $src"
done
out="$OBJ/$(printf '%02d' $index)-krw_bulk.o"
compile_objc "$ROOT/sources/krw/krw_bulk.m" "$out" -DKRW_SETUP_ONLY=1
OBJS+=("$out"); index=$((index+1))
echo "  CC  sources/krw/krw_bulk.m"
for src in "${C_SRCS[@]}"; do
  out="$OBJ/$(printf '%02d' $index)-$(basename "${src%.*}").o"; index=$((index+1))
  "$CC" "${COMMON[@]}" -std=gnu17 -c "$ROOT/$src" -o "$out"
  OBJS+=("$out")
  echo "  CC  $src"
done

echo "  LD  Terminus.framework/Terminus ($ARCH)"
"$CC" -target "$TARGET" -isysroot "$SDK" "${LINKER_FLAGS[@]}" \
  -dynamiclib -install_name "@rpath/Terminus.framework/Terminus" \
  -o "$FW/Terminus" "${OBJS[@]}" \
  -framework Foundation -lcompression -lz -undefined dynamic_lookup

cp "$ROOT/Exploit/Info.plist" "$FW/Info.plist"
cp "$ROOT"/resources/*.hwx "$FW/"
"$LDID" -S "$FW/Terminus"
echo "built $FW"
