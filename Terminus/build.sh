#!/usr/bin/env bash
# Build Terminus.framework (Dopamine exploit bundle) from the vendored Terminus
# sources. On macOS it builds a universal arm64+arm64e framework (the Dopamine
# app is arm64, the device is arm64e). On Linux/WSL it builds arm64, because
# upstream ld64.lld cannot link arm64e ObjC objects.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"   # .../Terminus
REPO="$(cd "$ROOT/.." && pwd)"
OUT_DIR="${OUT_DIR:-$REPO/Application}"
FW="$OUT_DIR/Terminus.framework"
BUILD="$ROOT/.build"
CC="${CC:-clang}"
LDID="${LDID:-ldid}"
MIN_VER="${MIN_VER:-15.0}"

if [ "$(uname -s)" = "Darwin" ]; then
  ARCHS=(${TARGET_ARCHS:-arm64 arm64e})
  LINKER_FLAGS=()
  LIPO="$(command -v lipo)"
  SDK="${IOS_SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
else
  ARCHS=(${TARGET_ARCHS:-arm64})
  LINKER_FLAGS=(-fuse-ld=lld)
  LIPO=""
  SDK="${IOS_SDK:-$(ls -d /root/.swiftpm/swift-sdks/darwin.artifactbundle/Developer/Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS[0-9]*.sdk 2>/dev/null | sort -V | tail -1)}"
fi
if [ -z "${SDK:-}" ] || [ ! -d "$SDK" ]; then
  echo "iPhoneOS SDK not found (set IOS_SDK)" >&2
  exit 1
fi

rm -rf "$BUILD" "$FW"
mkdir -p "$FW" "$BUILD/include/libjailbreak"
cp "$REPO"/BaseBin/libjailbreak/src/*.h "$BUILD/include/libjailbreak/"

OBJC_SRCS=(
  Exploit/Terminus.m
  Exploit/TerminusRemote.m
  sources/krw/krw.m
  sources/krw/krw_api.m
  sources/krw/krw_private.m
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

INCLUDES=(
  -I"$ROOT/sources/krw"
  -I"$ROOT/sources/kaslr"
  -I"$ROOT/third_party/libgrabkernel2/include"
  -I"$ROOT/third_party/partial/include"
  -I"$BUILD/include"
  -I"$ROOT/Exploit"
)

compile_objc() {
  local src="$1" out="$2"
  shift 2
  if ! "$CC" "$@" -fobjc-arc -fexceptions -c "$src" -o "$out" 2>"$out.log"; then
    # Some vendored files use file-scope ObjC literals; upstream clang only
    # accepts those in Objective-C++.
    "$CC" "$@" -fobjc-arc -fexceptions -x objective-c++ -std=gnu++20 -c "$src" -o "$out"
  fi
  rm -f "$out.log"
}

SLICES=()
for ARCH in "${ARCHS[@]}"; do
  TARGET="$ARCH-apple-ios$MIN_VER"
  OBJ="$BUILD/obj-$ARCH"
  mkdir -p "$OBJ"
  FLAGS=( -target "$TARGET" -isysroot "$SDK" -O2 -w "${INCLUDES[@]}" )

  OBJS=()
  index=0
  for src in "${OBJC_SRCS[@]}"; do
    out="$OBJ/$(printf '%02d' $index)-$(basename "${src%.*}").o"; index=$((index+1))
    compile_objc "$ROOT/$src" "$out" "${FLAGS[@]}"
    OBJS+=("$out")
  done
  out="$OBJ/$(printf '%02d' $index)-krw_bulk.o"
  compile_objc "$ROOT/sources/krw/krw_bulk.m" "$out" "${FLAGS[@]}" -DKRW_SETUP_ONLY=1
  OBJS+=("$out"); index=$((index+1))
  for src in "${C_SRCS[@]}"; do
    out="$OBJ/$(printf '%02d' $index)-$(basename "${src%.*}").o"; index=$((index+1))
    "$CC" "${FLAGS[@]}" -std=gnu17 -c "$ROOT/$src" -o "$out"
    OBJS+=("$out")
  done

  slice="$FW/Terminus.$ARCH"
  echo "  LD  Terminus.framework/Terminus ($ARCH)"
  "$CC" -target "$TARGET" -isysroot "$SDK" ${LINKER_FLAGS[@]+"${LINKER_FLAGS[@]}"} \
    -dynamiclib -install_name "@rpath/Terminus.framework/Terminus" \
    -o "$slice" "${OBJS[@]}" \
    -framework Foundation -lcompression -lz -undefined dynamic_lookup
  # The framework links with -undefined dynamic_lookup because it resolves
  # libjailbreak and libsystem entry points from the host app. That also hides
  # a missing source file whose krw_* symbols are only referenced from
  # Terminus.m, and the failure then shows up as a dlopen error on device
  # ("symbol not found in flat namespace"). Reject any undefined internal krw_
  # symbol here so a missing file fails the build instead.
  SYMTOOL=""
  if command -v llvm-nm >/dev/null 2>&1; then SYMTOOL=llvm-nm; else SYMTOOL=nm; fi
  if [ -n "$SYMTOOL" ]; then
    if "$SYMTOOL" -u "$slice" 2>/dev/null | grep -q " _krw_"; then
      echo "error: undefined internal KRW symbol in $slice:" >&2
      "$SYMTOOL" -u "$slice" | grep " _krw_" >&2
      exit 1
    fi
  fi
  SLICES+=("$slice")
done

if [ -n "$LIPO" ] && [ "${#SLICES[@]}" -gt 1 ]; then
  "$LIPO" -create -output "$FW/Terminus" "${SLICES[@]}"
  rm -f "${SLICES[@]}"
else
  mv "${SLICES[0]}" "$FW/Terminus"
fi

cp "$ROOT/Exploit/Info.plist" "$FW/Info.plist"
cp "$ROOT"/resources/*.hwx "$FW/"
"$LDID" -S "$FW/Terminus"
echo "built $FW"
