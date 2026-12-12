#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

MIN_IOS="${MIN_IOS:-13.0}"
if [[ -z "${IOS_SDK:-}" ]]; then
  IOS_SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
  CLANG="$(xcrun --sdk iphoneos --find clang)"
else
  CLANG="${CLANG:-clang}"
fi
FLAGS="-target arm64-apple-ios${MIN_IOS} -isysroot ${IOS_SDK} -miphoneos-version-min=${MIN_IOS}"

mkdir -p build
GOOS=ios GOARCH=arm64 CGO_ENABLED=1 \
  CC="${CLANG} ${FLAGS}" CGO_CFLAGS="${FLAGS} -O2" CGO_LDFLAGS="${FLAGS}" \
  go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -buildmode=c-archive \
  -o build/libytmuwg.a .

if [[ "$(uname)" == "Darwin" ]]; then
  xcrun ranlib build/libytmuwg.a
elif command -v llvm-ranlib >/dev/null; then
  llvm-ranlib build/libytmuwg.a
fi

for sym in YTMUWGInspect YTMUWGStart YTMUWGRebind YTMUWGFree; do
  grep -q "${sym}" build/libytmuwg.h || { echo "missing export ${sym}" >&2; exit 1; }
done
if command -v shasum >/dev/null; then shasum -a 256 build/libytmuwg.a; else sha256sum build/libytmuwg.a; fi
