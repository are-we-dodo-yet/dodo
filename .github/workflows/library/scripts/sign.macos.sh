#!/bin/bash
set -euo pipefail
target/release/deno -A tools/release/create_symcache.ts "target/release/deno-${ARCH}-apple-darwin.symcache"
strip -x -S target/release/deno
if [[ "${GITHUB_REF}" == "refs/heads/main" || "${GITHUB_REF}" == refs/tags/* ]]; then
  echo "Key is $(echo "${APPLE_CODESIGN_KEY}" | base64 -d | wc -c) bytes"
  rcodesign sign target/release/deno \
    --code-signature-flags=runtime \
    --p12-password="${APPLE_CODESIGN_PASSWORD}" \
    --p12-file=<(echo "${APPLE_CODESIGN_KEY}" | base64 -d) \
    --entitlements-xml-file=cli/entitlements.plist
fi
cd target/release || exit
shasum -a 256 deno > "deno-${ARCH}-apple-darwin.sha256sum"
zip -r "deno-${ARCH}-apple-darwin.zip deno"
shasum -a 256 "deno-${ARCH}-apple-darwin.zip" > "deno-${ARCH}-apple-darwin.zip.sha256sum"
strip -x -S ./denort
zip -r "denort-${ARCH}-apple-darwin.zip" denort
shasum -a 256 denort-${ARCH}-apple-darwin.zip > "denort-${ARCH}-apple-darwin.zip.sha256sum"
strip -x -S "./libdenort.dylib"
zip -r "libdenort-${ARCH}-apple-darwin.zip" "libdenort.dylib"
shasum -a 256 "libdenort-${ARCH}-apple-darwin.zip" > "libdenort-${ARCH}-apple-darwin.zip.sha256sum"
restore_v8_runtimes() {
  test ! -e "denort.v8" || mv -f "denort.v8" denort
  test ! -e "libdenort.v8.dylib" || mv -f "libdenort.v8.dylib" "libdenort.dylib"
}
trap restore_v8_runtimes EXIT
mv denort denort.v8
mv "libdenort.dylib" "libdenort.v8.dylib"
(cd ../.. && cargo build --release --locked -p denort -p denort_desktop --no-default-features --features quickjs)
strip -x -S ./denort
zip -r "denort-quickjs-${ARCH}-apple-darwin.zip" denort
shasum -a 256 "denort-quickjs-${ARCH}-apple-darwin.zip" > "denort-quickjs-${ARCH}-apple-darwin.zip.sha256sum"
strip -x -S ."/libdenort.dylib"
zip -r "libdenort-quickjs-${ARCH}-apple-darwin.zip" "libdenort.dylib"
shasum -a 256 "libdenort-quickjs-${ARCH}-apple-darwin.zip" > "libdenort-quickjs-${ARCH}-apple-darwin.zip.sha256sum"
restore_v8_runtimes
trap - EXIT
