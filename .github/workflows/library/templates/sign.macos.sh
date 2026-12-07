#!/bin/bash
set -euo pipefail
target/release/deno${EXE_EXT} -A tools/release/create_symcache.ts target/release/deno-${GH_MATRIX_ARCH}-apple-darwin.symcache
strip -x -S target/release/deno${EXE_EXT}
if [[ "$GITHUB_REF" == "refs/heads/main" || "$GITHUB_REF" == refs/tags/* ]]; then
  echo "Key is $(echo $APPLE_CODESIGN_KEY | base64 -d | wc -c) bytes"
  rcodesign sign target/release/deno${EXE_EXT} \
    --code-signature-flags=runtime \
    --p12-password="$APPLE_CODESIGN_PASSWORD" \
    --p12-file=<(echo $APPLE_CODESIGN_KEY | base64 -d) \
    --entitlements-xml-file=cli/entitlements.plist
fi
cd target/release || exit
shasum -a 256 deno${EXE_EXT} >deno-${GH_MATRIX_ARCH}-apple-darwin.sha256sum
zip -r deno-${GH_MATRIX_ARCH}-apple-darwin.zip deno${EXE_EXT}
shasum -a 256 deno-${GH_MATRIX_ARCH}-apple-darwin.zip >deno-${GH_MATRIX_ARCH}-apple-darwin.zip.sha256sum
strip -x -S ./denort
zip -r denort-${GH_MATRIX_ARCH}-apple-darwin.zip denort
shasum -a 256 denort-${GH_MATRIX_ARCH}-apple-darwin.zip >denort-${GH_MATRIX_ARCH}-apple-darwin.zip.sha256sum
strip -x -S ./libdenort${LIB_EXT}
zip -r libdenort-${GH_MATRIX_ARCH}-apple-darwin.zip libdenort${LIB_EXT}
shasum -a 256 libdenort-${GH_MATRIX_ARCH}-apple-darwin.zip >libdenort-${GH_MATRIX_ARCH}-apple-darwin.zip.sha256sum
restore_v8_runtimes() {
  test ! -e denort${V8_BACKUP_SUFFIX} || mv -f denort${V8_BACKUP_SUFFIX} denort
  test ! -e libdenort${v8BackupSuffix____libExt} || mv -f libdenort${v8BackupSuffix____libExt} libdenort${LIB_EXT}
}
trap restore_v8_runtimes EXIT
mv denort denort${V8_BACKUP_SUFFIX}
mv libdenort${LIB_EXT} libdenort${v8BackupSuffix____libExt}
(cd ../.. && cargo build --release --locked -p denort -p denort_desktop --no-default-features --features quickjs)
strip -x -S ./denort
zip -r denort-${QUICKJS_SUFFIX}-${GH_MATRIX_ARCH}-apple-darwin.zip denort
shasum -a 256 denort-${QUICKJS_SUFFIX}-${GH_MATRIX_ARCH}-apple-darwin.zip >denort-${QUICKJS_SUFFIX}-${GH_MATRIX_ARCH}-apple-darwin.zip.sha256sum
strip -x -S ./libdenort${LIB_EXT}
zip -r libdenort-${QUICKJS_SUFFIX}-${GH_MATRIX_ARCH}-apple-darwin.zip libdenort${LIB_EXT}
shasum -a 256 libdenort-${QUICKJS_SUFFIX}-${GH_MATRIX_ARCH}-apple-darwin.zip >libdenort-${QUICKJS_SUFFIX}-${GH_MATRIX_ARCH}-apple-darwin.zip.sha256sum
restore_v8_runtimes
trap - EXIT
