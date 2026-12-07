#!/bin/bash
set -euo pipefail
cd target/release || exit
./deno${EXE_EXT} -A ../../tools/release/create_symcache.ts deno-${GH_MATRIX_ARCH}-unknown-linux-gnu.symcache
strip --remove-section=.eh_frame --remove-section=.eh_frame_hdr ./deno${EXE_EXT}
if readelf -SW ./deno${EXE_EXT} | grep -Eq '\\\\.eh_frame(_hdr)?'; then
  echo 'unwind sections remain in deno'; exit 1
fi
if readelf -lW ./deno${EXE_EXT} | grep -q GNU_EH_FRAME; then
  echo 'PT_GNU_EH_FRAME remains in deno'; exit 1
fi
shasum -a 256 deno${EXE_EXT} >deno-${GH_MATRIX_ARCH}-unknown-linux-gnu.sha256sum
zip -r deno-${GH_MATRIX_ARCH}-unknown-linux-gnu.zip deno${EXE_EXT}
shasum -a 256 deno-${GH_MATRIX_ARCH}-unknown-linux-gnu.zip >deno-${GH_MATRIX_ARCH}-unknown-linux-gnu.zip.sha256sum
strip --strip-debug --remove-section=.eh_frame --remove-section=.eh_frame_hdr ./denort
if readelf -SW ./denort | grep -Eq '\\\\.eh_frame(_hdr)?'; then
  echo 'unwind sections remain in denort'; exit 1
fi
if readelf -lW ./denort | grep -q GNU_EH_FRAME; then
  echo 'PT_GNU_EH_FRAME remains in denort'; exit 1
fi
zip -r denort-${GH_MATRIX_ARCH}-unknown-linux-gnu.zip denort
shasum -a 256 denort-${GH_MATRIX_ARCH}-unknown-linux-gnu.zip >denort-${GH_MATRIX_ARCH}-unknown-linux-gnu.zip.sha256sum
strip --remove-section=.eh_frame --remove-section=.eh_frame_hdr ./libdenort${LIB_EXT}
if readelf -SW ./libdenort${LIB_EXT} | grep -Eq '\\\\.eh_frame(_hdr)?'; then
  echo 'unwind sections remain in libdenort'; exit 1
fi
if readelf -lW ./libdenort${LIB_EXT} | grep -q GNU_EH_FRAME; then
  echo 'PT_GNU_EH_FRAME remains in libdenort'; exit 1
fi
zip -r libdenort-${GH_MATRIX_ARCH}-unknown-linux-gnu.zip libdenort${LIB_EXT}
shasum -a 256 libdenort-${GH_MATRIX_ARCH}-unknown-linux-gnu.zip >libdenort-${GH_MATRIX_ARCH}-unknown-linux-gnu.zip.sha256sum
restore_v8_runtimes() {
  test ! -e denort${V8_BACKUP_SUFFIX} || mv -f denort${V8_BACKUP_SUFFIX} denort
  test ! -e libdenort${v8BackupSuffix____libExt} || mv -f libdenort${v8BackupSuffix____libExt} libdenort${LIB_EXT}
}
trap restore_v8_runtimes EXIT
mv denort denort${V8_BACKUP_SUFFIX}
mv libdenort${LIB_EXT} libdenort${v8BackupSuffix____libExt}
(cd ../.. && cargo build --release --locked -p denort -p denort_desktop --no-default-features --features quickjs)
strip --strip-debug ./denort
zip -r denort-${QUICKJS_SUFFIX}-${GH_MATRIX_ARCH}-unknown-linux-gnu.zip denort
shasum -a 256 denort-${QUICKJS_SUFFIX}-${GH_MATRIX_ARCH}-unknown-linux-gnu.zip >denort-${QUICKJS_SUFFIX}-${GH_MATRIX_ARCH}-unknown-linux-gnu.zip.sha256sum
strip ./libdenort${LIB_EXT}
zip -r libdenort-${QUICKJS_SUFFIX}-${GH_MATRIX_ARCH}-unknown-linux-gnu.zip libdenort${LIB_EXT}
shasum -a 256 libdenort-${QUICKJS_SUFFIX}-${GH_MATRIX_ARCH}-unknown-linux-gnu.zip >libdenort-${QUICKJS_SUFFIX}-${GH_MATRIX_ARCH}-unknown-linux-gnu.zip.sha256sum
restore_v8_runtimes
trap - EXIT
