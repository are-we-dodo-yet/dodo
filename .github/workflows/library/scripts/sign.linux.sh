#!/bin/bash
set -euo pipefail
cd target/release || exit
./deno -A ../../tools/release/create_symcache.ts "deno-${ARCH}-unknown-linux-gnu.symcache"
strip --remove-section=.eh_frame --remove-section=.eh_frame_hdr ./deno
if readelf -SW ./deno | grep -Eq '\\\\.eh_frame(_hdr)?'; then
  echo 'unwind sections remain in deno'; exit 1
fi
if readelf -lW ./deno | grep -q GNU_EH_FRAME; then
  echo 'PT_GNU_EH_FRAME remains in deno'; exit 1
fi
shasum -a 256 deno > "deno-${ARCH}-unknown-linux-gnu.sha256sum"
zip -r "deno-${ARCH}-unknown-linux-gnu.zip" deno
shasum -a 256 "deno-${ARCH}-unknown-linux-gnu.zip" > "deno-${ARCH}-unknown-linux-gnu.zip.sha256sum"
strip --strip-debug --remove-section=.eh_frame --remove-section=.eh_frame_hdr ./denort
if readelf -SW ./denort | grep -Eq '\\\\.eh_frame(_hdr)?'; then
  echo 'unwind sections remain in denort'; exit 1
fi
if readelf -lW ./denort | grep -q GNU_EH_FRAME; then
  echo 'PT_GNU_EH_FRAME remains in denort'; exit 1
fi
zip -r "denort-${ARCH}-unknown-linux-gnu.zip" denort
shasum -a 256 "denort-${ARCH}-unknown-linux-gnu.zip" > "denort-${ARCH}-unknown-linux-gnu.zip.sha256sum"
strip --remove-section=.eh_frame --remove-section=.eh_frame_hdr ./libdenort.so
if readelf -SW ./libdenort.so | grep -Eq '\\\\.eh_frame(_hdr)?'; then
  echo 'unwind sections remain in libdenort'; exit 1
fi
if readelf -lW ./libdenort.so | grep -q GNU_EH_FRAME; then
  echo 'PT_GNU_EH_FRAME remains in libdenort'; exit 1
fi
zip -r "libdenort-${ARCH}-unknown-linux-gnu.zip" libdenort.so
shasum -a 256 "libdenort-${ARCH}-unknown-linux-gnu.zip" > "libdenort-${ARCH}-unknown-linux-gnu.zip.sha256sum"
restore_v8_runtimes() {
  test ! -e denort.v8 || mv -f denort.v8 denort
  test ! -e libdenort.v8 || mv -f libdenort.v8 libdenort.so
}
trap restore_v8_runtimes EXIT
mv denort denort.v8
mv libdenort.so libdenort.v8
(cd ../.. && cargo build --release --locked -p denort -p denort_desktop --no-default-features --features quickjs)
strip --strip-debug ./denort
zip -r "denort-quickjs-${ARCH}-unknown-linux-gnu.zip" denort
shasum -a 256 "denort-quickjs-${ARCH}-unknown-linux-gnu.zip" > "denort-quickjs-${ARCH}-unknown-linux-gnu.zip.sha256sum"
strip ./libdenort.so
zip -r "libdenort-quickjs-${ARCH}-unknown-linux-gnu."zip libdenort.so
shasum -a 256 "libdenort-quickjs-${ARCH}-unknown-linux-gnu.zip" > "libdenort-quickjs-${ARCH}-unknown-linux-gnu.zip.sha256sum"
restore_v8_runtimes
trap - EXIT
