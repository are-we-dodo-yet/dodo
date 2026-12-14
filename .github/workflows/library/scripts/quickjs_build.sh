#!/bin/bash
set -euo pipefail
restore_v8_runtimes() {
  test ! -e denort.v8 || mv -f denort.v8 denort
  test ! -e "libdenort.v8${LIB}" || mv -f "libdenort.v8${LIB}" "libdenort${LIB}"
}
trap restore_v8_runtimes EXIT
mv denort denort.v8
mv "libdenort${LIB}" "libdenort.v8${LIB}"
cargo build --release --locked -p denort -p denort_desktop --no-default-features --features quickjs
restore_v8_runtimes
trap - EXIT
