#!/bin/bash
set -euo pipefail
restore_v8_runtimes() {
  test ! -e denort${V8_BACKUP_SUFFIX} || mv -f denort${V8_BACKUP_SUFFIX} denort
  test ! -e libdenort${v8BackupSuffix____libExt} || mv -f libdenort${v8BackupSuffix____libExt} libdenort${LIB_EXT}
}
trap restore_v8_runtimes EXIT
mv denort denort${V8_BACKUP_SUFFIX}
mv libdenort${LIB_EXT} libdenort${v8BackupSuffix____libExt}
cargo build --release --locked -p denort -p denort_desktop --no-default-features --features quickjs
restore_v8_runtimes
trap - EXIT
