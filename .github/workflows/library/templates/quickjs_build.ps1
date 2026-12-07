try {
  Move-Item target/release/denort${env:EXE_EXT} target/release/denort${env:V8_BACKUP_SUFFIX}${env:EXE_EXT}
  Move-Item target/release/denort${env:LIB_EXT} target/release/denort${env:V8_BACKUP_SUFFIX}${env:LIB_EXT}
  cargo build --release --locked -p denort --no-default-features --features quickjs
  if ($LASTEXITCODE -ne 0) { throw "QuickJS denort build failed" }
  cargo build --release --locked -p denort_desktop --no-default-features --features quickjs
  if ($LASTEXITCODE -ne 0) { throw "QuickJS denort_desktop build failed" }
} finally {
  if (Test-Path target/release/denort${env:V8_BACKUP_SUFFIX}${env:EXE_EXT}) { Move-Item -Force target/release/denort${env:V8_BACKUP_SUFFIX}${env:EXE_EXT} target/release/denort${env:EXE_EXT} }
  if (Test-Path target/release/denort${env:V8_BACKUP_SUFFIX}${env:LIB_EXT}) { Move-Item -Force target/release/denort${env:V8_BACKUP_SUFFIX}${env:LIB_EXT} target/release/denort${env:LIB_EXT} }
}
