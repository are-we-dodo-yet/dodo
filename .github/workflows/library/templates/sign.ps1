Get-FileHash target/release/deno${env:EXE_EXT} -Algorithm SHA256 | Format-List > target/release/deno-${env:GH_MATRIX_ARCH}-pc-windows-msvc.sha256sum
Compress-Archive -CompressionLevel Optimal -Force -Path target/release/deno${env:EXE_EXT} -DestinationPath target/release/deno-${env:GH_MATRIX_ARCH}-pc-windows-msvc.zip
Get-FileHash target/release/deno-${env:GH_MATRIX_ARCH}-pc-windows-msvc.zip -Algorithm SHA256 | Format-List > target/release/deno-${env:GH_MATRIX_ARCH}-pc-windows-msvc.zip.sha256sum
Compress-Archive -CompressionLevel Optimal -Force -Path target/release/denort${env:EXE_EXT} -DestinationPath target/release/denort-${env:GH_MATRIX_ARCH}-pc-windows-msvc.zip
Get-FileHash target/release/denort-${env:GH_MATRIX_ARCH}-pc-windows-msvc.zip -Algorithm SHA256 | Format-List > target/release/denort-${env:GH_MATRIX_ARCH}-pc-windows-msvc.zip.sha256sum
Compress-Archive -CompressionLevel Optimal -Force -Path target/release/denort${env:LIB_EXT} -DestinationPath target/release/libdenort-${env:GH_MATRIX_ARCH}-pc-windows-msvc.zip
Get-FileHash target/release/libdenort-${env:GH_MATRIX_ARCH}-pc-windows-msvc.zip -Algorithm SHA256 | Format-List > target/release/libdenort-${env:GH_MATRIX_ARCH}-pc-windows-msvc.zip.sha256sum
try {
  Move-Item target/release/denort${env:EXE_EXT} target/release/denort${env:V8_BACKUP_SUFFIX}${env:EXE_EXT}
  Move-Item target/release/denort${env:LIB_EXT} target/release/denort${env:V8_BACKUP_SUFFIX}${env:LIB_EXT}
  cargo build --release --locked -p denort --no-default-features --features quickjs
  if ($LASTEXITCODE -ne 0) { throw "QuickJS denort build failed" }
  cargo build --release --locked -p denort_desktop --no-default-features --features quickjs
  if ($LASTEXITCODE -ne 0) { throw "QuickJS denort_desktop build failed" }
  Compress-Archive -CompressionLevel Optimal -Force -Path target/release/denort${env:EXE_EXT} -DestinationPath target/release/denort-${env:QUICKJS_SUFFIX}-${env:GH_MATRIX_ARCH}-pc-windows-msvc.zip
  Get-FileHash target/release/denort-${env:QUICKJS_SUFFIX}-${env:GH_MATRIX_ARCH}-pc-windows-msvc.zip -Algorithm SHA256 | Format-List > target/release/denort-${env:QUICKJS_SUFFIX}-${env:GH_MATRIX_ARCH}-pc-windows-msvc.zip.sha256sum
  Compress-Archive -CompressionLevel Optimal -Force -Path target/release/denort${env:LIB_EXT} -DestinationPath target/release/libdenort-${env:QUICKJS_SUFFIX}-${env:GH_MATRIX_ARCH}-pc-windows-msvc.zip
  Get-FileHash target/release/libdenort-${env:QUICKJS_SUFFIX}-${env:GH_MATRIX_ARCH}-pc-windows-msvc.zip -Algorithm SHA256 | Format-List > target/release/libdenort-${env:QUICKJS_SUFFIX}-${env:GH_MATRIX_ARCH}-pc-windows-msvc.zip.sha256sum
} finally {
  if (Test-Path target/release/denort${env:V8_BACKUP_SUFFIX}${env:EXE_EXT}) { Move-Item -Force target/release/denort${env:V8_BACKUP_SUFFIX}${env:EXE_EXT} target/release/denort${env:EXE_EXT} }
  if (Test-Path target/release/denort${env:V8_BACKUP_SUFFIX}${env:LIB_EXT}) { Move-Item -Force target/release/denort${env:V8_BACKUP_SUFFIX}${env:LIB_EXT} target/release/denort${env:LIB_EXT} }
}
target/release/deno${env:EXE_EXT} -A tools/release/create_symcache.ts target/release/deno-${env:GH_MATRIX_ARCH}-pc-windows-msvc.symcache
