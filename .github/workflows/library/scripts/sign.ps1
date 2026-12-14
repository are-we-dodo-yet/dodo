Get-FileHash "target/release/deno.exe" -Algorithm SHA256 | Format-List > "target/release/deno-${env:ARCH}-pc-windows-msvc.sha256sum"
Compress-Archive -CompressionLevel Optimal -Force -Path "target/release/deno.exe" -DestinationPath "target/release/deno-${env:ARCH}-pc-windows-msvc.zip"
Get-FileHash "target/release/deno-${env:ARCH}-pc-windows-msvc.zip" -Algorithm SHA256 | Format-List > "target/release/deno-${env:ARCH}-pc-windows-msvc.zip.sha256sum"
Compress-Archive -CompressionLevel Optimal -Force -Path "target/release/denort.exe" -DestinationPath "target/release/denort-${env:ARCH}-pc-windows-msvc.zip"
Get-FileHash "target/release/denort-${env:ARCH}-pc-windows-msvc.zip" -Algorithm SHA256 | Format-List > "target/release/denort-${env:ARCH}-pc-windows-msvc.zip.sha256sum"
Compress-Archive -CompressionLevel Optimal -Force -Path "target/release/denort.dll" -DestinationPath "target/release/libdenort-${env:ARCH}-pc-windows-msvc.zip"
Get-FileHash "target/release/libdenort-${env:ARCH}-pc-windows-msvc.zip" -Algorithm SHA256 | Format-List > "target/release/libdenort-${env:ARCH}-pc-windows-msvc.zip.sha256sum"

try {
  Move-Item "target/release/denort.exe" "target/release/denort.v8.exe"
  Move-Item "target/release/denort.dll" "target/release/denort.v8.dll"

  cargo build --release --locked -p denort --no-default-features --features quickjs

  if ($LASTEXITCODE -ne 0) {
    throw "QuickJS denort build failed"
  }

  cargo build --release --locked -p denort_desktop --no-default-features --features quickjs

  if ($LASTEXITCODE -ne 0) {
    throw "QuickJS denort_desktop build failed"
  }

  Compress-Archive -CompressionLevel Optimal -Force -Path "target/release/denort.exe" -DestinationPath "target/release/denort-quickjs-${env:ARCH}-pc-windows-msvc.zip"
  Get-FileHash "target/release/denort-quickjs-${env:ARCH}-pc-windows-msvc.zip" -Algorithm SHA256 | Format-List > "target/release/denort-quickjs-${env:ARCH}-pc-windows-msvc.zip.sha256sum"
  Compress-Archive -CompressionLevel Optimal -Force -Path "target/release/denort.dll" -DestinationPath "target/release/libdenort-quickjs-${env:ARCH}-pc-windows-msvc.zip"
  Get-FileHash "target/release/libdenort-quickjs-${env:ARCH}-pc-windows-msvc.zip" -Algorithm SHA256 | Format-List > "target/release/libdenort-quickjs-${env:ARCH}-pc-windows-msvc.zip.sha256sum"
} finally {
  if (Test-Path "target/release/denort.v8.exe") {
    Move-Item -Force "target/release/denort.v8.exe" "target/release/denort.exe"
  }

  if (Test-Path "target/release/denort.v8.dll") {
    Move-Item -Force "target/release/denort.v8.dll" "target/release/denort.dll"
  }
}

"target/release/deno.exe" -A "tools/release/create_symcache.ts" "target/release/deno-${env:ARCH}-pc-windows-msvc.symcache"
