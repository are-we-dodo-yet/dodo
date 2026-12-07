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
} finally {
  if (Test-Path "target/release/denort.v8.exe") {
    Move-Item -Force "target/release/denort.v8.exe" "target/release/denort.exe"
  }

  if (Test-Path "target/release/denort.v8.dll") {
    Move-Item -Force "target/release/denort.v8.dll" "target/release/denort.dll"
  }
}
