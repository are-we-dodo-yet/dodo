$env:PATH -split ";" |
  Where-Object { Test-Path "$_\python.exe" } |
  Select-Object -Skip 1 |
  ForEach-Object { Move-Item "$_" "$_.disabled" }
