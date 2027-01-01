# Finds MSYS2's UCRT64 tools: $env:MSYS2_ROOT, then .tools\msys64 in this repo, then C:\msys64.
$found = @($env:MSYS2_ROOT, "$PSScriptRoot\..\.tools\msys64", 'C:\msys64') |
    Where-Object { $_ -and (Test-Path "$_\ucrt64\bin\g++.exe") } | Select-Object -First 1
if (!$found) { throw 'MSYS2 with its UCRT64 tools was not found. See "Build it yourself" in README.md.' }
(Resolve-Path $found).Path
