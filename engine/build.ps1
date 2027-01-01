# Builds the engine DLL and the test server with MSYS2's tools.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$ucrt = "$(& "$PSScriptRoot\msys2.ps1")\ucrt64".Replace('\', '/')
$build = Join-Path $root '.build\engine'
$env:Path = "$ucrt/bin;$env:Path"
if (!(Test-Path "$build\build.ninja")) {
    & "$ucrt/bin/cmake.exe" -G Ninja -S "$root\third_party\tigervnc" -B $build -DCMAKE_BUILD_TYPE=Release `
        "-DCMAKE_PREFIX_PATH=$ucrt" "-DCMAKE_C_COMPILER=$ucrt/bin/gcc.exe" `
        "-DCMAKE_CXX_COMPILER=$ucrt/bin/g++.exe" "-DCMAKE_RC_COMPILER=$ucrt/bin/windres.exe"
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
}
& "$ucrt/bin/cmake.exe" --build $build --target dvnc_engine dvnc_testserver
exit $LASTEXITCODE
