# Builds the engine and the app, then puts a ready-to-run copy in the D-VNC folder.
# With -Zip it also makes the zip for the download page.
param([switch]$Zip)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$out = Join-Path $root 'D-VNC'

$msys = & "$root\engine\msys2.ps1"
& "$root\engine\build.ps1"
if ($LASTEXITCODE) { exit $LASTEXITCODE }
# Without this the program would carry this computer's folder names
$env:CARGO_ENCODED_RUSTFLAGS = "--remap-path-prefix=$env:USERPROFILE=~", "--remap-path-prefix=$root=D-VNC" -join [char]0x1f
Push-Location "$root\app"
try { cargo build --release --bin D-VNC } finally { Pop-Location }
if ($LASTEXITCODE) { exit $LASTEXITCODE }

New-Item -ItemType Directory -Force "$out\engine" | Out-Null
python "$root\engine\bundle.py" $msys "$out\engine"
if ($LASTEXITCODE) { exit $LASTEXITCODE }
python "$root\engine\bundle.py" $msys
if ($LASTEXITCODE) { exit $LASTEXITCODE }
# Windows won't overwrite a program that is running, but it can be renamed. The
# renamed one goes at the next build after it was closed.
Get-ChildItem $out -Filter 'D-VNC.old*.exe' | Remove-Item -ErrorAction SilentlyContinue
if (Test-Path "$out\D-VNC.exe") { Rename-Item "$out\D-VNC.exe" "D-VNC.old-$(Get-Date -Format yyyyMMddHHmmss).exe" }
Copy-Item "$root\.build\target\release\D-VNC.exe" $out
Get-ChildItem $out -Filter 'D-VNC.old*.exe' | Remove-Item -ErrorAction SilentlyContinue
python "$root\engine\licences.py" $msys $out
if ($LASTEXITCODE) { exit $LASTEXITCODE }
"Ready: $out\D-VNC.exe"
if ($Zip) {
    # A copy to share, without leftovers from older builds
    $version = (Select-String -Path "$root\app\Cargo.toml" -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
    $share = "$root\.build\share"
    Remove-Item -Recurse -Force $share -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force "$share\D-VNC\engine" | Out-Null
    Copy-Item "$out\D-VNC.exe" "$share\D-VNC"
    Copy-Item "$out\engine\*.dll" "$share\D-VNC\engine"
    Copy-Item -Recurse "$out\licences" "$share\D-VNC"
    # Microsoft's runtime, which many PCs don't have. These files may be shared with a program.
    $vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -property installationPath
    $runtime = Get-Item "$vs\VC\Redist\MSVC\*\x64\Microsoft.VC*.CRT" | Sort-Object { [version]$_.Parent.Parent.Name } | Select-Object -Last 1
    Copy-Item "$runtime\msvcp140.dll", "$runtime\vcruntime140.dll", "$runtime\vcruntime140_1.dll" "$share\D-VNC"
    "msvcp140.dll, vcruntime140.dll and vcruntime140_1.dll are Microsoft's Visual C++ runtime, unmodified. (c) Microsoft Corporation." |
        Set-Content -Encoding utf8 "$share\D-VNC\licences\Microsoft runtime.txt"
    Compress-Archive "$share\D-VNC" "$share\D-VNC-$version-windows-x64.zip"
    "To share: $share\D-VNC-$version-windows-x64.zip"
}
