# Builds the engine and the app, then puts a ready-to-run copy in the D-VNC folder.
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

New-Item -ItemType Directory -Force "$out\engine", "$out\licences" | Out-Null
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
Copy-Item "$root\third_party\tigervnc\LICENCE.TXT" "$out\licences\TigerVNC.txt"
Copy-Item "$root\LICENSE" "$out\licences\D-VNC.txt"
Copy-Item "$root\app\ui\icons\LICENSE" "$out\licences\Lucide icons.txt"
# The licences of the MSYS2 libraries the engine uses
$shared = "$msys\ucrt64\share\licenses"
foreach ($name in 'brotli', 'libffi', 'libgcc', 'libstdc++', 'libwinpthread', 'gettext-runtime', 'libiconv',
    'libjpeg-turbo', 'pixman', 'libtasn1', 'libunistring', 'zlib', 'zstd') {
    if (Test-Path "$shared\$name") { Copy-Item -Recurse -Force "$shared\$name" "$out\licences\" }
}
@'
The engine folder also holds GnuTLS, Nettle, GMP, libidn2 and p11-kit, unmodified builds from
https://packages.msys2.org. GnuTLS, Nettle, GMP and libidn2 are under the GNU LGPL, p11-kit is
under a BSD licence. Their source is linked from each package's page there.
'@ | Set-Content -Encoding utf8 "$out\licences\Other libraries.txt"
"Ready: $out\D-VNC.exe"
