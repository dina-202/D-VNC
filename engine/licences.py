"""Writes the licences of everything inside the finished app.

Usage: licences.py MSYS2_FOLDER APP_FOLDER    (after bundle.py and cargo build)"""
import json, os, re, shutil, subprocess, sys
from pathlib import Path
root = Path(__file__).resolve().parents[1]
msys, app = Path(sys.argv[1]), Path(sys.argv[2])
out = app / 'licences'
shutil.rmtree(out, ignore_errors=True)
out.mkdir(parents=True)

shutil.copy2(root / 'LICENSE', out / 'D-VNC.txt')
shutil.copy2(root / 'third_party/tigervnc/LICENCE.TXT', out / 'TigerVNC.txt')
shutil.copy2(root / 'app/ui/icons/LICENSE', out / 'Lucide icons.txt')
for text in (root / 'engine/licences').glob('*.txt'):
    shutil.copy2(text, out)

# The engine's DLLs: which MSYS2 package each one is from
packages = {}
for folder in (msys / 'var/lib/pacman/local').iterdir():
    if not folder.is_dir():
        continue
    files = (folder / 'files').read_text('utf8')
    dlls = [d.name for d in (app / 'engine').glob('*.dll') if f'ucrt64/bin/{d.name}\n' in files]
    if dlls:
        desc = dict(re.findall(r'%(\w+)%\n(.*?)\n\n', (folder / 'desc').read_text('utf8') + '\n\n', re.S))
        packages[desc['NAME']] = (dlls, desc)
known = {d for dlls, _ in packages.values() for d in dlls} | {'dvnc_engine.dll'}
unknown = {d.name for d in (app / 'engine').glob('*.dll')} - known
assert not unknown, unknown
text = ['The engine folder holds these libraries. They are unmodified builds from https://www.msys2.org.',
        'You may replace any of them with your own build. GPL is in D-VNC.txt and TigerVNC.txt.', '']
for name, (dlls, d) in sorted(packages.items()):
    short = name.removeprefix('mingw-w64-ucrt-x86_64-')
    text += [f'{short} {d["VERSION"]}: {", ".join(sorted(dlls))}',
             '  Licence: ' + ', '.join(d['LICENSE'].replace('spdx:', '').split('\n')),
             f'  Website: {d["URL"]}',
             f'  Source: https://repo.msys2.org/mingw/sources/{d["BASE"]}-{d["VERSION"]}.src.tar.zst', '']
    texts = msys / 'ucrt64/share/licenses' / short
    if texts.is_dir():
        shutil.copytree(texts, out / short)
(out / 'Engine libraries.txt').write_text('\n'.join(text), 'utf8')

# The Rust libraries inside D-VNC.exe
meta = json.loads(subprocess.run(
    ['cargo', 'metadata', '--format-version', '1', '--locked', '--filter-platform', 'x86_64-pc-windows-msvc'],
    cwd=root / 'app', capture_output=True, check=True).stdout)
used = {n['id'] for n in meta['resolve']['nodes']}
texts, listing, bare = {}, [], []
for p in sorted(meta['packages'], key=lambda p: p['name']):
    if p['id'] not in used or p['name'] == 'dvnc':
        continue
    listing.append(f'{p["name"]} {p["version"]}: {p["license"]}, {p["repository"] or "https://crates.io/crates/" + p["name"]}')
    folder = Path(p['manifest_path']).parent
    found = [f for f in folder.iterdir()
             if re.match(r'(?i)(un)?licen[sc]e|copying|notice|copyright', f.name)]
    found = [f for x in found for f in (sorted(x.rglob('*')) if x.is_dir() else [x]) if f.is_file() and f.suffix != '.rs']
    for f in found:
        texts.setdefault(f.read_text('utf8', 'replace').replace('\r\n', '\n').strip(), set()).add(p['name'])
    if not found:
        bare.append(f'{p["name"]}: {p["license"]}, by {", ".join(re.sub(r" *<.*?>", "", a) for a in p["authors"]) or "its contributors"}')
skia = max((root / '.build/target/release/build').glob('skia-bindings-*/out/skia/LICENSE_SKIA'), key=os.path.getmtime)
line = '\n\n' + '=' * 80 + '\n'
(out / 'Rust libraries.txt').write_text(
    'D-VNC.exe is built from these libraries:\n\n' + '\n'.join(listing)
    + '\n\nThese come without a licence file of their own. The texts of their licences are below, from others:\n\n'
    + '\n'.join(bare) + line + 'Skia\n\n' + skia.read_text('utf8')
    + ''.join(line + ', '.join(sorted(names)) + '\n\n' + t for t, names in texts.items()) + '\n', 'utf8')
print(len(listing), 'Rust libraries,', len(packages), 'engine packages')
