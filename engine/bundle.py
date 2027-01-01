"""Copies the engine and every DLL it needs into one folder.

Usage: bundle.py MSYS2_FOLDER [OUT]"""
import re, shutil, subprocess, sys, tempfile, time
from pathlib import Path
root = Path(__file__).resolve().parents[1]
tools = Path(sys.argv[1]) / 'ucrt64/bin'
out = Path(sys.argv[2]) if len(sys.argv) > 2 else root / '.build/dist'
out.mkdir(parents=True, exist_ok=True)


def clean():
    for old in out.glob('*.old-*'):
        try:
            old.unlink()
        except OSError:
            pass  # still in use; it goes next time


def put(new, to):
    """Windows won't overwrite a DLL that is in use, but it can be renamed."""
    if to.exists():
        if to.read_bytes() == new.read_bytes():
            return
        to.rename(to.with_name(f'{to.name}.old-{time.time_ns()}'))
    shutil.copy2(new, to)


clean()
scratch = tempfile.TemporaryDirectory()
new = Path(scratch.name)
todo, done = [root / '.build/engine/engine/dvnc_engine.dll'], set()
while todo:
    dll = todo.pop()
    if dll.name in done:
        continue
    done.add(dll.name)
    shutil.copy2(dll, new)
    subprocess.run([tools / 'strip.exe', '--strip-unneeded', new / dll.name], check=False)
    put(new / dll.name, out / dll.name)
    text = subprocess.run([tools / 'objdump.exe', '-p', dll], capture_output=True, text=True, check=True).stdout
    todo += [tools / n for n in re.findall(r'DLL Name: (\S+)', text) if (tools / n).exists()]
clean()
print(len(done), 'files', round(sum((out / n).stat().st_size for n in done) / 1e6, 1), 'MB')
