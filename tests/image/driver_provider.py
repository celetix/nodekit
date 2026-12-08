"""Native post-build check; no module insertion, NVML init, device or inference.
Usage: python3 driver_provider.py /.../active-engine /.../active-module-kernel
"""
import ctypes
import json
import os
from pathlib import Path
import re
import subprocess
import sys


def load(directory):
    handles = [ctypes.CDLL(name, mode=os.RTLD_NOW | os.RTLD_LOCAL)
               for name in ("libcuda.so.1", "libnvidia-ml.so.1")]
    paths = {line.split(maxsplit=5)[-1].rstrip() for line in Path('/proc/self/maps').read_text().splitlines()}
    for handle in handles:
        path = (directory / handle._name).resolve(strict=True)
        assert str(path) in paths, path


def direct_consumers(engine, directory):
    site = engine / 'runtime/lib/python3.12/site-packages'
    wheels = {p.resolve().parent.parent for p in site.glob('*.dist-info/METADATA')}
    names = {'libcuda.so.1', 'libnvidia-ml.so.1'}
    counts = dict.fromkeys(names, 0)
    seen = set()
    for wheel in wheels:
        for source in wheel.rglob('*.so*'):
            if not source.is_file():
                continue
            elf = source.resolve()
            if elf in seen:
                continue
            seen.add(elf)
            with elf.open('rb') as f:
                if f.read(4) != b'\x7fELF':
                    continue
            tags = subprocess.check_output(['readelf', '-dW', elf], text=True)
            for name in names.intersection(re.findall(r'\(NEEDED\).*?\[(.*?)\]', tags)):
                [search] = re.findall(r'\((?:RUNPATH|RPATH)\).*?\[(.*?)\]', tags)
                first = next(p for part in search.split(':') if (p := Path(part.replace('${ORIGIN}', str(elf.parent)).replace('$ORIGIN', str(elf.parent))) / name).is_file())
                assert first.resolve() == (directory / name).resolve(strict=True), (elf, first)
                counts[name] += 1
    return counts


def check(engine, kernel):
    script = (engine / 'bin/engine').read_text()
    [directory] = re.findall(r'^export LD_LIBRARY_PATH=(/nix/store/[\w.+-]+/lib)$', script, re.M)
    directory = Path(directory)
    [module] = (kernel / 'payload/lib/modules').glob('*/**/nvidia.ko')
    version = subprocess.check_output(['modinfo', '-F', 'version', module], text=True).strip()
    [release] = [p.name for p in (kernel / 'payload/lib/modules').iterdir()]
    assert subprocess.check_output(['modinfo', '-F', 'vermagic', module], text=True).split()[0] == release
    for lib in ('libcuda', 'libnvidia-ml'):
        assert (directory / (lib + '.so.1')).resolve(strict=True).name == lib + '.so.' + version
    subprocess.run([engine / 'runtime/bin/python', '-IB', Path(__file__).resolve(), '--load', directory],
                   env={'LD_LIBRARY_PATH': str(directory), 'LC_ALL': 'C'}, check=True)
    print(json.dumps({'release': release, 'driver_version': version, 'driver_libdir': str(directory),
                      'direct_consumers': direct_consumers(engine, directory)}))


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('fixture assertions must be enabled')
    if len(sys.argv) == 3 and sys.argv[1] == '--load':
        load(Path(sys.argv[2]))
    else:
        check(*map(Path, sys.argv[1:]))
