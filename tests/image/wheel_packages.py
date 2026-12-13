#!/usr/bin/env python3
"""Native, build-side acceptance of the unmodified per-wheel fixup and final join."""

import argparse
from email.parser import BytesParser
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


XAU = "libXau-154567c4.so.6.0.0"
CASES = {
    "pillow.libs/libxcb-9065bb12.so.1.1.0": f"pillow.libs/{XAU}",
    **{
        f"pynvvideocodec./{name}": f"pynvvideocodec./{XAU}"
        for name in (
            "libxcb-5ddf6756.so.1.1.0",
            "libxcb-shape-7716c890.so.0.0.0",
            "libxcb-shm-0be6dfbf.so.0.0.0",
            "libxcb-xfixes-6de855b8.so.0.0.0",
        )
    },
    **{
        f"triton/plugins/{name}": "triton/_C/libtriton.so"
        for name in (
            "libMLIRDialectPlugin.so",
            "libMLIRDialectPlugin.so.23.0git",
            "libTritonPluginsTestLib.so",
        )
    },
}


def store_root(file):
    relative = file.resolve(strict=True).relative_to("/nix/store")
    return relative.parts[0]


def check(runtime, full):
    site = runtime / "lib/python3.12/site-packages"
    assert store_root(site / f"pillow.libs/{XAU}") != store_root(
        site / f"pynvvideocodec./{XAU}"
    )
    assert store_root(site / "triton/_C/libtriton.so") != store_root(
        site / "tokenspeed_triton/_C/libtriton.so"
    )
    result = {}
    for consumer, provider in CASES.items():
        elf = (site / consumer).resolve(strict=True)
        lib = (site / provider).resolve(strict=True)
        assert store_root(elf) == store_root(lib), (elf, lib)
        tags = subprocess.check_output(["readelf", "-dW", elf], text=True)
        assert lib.name in re.findall(r"\(NEEDED\).*?\[(.*?)\]", tags)
        (rpath,) = re.findall(r"\((?:RUNPATH|RPATH)\).*?\[(.*?)\]", tags)
        first = next(
            Path(d) / lib.name
            for d in rpath.split(":")
            if (Path(d) / lib.name).is_file()
        )
        assert first.resolve() == lib, (elf, first, lib)
        # A fresh process for each DSO: a previously loaded SONAME must not
        # accidentally make a bad search path look correct.
        script = """import ctypes, os, pathlib, sys
ctypes.CDLL(sys.argv[1], mode=os.RTLD_NOW | os.RTLD_LOCAL)
assert sys.argv[2] in {line.split(maxsplit=5)[-1].strip() for line in pathlib.Path('/proc/self/maps').read_text().splitlines()}
"""
        subprocess.run(
            [runtime / "bin/python3", "-IB", "-c", script, elf, lib], check=True
        )
        with elf.open("rb") as f:
            result[consumer] = {
                "sha256": hashlib.file_digest(f, "sha256").hexdigest(),
                "provider": str(lib),
                "runpath": rpath,
            }
    if full:
        lock = (
            Path(__file__).resolve().parents[2] / "image/nix/components/engine/vllm.lock"
        )
        wanted = {
            w["name"]: w["version"] for w in json.loads(lock.read_bytes())["wheels"]
        }
        installed = {}
        stores = set()
        for metadata in site.glob("*.dist-info/METADATA"):
            with metadata.open("rb") as f:
                info = BytesParser().parse(f, headersonly=True)
            name = re.sub(r"[-_.]+", "-", info["Name"]).lower()
            assert name not in installed, name
            installed[name] = info["Version"]
            stores.add(store_root(metadata))
        assert installed == wanted and len(stores) == len(wanted)
        # Check the GPU wheel can also execute ordinary CPU work without a GPU.
        subprocess.run(
            [
                runtime / "bin/python3",
                "-IB",
                "-c",
                "import torch, triton; from PIL import Image; assert torch.tensor([2, 3], device='cpu').sum().item() == 5 and Image.new('RGB', (1, 1)).size == (1, 1)",
            ],
            check=True,
        )
    return result


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("fixture assertions must be enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("--full", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        os.environ.update(HOME=tmp, TMPDIR=tmp)
        result = check(args.runtime.resolve(strict=True), args.full)
    args.receipt.write_text(json.dumps(result, indent=2) + "\n")
    print(f"Loaded and verified {len(result)} installed ELF providers")
