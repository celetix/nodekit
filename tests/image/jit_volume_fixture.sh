#!/bin/bash
# Native disposable fixture, not guest INIT. Usage inside unshare -mpfn --mount-proc:
# bash jit_volume_fixture.sh ABSOLUTE_engine.squashfs /nix/store/...-celetix-vllm-engine-...
set -euo pipefail
[[ $$ == 1 && $# == 2 && $EUID == 0 && $1 == /* && $2 == /nix/store/* ]]
mount --make-rprivate /
work=$(mktemp -d /var/tmp/nk-jit.XXXXXXXX);v=$work/volume;r=$work/root
finish() { umount -R "$r" 2>/dev/null || :;umount "$v" 2>/dev/null || :;rmdir "$r" "$v" "$work"; };trap finish EXIT
mkdir "$v" "$r";mount -t squashfs -o loop,ro,nodev,nosuid "$1" "$v"
mount -t tmpfs -o size=2m,nosuid,nodev tmpfs "$r";mkdir -p "$r"/{bin,nix,usr,dev/shm,proc,tmp,jit};for d in bin nix usr;do mount --bind "$v/$d" "$r/$d";mount -o remount,bind,ro,nosuid,nodev "$r/$d";done
for d in null zero random urandom;do touch "$r/dev/$d";mount --bind "/dev/$d" "$r/dev/$d";done
mount -t proc -o ro,nosuid,nodev,noexec,hidepid=2 proc "$r/proc";mount -t tmpfs -o size=2g,nr_inodes=262144,mode=0700,uid=10003,gid=10003,nosuid,nodev tmpfs "$r/jit"
mount -o remount,ro,nosuid,nodev "$r"
path=$(grep -F 'export PATH=' "$v$2/bin/engine");path=${path#*\"};path=${path%\"};[[ $path == "$2/runtime/bin:"* ]]
driver=$(grep '^export LD_LIBRARY_PATH=' "$v$2/bin/engine");driver=${driver#*=}
[[ $driver == /nix/store/*/lib && $driver != *:* && -f "$v$driver/libcuda.so.1" && -f "$v$driver/libnvidia-ml.so.1" ]]
for phase in cold warm;do
    mount -t tmpfs -o size=1g,mode=0700,uid=10003,gid=10003,nosuid,nodev tmpfs "$r/tmp";mount -t tmpfs -o size=128m,mode=0700,uid=10003,gid=10003,nosuid,nodev,noexec tmpfs "$r/dev/shm"
    env -i HOME=/tmp TMPDIR=/tmp PATH="$path" LD_LIBRARY_PATH="$driver" HF_HUB_OFFLINE=1 TRITON_CACHE_DIR=/jit/triton TORCHINDUCTOR_CACHE_DIR=/jit/inductor CUDA_CACHE_PATH=/jit/cuda VLLM_CACHE_ROOT=/jit/vllm TORCH_EXTENSIONS_DIR=/jit/extensions FLASHINFER_WORKSPACE_BASE=/jit/flashinfer /usr/sbin/chroot --userspec=10003:10003 "$r" "$2/runtime/bin/python" -IB - "$phase" <<'PY'
import ctypes, json, os, pathlib, shutil, sys, torch
# Only the measured volume's store is mounted here. No host CUDA library,
# GPU device or successful CUDA initialization is needed for a dlopen test.
assert os.getuid() == 10003 and not pathlib.Path('/dev/nvidia0').exists()
driver = pathlib.Path(os.environ['LD_LIBRARY_PATH'])
handles = [ctypes.CDLL(name, mode=os.RTLD_NOW | os.RTLD_LOCAL) for name in ('libcuda.so.1', 'libnvidia-ml.so.1')]
maps = {line.split(maxsplit=5)[-1].strip() for line in pathlib.Path('/proc/self/maps').read_text().splitlines()}
assert all(str((driver / handle._name).resolve(strict=True)) in maps for handle in handles)
from torch._inductor import config
config.compile_threads = 1
torch.set_num_threads(1)
assert shutil.which('gcc') and not pathlib.Path('/attestation').exists()
@torch.compile(backend='inductor',fullgraph=True)
def compute(x):
    return torch.sin(x) + x * 3
x = torch.arange(257,dtype=torch.float32)
torch.testing.assert_close(compute(x), torch.sin(x)+x*3)
cache=pathlib.Path('/jit/inductor'); outputs={str(p):[p.stat().st_ino,p.stat().st_mtime_ns] for p in cache.rglob('*.so')}; assert outputs,'no compiled libraries'
receipt=pathlib.Path('/jit/fixture-cache.json')
if sys.argv[1]=='cold': receipt.write_text(json.dumps(outputs))
else: assert outputs==json.loads(receipt.read_text()),'compiled libraries rebuilt or replaced'
print(sys.argv[1],len(outputs),'CPU JIT libraries',torch.__version__,flush=True)
PY
    umount "$r/dev/shm" "$r/tmp"
done
