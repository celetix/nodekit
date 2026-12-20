"""Offline diagnostic boot of the measured INIT drive functions with GPT media.
Use a disposable native builder and a diagnostic x86_64 kernel supporting a cpio
initramfs. This fixture neither executes a model nor qualifies a release image.
"""
import argparse
import gzip
from pathlib import Path
import shutil
import subprocess
import tempfile
from init_fixture import node


INIT = r'''
# No guest networking in this fixture; leave the real disk operations intact.
stop() { printf 'STOP:%s\n' "$1"; exit 125; }
must() { [ "$2" = ip ] || clean "$@" || exit 98; }
b=/bin/busybox-init
"$b" mount -t devtmpfs devtmpfs /dev
exec </dev/null >/dev/console 2>&1
trap 'printf "MODEL-DISK-PROBE-ERROR\n"; exec "$b" poweroff -f' EXIT
"$b" mount -t sysfs -o ro sysfs /sys
"$b" mount -t proc proc /proc
"$b" mkfifo /run/log/system.pipe
n=0
while [ ! -b /dev/vda1 ] || [ ! -b /dev/nvme0n1p1 ]; do
    [ "$n" -lt 10 ]; "$b" sleep 1; n=$((n+1))
done
read_config
[ ! -e /run/config-drive ]
[ "$cfg_host:$cfg_gateway" = '192.0.2.21/24:192.0.2.1' ]
[ "$("$b" stat -c '%u:%g:%a' /run/model-host)" = '0:0:444' ]
[ "$cfg_model_host" = 'models.example' ]
configure_static
mount_disk
IFS= read -r line </etc/resolv.conf; [ "$line" = 'nameserver 192.0.2.2' ]
IFS= read -r marker </run/data-disk/marker; [ "$marker" = 'fixture-data' ]
flags=
while read -r id parent num root target opts rest; do
    [ "$target" != /run/config-drive ] || exit 22
    if [ "$target" = /run/data-disk ]; then flags=$opts; fi
done </proc/self/mountinfo
for want in rw nosuid nodev noexec; do case ",$flags," in *,"$want",*) ;; *) exit 23 ;; esac; done
"$b" umount /run/data-disk
trap - EXIT
printf 'MODEL-DISK-PROBE-PASSED\n'
exec "$b" poweroff -f
'''


def volume(work, label, name, content):
    root = work / label
    root.mkdir()
    (root / name).write_text(content)
    image = work / (label + '.raw')
    with image.open('xb') as target:
        target.truncate(68 << 20)
    subprocess.run(['sfdisk', '--quiet', image], check=True, text=True,
                   input=f'label: gpt\nstart=2048,size=131072,type=L,name="{label}"\n')
    subprocess.run(['mke2fs', '-q', '-F', '-t', 'ext4', '-O', 'verity', '-b', '4096',
                    '-E', 'offset=1048576', '-d', root, image, '16384'], check=True)
    return image


def probe(args, work):
    root = work / 'root'
    for name in ['dev', 'sys', 'proc', 'run/log', 'bin', 'etc']:
        (root / name).mkdir(parents=True)
    (root / 'etc/resolv.conf').touch()
    shutil.copyfile(args.busybox, root / 'bin/busybox-init')
    (root / 'bin/busybox-init').chmod(0o755)
    functions, _ = node('static').split('# No arguments: supervisor only.', 1)
    (root / 'init').write_text(functions + INIT)
    (root / 'init').chmod(0o755)
    paths = [str(p.relative_to(root)) for p in sorted(root.rglob('*'))]
    cpio = subprocess.run(['cpio', '-o', '-H', 'newc'], cwd=root,
                          input=('\n'.join(paths) + '\n').encode(), stdout=subprocess.PIPE, check=True)
    initrd = work / 'fixture.cpio.gz'
    initrd.write_bytes(gzip.compress(cpio.stdout, mtime=0))
    config = volume(work, 'NODEKIT_CONFIG', 'config.env', '''HOST=192.0.2.21/24
GATEWAY=192.0.2.1
DNS=192.0.2.2
DISK_LABEL=CUSTOM_DATA
MODEL_HOST=models.example
''')
    data = volume(work, 'CUSTOM_DATA', 'marker', 'fixture-data\n')
    cmd = ['qemu-system-x86_64', '-machine', 'q35,accel=tcg', '-cpu', 'max', '-m', '768',
           '-smp', '1', '-nodefaults', '-display', 'none', '-serial', 'stdio', '-monitor', 'none',
           '-nic', 'none', '-no-reboot', '-kernel', args.kernel, '-initrd', initrd,
           '-drive', f'if=none,id=cfg,format=raw,readonly=on,file={config}',
           '-device', 'virtio-blk-pci,drive=cfg,addr=4',
           '-drive', f'if=none,id=data,format=raw,file={data}',
           '-device', 'nvme,serial=fixture,drive=data,addr=5']
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120, check=False)
    args.log.write_bytes(result.stdout)
    if result.returncode or b'\nMODEL-DISK-PROBE-PASSED' not in result.stdout or b'MODEL-DISK-PROBE-ERROR' in result.stdout:
        raise RuntimeError(f'guest mount checks failed; see {args.log}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ['kernel', 'busybox', 'log']:
        parser.add_argument('--' + option, type=Path, required=True)
    with tempfile.TemporaryDirectory(prefix='nodekit-model-disk-') as directory:
        probe(parser.parse_args(), Path(directory))
