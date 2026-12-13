# Only evaluate the selected engine. Both implement the same private UDS protocol.
{ pkgs, build, compilerCheck, linkFlags, platform, driver, selection, registration }:
let
  engine = if selection.backend == "vllm" && selection.platform == "cuda" then
    pkgs.callPackage ./vllm.nix { driver = driver.user; }
  else if selection.backend == "mock" && selection.platform == "none" then
    import ./mock.nix { inherit pkgs build compilerCheck linkFlags; }
  else throw "unsupported engine backend/platform pair";
  engineShell = pkgs.bash;
  policy = {
    inherit (selection) backend;
    entrypoint = "/usr/bin/engine";
    inherit (platform) deviceProfile;
    modelIntegrity = engine.nodekitModelIntegrity;
  };
  # One backend choice drives Rust compilation and the matching kernel.
  # No fallback to an unchecked model path for an unknown recipe.
  verity = policy.modelIntegrity == "fs-verity";
  # One reference graph drives both the SquashFS inputs and the descriptor.
  closure = pkgs.closureInfo { rootPaths = [ engine engineShell ]; };
  volume = pkgs.runCommand "nodekit-engine-volume" {
    nativeBuildInputs = [ pkgs.squashfsTools pkgs.python3 ];
    passthru.verification = pkgs.linkFarm "nodekit-engine-inputs" { inherit engine engineShell closure; };
    # The only outputs are a closed guest filesystem and its guest descriptor.
    # Embedded store names resolve inside SquashFS, never in the builder store.
    # Keep the actual sources pinned separately through independent verification.
    __structuredAttrs = true;
    unsafeDiscardReferences.out = true;
    allowSubstitutes = false;
  } ''
    set -euo pipefail
    test -f ${engine}/bin/engine && test -x ${engine}/bin/engine
    mkdir -p "$out"
    python3 - ${closure}/store-paths <<'PY'
import os, pathlib, stat, sys
roots = set(pathlib.Path(sys.argv[1]).read_text().splitlines())
def contained(path):
    return any(str(p) in roots for p in (path, *path.parents))

def check(p):
    mode = os.lstat(p).st_mode
    if stat.S_ISLNK(mode):
        target = os.readlink(p)
        if os.path.isabs(target) and not contained(pathlib.Path(target)):
            raise RuntimeError('absolute symlink outside engine closure')
        lexical = pathlib.Path(os.path.normpath(os.path.join(os.path.dirname(p), target)))
        if not contained(lexical) or not contained(pathlib.Path(p).resolve(strict=True)):
            raise RuntimeError('unclosed engine symlink')
    elif not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)) or mode & 0o6000:
        raise RuntimeError('unsupported engine inode')

for root in sorted(roots):
    check(root)
    if not os.path.islink(root):
        for base, dirs, files in os.walk(root, followlinks=False):
            for name in dirs + files:
                check(os.path.join(base, name))
PY
    # Only these immutable roots are recursive sources; never pass /nix/store
    # itself. -no-strip retains their nix/store/... paths. No tar reader or
    # unpacked staging tree. Define the guest links and ancestor modes explicitly.
    LC_ALL=C sort ${closure}/store-paths > paths
    mapfile -t roots < paths
    test "''${#roots[@]}" -gt 0
    defs="$PWD/scaffold.pseudo"
    cat > "$defs" <<'EOF'
bin d 0755 0 0
bin/sh s 0777 0 0 ${engineShell}/bin/sh
usr d 0755 0 0
usr/bin d 0755 0 0
usr/bin/engine s 0777 0 0 ${engine}/bin/engine
nix m 0755 0 0
nix/store m 0755 0 0
EOF
    unset SOURCE_DATE_EPOCH # explicit fixed inode and superblock times below
    # NARs omit directory modes. The CA bootstrap uses 0755 directories,
    # while an ordinary store uses 0555. Normalize only the packaged roots.
    cd /
    mksquashfs "''${roots[@]#/}" "$out/engine.squashfs" -no-strip -pf "$defs" \
      -action 'chmod(0555)@type(d)&&subpathname(/nix/store/*)' \
      -noappend -all-root -root-mode 0777 -no-xattrs -no-hardlinks -tailends \
      -comp zstd -Xcompression-level 3 -processors 1 -all-time 1 -mkfs-time 1 -no-progress -exit-on-error
    unsquashfs -s "$out/engine.squashfs" >/dev/null
    python3 - "$out" <<'PY'
from pathlib import Path
import hashlib, json, re, subprocess, sys
${registration}
out = Path(sys.argv[1])
reg = registration(Path('${closure}'))
if not {'${engine}', '${engineShell}'} <= reg.keys():
    raise ValueError('missing engine or shell root')
hashes = subprocess.check_output([
    '${pkgs.nix}/bin/nix', '--extra-experimental-features', 'nix-command',
    'hash', 'convert', '--to', 'sri',
    *(h for h,_,_ in reg.values())], text=True).splitlines()
closure = {p:dict(narHash=h,references=reg[p][2]) for p,h in zip(reg,hashes,strict=True)}
closure_hash = hashlib.sha256(json.dumps(closure,separators=(',',':')).encode()).hexdigest()
volume = out/'engine.squashfs'
with volume.open('rb') as stream:
    digest = hashlib.file_digest(stream,'sha256').hexdigest()
desc = dict(schema=3,package='${policy.backend}',store_path='${engine}',
            model_integrity='${policy.modelIntegrity}',
            closure_sha256=closure_hash,sha256=digest,bytes=volume.stat().st_size,
            entrypoint='${policy.entrypoint}',device_profile='${policy.deviceProfile}')
(out/'engine-artifact.json').write_text(json.dumps(desc,separators=(',',':')))
PY
  '';
in assert pkgs.lib.assertMsg verity "unsupported engine model read policy";
{
  inherit volume;
  cargoFeatures = pkgs.lib.optional verity "fs-verity";
  kernelConfig = pkgs.lib.optionalString verity "CONFIG_FS_VERITY=y\n";
}
