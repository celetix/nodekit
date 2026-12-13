# Linux boot inputs. Each producer receives only its own seed and source;
# the workspace (including the exact manifest) belongs to Rust and the CA.
{ pkgs, guest, stdenv, build, workspace, identity, inputs, program, staticFlags, compilerCheck, linkFlags }:
let
  inherit (pkgs) lib;
  inherit (identity) target network;
  ca = target == "ca";
  dhcp = network == "dhcp";
  # The CA reconstructs Nodes from the same manifest, but never runs an engine.
  programs = {
    nodekit = program "nodekit" engine.cargoFeatures;
    ca = program "ca" [];
    image = program "image" [];
  };
  config = name: builtins.readFile (./workspace/image/config + "/${name}");
  seed = name: text: pkgs.writeText "nodekit-${name}.config" text;
  initDir = ./workspace/image/init;
  platform = import ./components/platform {
    name = if ca then "none" else inputs.platform;
    pkgs = guest;
    inherit config initDir;
  };
  kernel = import ./components/kernel.nix {
    pkgs = guest;
    inherit stdenv target platform;
    seed = seed target (config "kernel/base.config" + "\n" + config "kernel/${target}.config" + "\n"
      + lib.optionalString (!ca) platform.kernelConfig
      + lib.optionalString dhcp "CONFIG_PACKET=y\n"
      + lib.optionalString (!ca) engine.kernelConfig);
  };
  # Both bootstrap and engine use the pinned closureInfo registration format.
  registration = ''
def registration(path):
    lines = iter((path/'registration').read_text().splitlines())
    records = {}
    for p in lines:
        h,size,drv,count = next(lines),next(lines),next(lines),int(next(lines))
        refs = sorted(next(lines) for i in range(count))
        if not re.fullmatch(r'sha256:[01][0123456789abcdfghijklmnpqrsvwxyz]{51}',h):
            raise ValueError('expected a canonical Nix32 SHA-256 registration')
        if drv or p in records or len(set(refs)) != count: raise ValueError(p)
        records[p]=(h,size,refs)
    roots = (path/'store-paths').read_text().splitlines()
    if not records or sorted(roots) != sorted(records):
        raise ValueError('registration differs from the packaged closure')
    if any(ref not in records for _,_,refs in records.values() for ref in refs):
        raise ValueError('unclosed registration')
    return dict(sorted(records.items()))
'';
  engine = import ./components/engine {
    pkgs = guest;
    inherit registration platform build compilerCheck linkFlags;
    inherit (kernel) driver;
    selection = inputs;
  };
  busybox = import ./components/busybox.nix { inherit pkgs build target config staticFlags; };
  static = ''
    runHook preBuild
    export CFLAGS="-O2 -fPIE -fstack-protector-strong -ffile-prefix-map=$PWD=/usr/src/nodekit-build"
    export LDFLAGS='-static-pie ${staticFlags} -Wl,-z,relro,-z,now,-z,noexecstack'
  '';
  setpriv = import ./components/setpriv.nix { inherit pkgs build static; };
  dhcpcd = import ./components/dhcpcd.nix { inherit pkgs build static; };
  bootstrapTools = {
    env = lib.getBin pkgs.coreutils;
    nix = lib.getBin pkgs.nix;
    nix-store = lib.getBin pkgs.nix;
    sh = lib.getBin pkgs.bashInteractive;
  };
  bootstrap = pkgs.closureInfo { rootPaths = lib.unique (lib.attrValues bootstrapTools ++ [ pkgs.cacert ]); };
  initTools = busybox "init";
  role = pkgs.replaceVars (initDir + "/${target}.sh") (if ca then {
    PROGRAM_PATHS = lib.concatStringsSep " " (lib.mapAttrsToList
      (name: bin: "'${name}:${bin}/bin/${name}'") bootstrapTools);
    CERTIFICATE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
    STORE_PATHS = null; # Only known after closureInfo has run. No import from derivation.
  } else platform.init);
  init = pkgs.runCommand "nodekit-init-${target}-${network}" {} ''
    ${if ca then ''
      LC_ALL=C sort ${bootstrap}/store-paths > paths
      mapfile -t roots < paths
      test "''${#roots[@]}" -gt 0
      printf -v stores "'%s' " "''${roots[@]}"
      substitute ${role} fragment --replace-fail '@STORE_PATHS@' "''${stores% }"
      consumeEntire functions < fragment
    '' else ''
      consumeEntire functions < ${role}
    ''}
    substitute ${./workspace/image/init/init.sh} "$out" \
      --replace-fail '@NETWORK_SETUP_CALL@' 'configure_${network}' \
      --replace-fail '@TARGET_FUNCTIONS@' "$functions"
    ${initTools}/busybox sh -n "$out"
  '';
  parts = {
    inherit init setpriv initTools;
    kernel = kernel.output;
    ntpd = busybox "ntpd";
  } // (if ca then { inherit workspace bootstrap; inherit (programs) ca image; } else { inherit (programs) nodekit; })
    // lib.optionalAttrs dhcp { inherit dhcpcd; hooks = busybox "dhcp"; };
  service = if ca then "ca:x:10001:10001:ca:/tmp" else "nodekit:x:10001:10001:nodekit:/run/nodekit";
  paths = pkgs.writeText "nodekit-root-inputs" (builtins.toJSON {
    parts = parts // lib.optionalAttrs (!ca) { inherit (engine) volume; };
    executables = {
      init = init;
      "bin/busybox-init" = "${initTools}/busybox";
      "usr/sbin/ntpd" = "${parts.ntpd}/ntpd";
      "usr/bin/setpriv" = "${setpriv}/setpriv";
    } // (if ca then {
      "usr/bin/ca" = "${programs.ca}/bin/ca";
      "usr/bin/image" = "${programs.image}/bin/image";
    } else { "usr/bin/nodekit" = "${programs.nodekit}/bin/nodekit"; })
      // lib.optionalAttrs dhcp {
        "usr/sbin/dhcpcd" = "${dhcpcd}/dhcpcd";
        "usr/libexec/dhcpcd-run-hooks" = "${dhcpcd}/dhcpcd-run-hooks";
        "usr/libexec/busybox-dhcp" = "${parts.hooks}/busybox";
      };
    files = { "etc/ntp.conf" = ./workspace/image/config/ntp.conf; } // lib.optionalAttrs (!ca) {
      "etc/ssl/certs/ca-certificates.crt" = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
    } // (if dhcp then {
      "usr/libexec/dhcpcd-hooks/20-resolv.conf" = "${dhcpcd}/20-resolv.conf";
      "etc/dhcpcd.conf" = ./workspace/image/config/dhcpcd.conf;
    } else {});
    text = {
      "etc/hostname" = "nodekit\n";
      "etc/hosts" = "127.0.0.1 localhost nodekit\n";
      "etc/passwd" = ''
        root:x:0:0:root:/:/sbin/nologin
        ${service}:/sbin/nologin
        ntpd:x:10002:10002:ntpd:/run/ntpd:/sbin/nologin
      '';
      "etc/resolv.conf" = "";
    } // lib.optionalAttrs ca { "etc/group" = "root:x:0:\nca:x:10001:\nntpd:x:10002:\n"; };
    links = lib.optionalAttrs dhcp (lib.genAttrs
      ([ "bin/sh" ] ++ map (name: "usr/libexec/dhcpcd-bin/${name}") [ "cat" "chmod" "echo" "mkdir" "rm" ])
      (_: "/usr/libexec/busybox-dhcp"));
  });
  rootfs = pkgs.runCommand "nodekit-${target}-rootfs.ext4" {
    nativeBuildInputs = [ pkgs.e2fsprogs pkgs.python3 ];
    disallowedReferences = lib.optional (!ca) engine.volume;
  } ''
    set -euo pipefail
    export LC_ALL=C TZ=UTC E2FSPROGS_FAKE_TIME=1 SOURCE_DATE_EPOCH=1
    export MKE2FS_CONFIG=${./workspace/image/config/mke2fs.conf}
    python3 - "$out" ${paths} <<'PY'
from pathlib import Path
import sys, os, re, json, stat, subprocess
out = Path(sys.argv[1])
layout = json.loads(Path(sys.argv[2]).read_text())
parts = {k:Path(v) for k,v in layout['parts'].items()}
ca = '${target}' == 'ca'
entries = {}
def add(name, mode, src=None):
    if not re.fullmatch(r'[a-zA-Z0-9/._+@,\[\]-]+',name) or '..' in name.split('/') or name.startswith('/'):
        raise ValueError(name)
    if '/' in name: add(name.rsplit('/',1)[0],0o40755)
    if entries.setdefault(name,(mode,src)) != (mode,src): raise ValueError('duplicate ' + name)
def file(name, src, mode=0o444):
    if not stat.S_ISREG(src.lstat().st_mode) or not re.fullmatch(r'[a-zA-Z0-9/._+@,\[\]-]+',str(src)):
        raise ValueError(src)
    add(name,0o100000|mode,src)
def text(name, value, mode=0o644):
    p = Path('text-' + str(len(entries)))
    p.write_text(value)
    file(name,p,mode)
${registration}
for name in ('dev','proc','sys','run'): add(name,0o40755)
add('tmp',0o41777)
add('lost+found',0o40700)
add('dev/console',0o20600,'5 1')
add('dev/null',0o20666,'1 3')
for name,src in layout['executables'].items(): file(name,Path(src),0o755)
for name,src in layout['files'].items(): file(name,Path(src),0o644)
for name,value in layout['text'].items(): text(name,value)
for name,link in layout['links'].items(): add(name,0o120777,link)
if ca:
    ws=parts['workspace']
    for p in ws.rglob('*'):
        if not p.is_dir(): file('workspace/nodekit/'+str(p.relative_to(ws)),p)
    add('workspace/nodekit/target/image',0o40755)
    reg = registration(parts['bootstrap'])
    text('etc/nodekit/bootstrap-store-paths',"".join(p+'\n' for p in reg),0o444)
    text('etc/nodekit/bootstrap-registration',"".join(f'{p}\n{h}\n{s}\n\n{len(r)}\n'+"".join(v+'\n' for v in r) for p,(h,s,r) in reg.items()),0o444)
    for root in reg:
        for p in [Path(root),*Path(root).rglob('*')]:
            name=str(p)[1:]
            if p.is_symlink():
                link=os.readlink(p)
                if not re.fullmatch(r'[a-zA-Z0-9/._+@,\[\]-]+',link): raise ValueError(link)
                add(name,0o120777,link)
            elif p.is_dir(): add(name,0o40755)
            else: file(name,p,0o555 if p.stat().st_mode & 0o111 else 0o444)
modules=0
payload=parts['kernel']/'payload'
for p in payload.rglob('*'):
    if not p.is_dir():
        file(str(p.relative_to(payload)),p)
        modules+=p.stat().st_size
if ca:
    if 'volume' in parts or modules: raise ValueError('unexpected CA payload')
    size,inodes=256<<20,16384
else:
    volume=parts['volume']/'engine.squashfs'
    engine_bytes=volume.stat().st_size
    if not engine_bytes: raise ValueError('empty engine image')
    file('opt/nodekit/engine.squashfs',volume)
    file('etc/nodekit/engine-artifact.json',parts['volume']/'engine-artifact.json')
    group=128<<20
    groups=(engine_bytes+modules+group-1)//group+1
    size,inodes=groups*group,groups*(1024 if modules else 64)
    if size>8<<30: raise ValueError('RAM capacity exceeded')
uuid='b8ada93b-b081-4bb6-918f-0c19513bca91'
image=out
with image.open('xb') as f: f.truncate(size)
subprocess.run(['mke2fs','-q','-t','ext4','-T','nodekit','-b','4096','-I','256','-N',str(inodes),'-m','0','-O','none,extent,filetype,sparse_super,large_file,dir_index,64bit,metadata_csum,flex_bg,extra_isize','-U',uuid,'-L','nodekit-root','-E',f'root_owner=0:0,hash_seed={uuid},lazy_itable_init=0,lazy_journal_init=0,nodiscard',image,str(size//4096)],check=True)
with open('populate','w') as f:
    for path,(mode,src) in sorted(entries.items()):
        if path=='lost+found': continue
        if stat.S_ISDIR(mode): print('mkdir /'+path,file=f)
        elif stat.S_ISREG(mode): print('write',src,'/'+path,file=f)
        elif stat.S_ISLNK(mode): print('symlink /'+path,src,file=f)
        else: print('cd /dev\nmknod',path[4:],'c',src,'\ncd /',file=f)
    for path,(mode,_) in sorted({"":(0o40755,None),**entries}.items()):
        for field in ['uid','gid','atime','mtime','ctime','crtime','atime_extra','mtime_extra','ctime_extra','crtime_extra','generation','mode']:
            value = ('0%o'%mode) if field=='mode' else int(field in ('atime','mtime','ctime','crtime'))
            print('set_inode_field /'+path,field,value,file=f)
r=subprocess.run(['debugfs','-w','-f','populate',image],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
if r.returncode or any(not l.startswith('debugfs ') for l in r.stderr.splitlines()): raise RuntimeError(r.stderr[:4000])
PY
    e2fsck -fn "$out"
  '';
  # Nixpkgs exposes the same named targets through linkFarm's passthru.entries.
  # Realize the farm independently so GC can release it after inspection.
  verification = pkgs.linkFarm "nodekit-${target}-verification" (parts // { inherit rootfs; });
in assert builtins.elem target [ "ca" "node" ] && builtins.elem network [ "static" "dhcp" ];
assert builtins.isString inputs.backend && inputs.backend != "";
pkgs.runCommand "nodekit-native-${target}-${identity.key}" {
  nativeBuildInputs = [ pkgs.gzip pkgs.python3 ];
  allowedReferences = [];
  passthru = { inherit verification; } // lib.optionalAttrs (!ca) { inherit (engine) volume; };
} ''
  set -euo pipefail
  mkdir "$out"
  install -m444 ${kernel.output}/bzImage "$out/bzImage"
  install -m444 ${kernel.output}/config "$out/kernel.config"
  python3 - "$out/kernel.config" > "$out/cmdline.txt" <<'PY'
import json, sys
with open(sys.argv[1]) as config:
    cmdline, = [l.split('=',1)[1] for l in config if l.startswith('CONFIG_CMDLINE=')]
print(json.loads(cmdline))
PY
  gzip -n -9 -c ${rootfs} > "$out/initrd.gz"
''
