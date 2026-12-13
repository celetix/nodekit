{ lib, stdenv, python312, fetchurl, autoPatchelfHook,
  zlib, glib, libGL, libxcrypt, numactl, coreutils, openssl, runCommand, driver }:
let
  lock = builtins.fromJSON (builtins.readFile ./vllm.lock);
  wheels = lock.wheels;
  valid = w: builtins.match "[a-z0-9][a-z0-9-]*" w.name != null
    && builtins.match "[0-9A-Za-z][0-9A-Za-z.+!-]*" w.version != null
    && builtins.match "[0-9A-Za-z][0-9A-Za-z_.+-]*\\.whl" w.filename != null
    && builtins.match "[a-f0-9]{64}" w.sha256 != null
    && lib.hasPrefix "https://files.pythonhosted.org/packages/" w.url
    && lib.hasSuffix ("/" + w.filename) w.url && w.bytes > 0;
  names = map (w: w.name) wheels;
  filenames = map (w: w.filename) wheels;
  rows = builtins.listToAttrs (map (w: lib.nameValuePair w.name w) wheels);

  # Cross-wheel native dependencies for this locked text profile. Python
  # imports are composed afterwards; they do not extend ELF search scope.
  native = {
    humming-kernels = [ "torch" ];
    nccl-extensions = [ "nvidia-nccl-cu13" ];
    nvidia-cusolver = [ "nvidia-cublas" "nvidia-cusparse" "nvidia-nvjitlink" ];
    nvidia-cusparse = [ "nvidia-nvjitlink" ];
    tilelang = [ "apache-tvm-ffi" "z3-solver" ];
    torch = [
      "nvidia-cublas" "nvidia-cuda-cupti" "nvidia-cuda-nvrtc" "nvidia-cuda-runtime"
      "nvidia-cudnn-cu13" "nvidia-cufft" "nvidia-cufile" "nvidia-curand" "nvidia-cusolver"
      "nvidia-cusparse" "nvidia-cusparselt-cu13" "nvidia-nccl-cu13" "nvidia-nvshmem-cu13"
    ];
    torch-c-dlpack-ext = [ "torch" ];
    torchaudio = [ "nvidia-cuda-runtime" "torch" ];
    torchcodec = [ "nvidia-cuda-nvrtc" "nvidia-cuda-runtime" "pynvvideocodec" "torch" ];
    torchvision = [ "nvidia-cuda-runtime" "torch" ];
    vllm = [ "nvidia-cuda-nvrtc" "nvidia-cuda-runtime" "torch" ];
    xgrammar = [ "apache-tvm-ffi" ];
  };
  # Keep the existing text-only exclusions. The old combined installation
  # exposed flashinfer-python's build_backend.py; reject merge conflicts, do
  # not let a second, different build-only file overwrite that namespace.
  omit = {
    torchcodec = lib.concatMap (major: [
      "torchcodec/libtorchcodec_core${major}.so" "torchcodec/libtorchcodec_custom_ops${major}.so"
    ]) [ "4" "5" "6" "7" "9" ] ++ [ "torchcodec/libtorchcodec_heic.so" ];
    nvidia-cufile = [ "nvidia/cu13/lib/libcufile_rdma.so.1" ];
    numba = map (pool: "numba/np/ufunc/${pool}.cpython-312-x86_64-linux-gnu.so") [ "omppool" "tbbpool" ];
    nvidia-nvshmem-cu13 = map (plugin: "nvidia/nvshmem/lib/nvshmem_${plugin}.so.3") [
      "bootstrap_mpi" "bootstrap_pmix" "bootstrap_shmem" "transport_ibdevx" "transport_ibgda" "transport_libfabric" "transport_ucx"
    ];
    torch-c-dlpack-ext = [ "build_backend.py" ];
  };
  # Keep each wheel's native dependency search independent until after fixup.
  mkWheel = { wheel, systemLibs, nativeWheels, omit }:
    python312.pkgs.buildPythonPackage {
      pname = wheel.name;
      inherit (wheel) version;
      format = "wheel";
      # These are isolated ELF fixups, not standalone Python environments.
      # Check Requires-Dist once with pip check on the full locked union below.
      dontCheckRuntimeDeps = true;
      src = fetchurl {
        name = wheel.filename;
        inherit (wheel) url sha256;
      };
      strictDeps = true;
      dontStrip = true;
      dontPatchELF = true;
      dontWrapPythonPrograms = true;
      dontUsePythonRemoveTestsDir = true;
      nativeBuildInputs = [ autoPatchelfHook ];
      buildInputs = systemLibs;
      postInstall = ''
        site="$out/${python312.sitePackages}"
        ${lib.concatMapStringsSep "\n" (rel: ''rm -- "$site/"${lib.escapeShellArg rel}'') omit}
        ${lib.optionalString (wheel.name == "vllm") ''
          # Only a wait-for-idle operation on the private UDS. Never enable
          # vLLM's development routers or expose weight replacement.
          test ! -e "$site/nodekit_drain.py"
          cat > "$site/nodekit_drain.py" <<'PY'
class Drain:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http' or scope['path'] != '/pause':
            return await self.app(scope, receive, send)
        if scope['method'] != 'POST' or scope['query_string']:
            status = 400
        else:
            await scope['app'].state.engine_client.pause_generation(mode='wait', clear_cache=True)
            status = 204
        await send({'type': 'http.response.start', 'status': status, 'headers': []})
        await send({'type': 'http.response.body', 'body': b""})
PY
        ''}
        find "$out" -type d -name __pycache__ -prune -exec rm -rf {} +
      '';
      preFixup = lib.concatMapStringsSep "\n"
        (dep: ''addAutoPatchelfSearchPath "${dep}/${python312.sitePackages}"'') nativeWheels;
    };
  packages = lib.mapAttrs (name: wheel: mkWheel {
    inherit wheel;
    systemLibs = [ stdenv.cc.cc.lib zlib glib libGL libxcrypt numactl driver.out ];
    nativeWheels = map (dep: packages.${dep}) (native.${name} or []);
    omit = omit.${name} or [];
  }) rows;
  runtime = python312.withPackages (_: lib.attrValues packages);
  checker = python312.withPackages (ps: [ ps.pip ]);
in assert lock.format == 1 && lock.target == "cp312-manylinux_2_39-x86_64-cu13";
assert stdenv.hostPlatform.system == "x86_64-linux" && lib.versionAtLeast stdenv.cc.libc.version "2.39";
assert builtins.length wheels <= 512 && lib.all valid wheels
  && lib.length (lib.unique names) == lib.length names
  && lib.length (lib.unique filenames) == lib.length filenames;
assert lib.all (name: builtins.hasAttr name rows) (lib.attrNames native ++ lib.attrNames omit);
assert lib.all (deps: lib.unique deps == deps && lib.all (dep: builtins.hasAttr dep rows) deps)
  (lib.attrValues native);
assert lib.all (paths: lib.unique paths == paths && lib.all (path:
  !(lib.hasPrefix "/" path) && !(builtins.elem ".." (lib.splitString "/" path))) paths)
  (lib.attrValues omit);
runCommand "celetix-vllm-engine-${rows.vllm.version}" {
  inherit (rows.vllm) version;
  passthru.nodekitModelIntegrity = "fs-verity";
  meta.license = lib.licenses.unfree; # includes third-party GPU redistributables
} ''
  ${checker}/bin/python3 -m pip --isolated --python ${runtime}/bin/python check
  mkdir -p "$out/bin"
  ln -s ${runtime} "$out/runtime"
  cat > "$out/bin/engine" <<EOF
#!${stdenv.shell}
set -eu
if [ "\$#" != 1 ]; then exit 64; fi
case "\$1" in ""|-*) exit 64;; esac
# Inductor calls openssl sha512 when keying precompiled C++ headers.
export PATH="$out/runtime/bin:${lib.makeBinPath [ stdenv.cc stdenv.cc.bintools coreutils openssl ]}"
# ctypes and runtime dlopen calls also need the same selected provider.
export LD_LIBRARY_PATH=${driver.out}/lib
export HOME=/tmp TMPDIR=/tmp HF_HUB_OFFLINE=1
export TRITON_CACHE_DIR=/jit/triton TORCHINDUCTOR_CACHE_DIR=/jit/inductor
export TORCH_EXTENSIONS_DIR=/jit/extensions FLASHINFER_WORKSPACE_BASE=/jit/flashinfer
export CUDA_CACHE_PATH=/jit/cuda VLLM_CACHE_ROOT=/jit/vllm
exec "$out/runtime/bin/vllm" serve /model --served-model-name "\$1" --load-format safetensors --middleware nodekit_drain.Drain --uds /run/engine/ipc.sock
EOF
  chmod 0555 "$out/bin/engine"
''
