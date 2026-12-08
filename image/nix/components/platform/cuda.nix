# One pinned provider supplies both the boot modules and the engine's libraries.
{ pkgs, config, initDir }:
{
  deviceProfile = "dedicated-nvidia-v1";
  kernelConfig = config "kernel/cuda.config";
  init = {
    PLATFORM_FUNCTIONS = builtins.readFile (initDir + "/platform/cuda.sh");
    PLATFORM_PREPARE = "gpu_prepare";
    PLATFORM_PREPARE_ROOT = "gpu_prepare_root";
    PLATFORM_BIND = "gpu_bind";
  };
  driver = scope: let
    package = scope.nvidiaPackages.production;
    modulePackage = package.mod;
    user = package.override {
      libsOnly = true;
      disable32Bit = true;
      pkgs = pkgs // { dbus = pkgs.dbus.override { enableSystemd = false; }; };
    };
  in {
    inherit user;
    outputs = map (n: modulePackage.${n})
      (builtins.filter (n: builtins.elem n [ "out" "bin" "modules" ]) modulePackage.outputs)
      ++ pkgs.lib.optional (package ? firmware) package.firmware;
    check = ''
      shopt -s nullglob
      core=( ${modulePackage}/lib/modules/*/kernel/drivers/video/nvidia.ko )
      test "''${#core[@]}" = 1
      uvm="''${core[0]%/*}/nvidia-uvm.ko"
      test "$(modinfo -F name "''${core[0]}")" = nvidia
      test -z "$(modinfo -F depends "''${core[0]}")"
      test "$(modinfo -F name "$uvm")" = nvidia_uvm
      test "$(modinfo -F depends "$uvm")" = nvidia
      for soname in libcuda.so.1 libnvidia-ml.so.1; do test -f "${user.out}/lib/$soname"; done
    '';
  };
}
