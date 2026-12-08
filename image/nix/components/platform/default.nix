# Only the Node consumes device policy. No probing or runtime fallback.
{ name, pkgs, config, initDir }:
if name == "cuda" then import ./cuda.nix { inherit pkgs config initDir; }
else if name == "none" then {
  driver = null;
  deviceProfile = "none";
  kernelConfig = "CONFIG_MODULES=n\n";
  init = {
    PLATFORM_FUNCTIONS = "";
    PLATFORM_PREPARE = "";
    PLATFORM_PREPARE_ROOT = "";
    PLATFORM_BIND = "";
  };
} else throw "unsupported accelerator platform"
