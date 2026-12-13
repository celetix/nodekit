# Consume the completed, byte-checked Linux boot artifacts without modifying
# either one. No loader, extra partition, per-part compression or kernel rebuild.
{ pkgs, boot, identity }:
let
  efi = "${boot}/bzImage";
  initrd = "${boot}/initrd.gz";
in assert builtins.elem identity.target [ "node" "ca" ];
assert builtins.match "[0-9a-f]{64}" identity.key != null;
rec {
  gcp = pkgs.runCommand "nodekit-gcp-${identity.target}-${identity.key}" {
    nativeBuildInputs = with pkgs; [ dosfstools mtools util-linuxMinimal coreutils ];
    allowedReferences = [];
  } ''
  set -euo pipefail
  export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=315532800
  mkdir -p "$out"
  kernel_hash=$(sha256sum ${efi} | cut -d' ' -f1)
  initrd_hash=$(sha256sum ${initrd} | cut -d' ' -f1)
  payload=$(( $(stat -c %s ${efi}) + $(stat -c %s ${initrd}) ))
  gib=1073741824
  bytes=$gib
  sectors=262144
  if ((payload > 112 * 1024 * 1024)); then
    bytes=$(( (payload + payload/64 + 67108864 + gib - 1) / gib * gib ))
    if ((bytes < 2 * gib)); then bytes=$((2 * gib)); fi
    ((bytes <= 9 * gib))
    sectors=$((bytes / 512 - 4096))
  fi
  cat > "$out/layout.txt" <<EOF
profile=gcp
boot=linux-efi-direct
gcp_boot_verified=false
secure_boot_signed=false
root=ext4-initrd-ram0
target=${identity.target}
network_profile=${identity.network}
network_verified=false
efi_sha256=$kernel_hash
initrd_sha256=$initrd_hash
disk_bytes=$bytes
esp_start=2048
esp_sectors=$sectors
initrd_slots=initrd.gz,initrd.1
EOF
  guid() {
    local h
    h=$(printf '%s:%s:%s' "$1" "$kernel_hash" "$initrd_hash" | sha256sum)
    printf '%s-%s-8%s-8%s-%s' "''${h:0:8}" "''${h:8:4}" "''${h:13:3}" "''${h:17:3}" "''${h:20:12}"
  }
  truncate -s "$bytes" "$out/disk.raw"
  sfdisk "$out/disk.raw" <<EOF
label: gpt
label-id: $(guid disk)
unit: sectors
sector-size: 512

start=2048, size=$sectors, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, uuid=$(guid esp), name=EFI
EOF
  # mkfs takes a sector offset and a 1024-byte block count. Bound it to
  # the ESP, not the end of the disk. dosfstools 4.2 infers geometry and
  # cluster size from the whole file, so preserve the 128 MiB ESP defaults
  # on the 1 GiB disk (otherwise FAT32 gets too few clusters).
  ((sectors % 2 == 0))
  fat=()
  if ((bytes == gib)); then fat=(-g 8/32 -s 1); fi
  mkfs.fat --invariant -F 32 -S 512 -h 0 -n NODEKIT_EFI "''${fat[@]}" --offset=2048 "$out/disk.raw" "$((sectors / 2))"
  esp="$out/disk.raw@@$((2048 * 512))"
  mmd -i "$esp" ::/EFI
  mmd -i "$esp" ::/EFI/BOOT
  mcopy -i "$esp" ${efi} ::/EFI/BOOT/BOOTX64.EFI
  # The EFI stub appends the second file; minimize the first allocation on overflow.
  length=$(stat -c %s ${initrd})
  max=4294967295
  ((length > 0 && length <= 2 * max))
  first=$((length > max ? length - max : length))
  head -c "$first" ${initrd} | mcopy -i "$esp" - ::/EFI/BOOT/initrd.gz
  tail -c "+$((first + 1))" ${initrd} | mcopy -i "$esp" - ::/EFI/BOOT/initrd.1
  '';

  # Only deployment needs the import archive. The disk never depends on it.
  archive = pkgs.runCommand "nodekit-gcp-archive-${identity.target}-${identity.key}" {
    nativeBuildInputs = [ pkgs.gnutar pkgs.gzip ];
    allowedReferences = [];
  } ''
    set -euo pipefail
    export LC_ALL=C TZ=UTC
    mkdir "$out"
    tar --format=oldgnu --sparse --mtime=@1 --owner=0 --group=0 --numeric-owner \
        --mode=0644 --use-compress-program='gzip -n -9' -cf "$out/disk.raw.tar.gz" -C ${gcp} disk.raw
  '';
}
