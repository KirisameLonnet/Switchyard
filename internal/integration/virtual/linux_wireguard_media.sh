# Sourced by the no-NIC and formal control-plane WireGuard fixtures.
stage_wireguard_alpine_media() {
  : "${SWITCHYARD_ALPINE_VIRT_IMAGE:?set the verified Alpine virt 3.24.4 amd64 ISO}"
  : "${SWITCHYARD_ALPINE_OFFLINE_PACKAGES:?set the private directory of verified Alpine packages}"
  printf '%s  %s\n' 157d353f8e54252cad2d9812a0d56bb7fa2231fc154a110e1d180d7480ef8b4f "$SWITCHYARD_ALPINE_VIRT_IMAGE" | sha256sum -c -
  packages=$(CDPATH= cd -- "$SWITCHYARD_ALPINE_OFFLINE_PACKAGES" && pwd)
  printf '%s  %s\n' 61050e2d9411dea7408f443168822f50fae6e2de51056c8e2edc89ce6fc6df9b "$packages/manifest.sha256" | sha256sum -c -
  (cd "$packages" && sha256sum -c manifest.sha256)
  bsdtar -xf "$SWITCHYARD_ALPINE_VIRT_IMAGE" -C "$1" boot/vmlinuz-virt boot/initramfs-virt
  while read -r digest package; do cp "$packages/$package" "$2/"; done < "$packages/manifest.sha256"
}
