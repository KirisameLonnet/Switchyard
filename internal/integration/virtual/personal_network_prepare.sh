#!/bin/sh
# Persistent, isolated GNS3 lab. No host interfaces or production routes are changed.
set -eu
umask 077
lab=${SWITCHYARD_PERSONAL_LAB:-/var/tmp/swy-personal-1171}
kit=${SWITCHYARD_NATIVE_TOOLKIT:-$HOME/.cache/switchyard/native-toolkit}
mkdir -p "$lab/images/QEMU" "$lab/projects" "$lab/media/apk" "$lab/state"
chmod 700 "$lab"
cp "$kit/alpine/3.24.4/offline/"*.apk "$lab/media/apk/"
cp --remove-destination "$kit/alpine/3.24.4/boot/"* "$lab/images/QEMU/"
ln -sf "$kit/alpine/3.24.4/alpine-virt-3.24.4-x86_64.iso" "$lab/images/QEMU/alpine-virt.iso"
if [ ! -f "$lab/images/QEMU/immortalwrt.qcow2" ]; then
  source_image="$kit/immortalwrt/24.10.4/combined.img.gz"
  printf '%s  %s\n' 42524f775bde45320d7d50cd4d657c04dea205a57ef43a8424d1a2fa191be1f0 "$source_image" | sha256sum -c -
  gzip -dc "$source_image" > "$lab/immortalwrt.raw"
  qemu-img convert -f raw -O qcow2 "$lab/immortalwrt.raw" "$lab/images/QEMU/immortalwrt.qcow2"
  rm "$lab/immortalwrt.raw"
fi
ln -sf "$kit/opnsense/26.1.11/isolated-lab-opnsense.qcow2" "$lab/images/QEMU/opnsense.qcow2"
cat > "$lab/qemu-system-x86_64" <<EOF
#!/bin/sh
export LD_LIBRARY_PATH='$kit/root/usr/lib'
if [ "\${1:-}" = -name ]; then
  set -- -netdev user,id=management,ipv6=off,net=10.0.2.0/24,host=10.0.2.2 -device virtio-net-pci,netdev=management "\$@"
fi
# The FreeBSD durable journal verifies the VirtIO cache mode. GNS3 omits
# -drive cache by default; normalize disk backends to actual writethrough.
remaining=\$#
while [ "\$remaining" -gt 0 ]; do
  argument=\$1; shift; remaining=\$((remaining - 1))
  if [ "\$argument" = -drive ]; then
    drive=\$1; shift; remaining=\$((remaining - 1))
    case "\$drive" in
      *media=disk*) drive=\$(printf '%s' "\$drive" | sed 's/,cache=[^,]*//g'); drive="\$drive,cache=writethrough" ;;
    esac
    set -- "\$@" -drive "\$drive"
  else
    set -- "\$@" "\$argument"
  fi
done
exec '$kit/root/usr/bin/qemu-system-x86_64' -L '$kit/root/usr/share/qemu' "\$@"
EOF
chmod 700 "$lab/qemu-system-x86_64"
ln -sf /usr/bin/qemu-img "$lab/qemu-img"
cat > "$lab/dynamips-wrapper" <<EOF
#!/bin/sh
export LD_LIBRARY_PATH='$lab/dynamips/usr/lib'
exec '$lab/dynamips/usr/bin/dynamips' "\$@"
EOF
chmod 700 "$lab/dynamips-wrapper"
cat > "$lab/gns3.conf" <<EOF
[Server]
host = 127.0.0.1
port = 3080
images_path = $lab/images
projects_path = $lab/projects
ubridge_path = $kit/ubridge-1.3.2/ubridge
report_errors = false
local = true
[Dynamips]
dynamips_path = $lab/dynamips-wrapper
[Qemu]
enable_kvm = true
require_kvm = true
allow_unsafe_options = true
EOF
mkisofs -quiet -R -o "$lab/payload.iso" "$lab/media"
if ! curl -fsS http://127.0.0.1:3080/v2/version > /dev/null; then
  setsid "$kit/gns3/bin/gns3server" --host 127.0.0.1 --port 3080 --config "$lab/gns3.conf" > "$lab/gns3.log" 2>&1 < /dev/null &
  echo "$!" > "$lab/gns3.pid"
fi
printf '%s\n' "$lab"
