# QEMU runner for the takeover replica guests.
#
# The development host has no host-wide QEMU and must not gain system packages,
# so the emulator lives in this image. It is built once and cached locally.
#
#   docker build -t switchyard-qemu:local internal/integration/takeoverlab/qemu
#
# The container runs with --network host and /dev/net/tun so TAP devices it
# creates land in the host network namespace, where labctl moves them into the
# replica namespaces.
FROM alpine:3.22

RUN apk add --no-cache qemu-system-x86_64 qemu-img socat iproute2 \
 && qemu-system-x86_64 --version | head -1

ENTRYPOINT ["qemu-system-x86_64"]
