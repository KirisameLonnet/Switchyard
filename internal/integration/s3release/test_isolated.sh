#!/bin/sh
# Use an official, digest-pinned S3 implementation in a private net namespace.
set -eu
: "${SWITCHYARD_S3_TEST_BINARY:?set the verified SeaweedFS 4.55 linux/amd64 binary}"
case "$SWITCHYARD_S3_TEST_BINARY" in /*) ;; *) exit 2 ;; esac
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
umask 077
work=$(mktemp -d /tmp/swy-s3.XXXXXX)
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
cp -- "$SWITCHYARD_S3_TEST_BINARY" "$work/weed"
printf '%s  %s\n' b0e48a0d0bd26d206cc4e96b3edcfebded8086b47d77f619b9a676f4f51abd36 "$work/weed" | sha256sum -c -
chmod 0700 "$work/weed"
(cd "$root" && CGO_ENABLED=0 GOPROXY=off GOSUMDB=off "${GO:-go}" test -tags switchyard_isolated_test -c -o "$work/test" ./internal/adapters/s3release)

SWITCHYARD_S3_FIXTURE="$work" unshare -Urn sh -s <<'ISOLATED'
set -eu
cd "$SWITCHYARD_S3_FIXTURE"
ip link set lo up
test "$(ip -o link show | wc -l)" -eq 1
test -z "$(ip route show)"
test -z "$(ip -6 route show)"
mkdir data sockets
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out ca.pem -days 1 -subj /CN=127.0.0.1 \
  -addext subjectAltName=IP:127.0.0.1 >/dev/null 2>&1
access=$(openssl rand -hex 12)
secret=$(openssl rand -hex 24)
printf %s "$access" > access
printf %s "$secret" > secret
printf 'user = "%s:%s"\naws-sigv4 = "aws:amz:us-east-1:s3"\ncacert = "ca.pem"\nsilent\nshow-error\nnoproxy = "*"\n' "$access" "$secret" > client.conf
./weed version 2>&1 | sed -n 's/^version /SeaweedFS /p'
env -i PATH=/usr/bin TMPDIR="$PWD/sockets" AWS_ACCESS_KEY_ID="$access" AWS_SECRET_ACCESS_KEY="$secret" \
  ./weed mini -dir="$PWD/data" -ip=127.0.0.1 -ip.bind=127.0.0.1 -grpc.localSocketDir="$PWD/sockets" \
  -bucket=switchyard-fixture -s3.port.https=9443 -s3.cert.file="$PWD/ca.pem" -s3.key.file="$PWD/key.pem" > server.log 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || :; wait "$server" 2>/dev/null || :' EXIT HUP INT TERM
ready=0
for attempt in $(seq 1 65); do
  if curl -K client.conf --max-time 1 -f -o /dev/null https://127.0.0.1:9443/switchyard-fixture 2>/dev/null; then
    ready=1
    break
  fi
  if ! kill -0 "$server" 2>/dev/null; then break; fi
  sleep .15
done
[ "$ready" = 1 ] || { echo 'isolated authenticated S3 endpoint did not start' >&2; exit 1; }
./test -test.run '^TestIsolatedReleaseObjects$' -test.v -test.timeout 30s
ISOLATED
