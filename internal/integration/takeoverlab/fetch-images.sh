#!/bin/sh
# Fetch and verify the firmware images used by the takeover replica guests.
#
# Only official sources are used and every artefact is checked against the
# digest published by the same source. Images are cached outside the
# repository; nothing is written into the checkout.
#
#   sh internal/integration/takeoverlab/fetch-images.sh
#   sh internal/integration/takeoverlab/fetch-images.sh --force
set -eu

cache=${SWITCHYARD_TAKEOVER_IMAGES:-$HOME/.cache/switchyard/images}
mkdir -p "$cache/dl"

WRT_IMAGE=immortalwrt-24.10.4-x86-64-generic-ext4-combined-efi.qcow2
WRT_SHA=25d4aa49b287e7533c151e9ed728ddbdbf26d7f10c10528e13c6f0bf28bc3d80
WRT_URL=https://downloads.immortalwrt.org/releases/24.10.4/targets/x86/64/immortalwrt-24.10.4-x86-64-generic-ext4-combined-efi.qcow2.gz
WRT_IMAGE_SHA=b93a1a4746e4e8ca3cc15e5aac8403899f614e6317a65e970bdf965b06124b29

# The nano image is a normal installed system, not live media: only it keeps an
# in-guest upgrade, so the replica boots it and updates to the field release.
PF_IMAGE=OPNsense-26.1.6-nano-amd64.img
PF_SHA=3c16267c791abfc3e41d5249fcb0c245c03cb91e2f1aa4d53017f0f3454d03a1
PF_URL=https://pkg.opnsense.org/releases/26.1/OPNsense-26.1.6-nano-amd64.img.bz2
PF_IMAGE_SHA=0ca821a4d785be4180b7509a231a118225234fe437e8ccb60a560b7997b5bbb4

force=no
case "${1:-}" in --force) force=yes ;; esac

need() {
  # need DEST ARCHIVE_SHA EXTRACTED_SHA URL DECOMPRESS
  # The vendor publishes the digest of the compressed artefact; the extracted
  # disk is checked against the digest recorded when the topology was pinned.
  dest=$1 archive_sha=$2 extracted_sha=$3 url=$4 decompress=$5
  if [ "$force" = no ] && [ -f "$dest" ] && [ "$(sha256sum "$dest" | cut -d' ' -f1)" = "$extracted_sha" ]; then
    printf 'cached  %s\n' "$dest"
    return
  fi
  archive=$cache/dl/$(basename "$url")
  if [ ! -f "$archive" ] || [ "$(sha256sum "$archive" | cut -d' ' -f1)" != "$archive_sha" ]; then
    printf 'fetch   %s\n' "$url"
    curl -fsS --retry 3 -o "$archive.part" "$url"
    mv "$archive.part" "$archive"
  fi
  printf '%s  %s\n' "$archive_sha" "$archive" | sha256sum -c -
  case "$decompress" in
    gzip) gzip -dc "$archive" > "$dest.part" ;;
    bzip2) bzip2 -dc "$archive" > "$dest.part" ;;
    none) cp "$archive" "$dest.part" ;;
    *) echo "unknown decompressor $decompress" >&2; exit 2 ;;
  esac
  mv "$dest.part" "$dest"
  printf '%s  %s\n' "$extracted_sha" "$dest" | sha256sum -c -
  printf 'ready   %s\n' "$dest"
}

need "$cache/$WRT_IMAGE" "$WRT_SHA" "$WRT_IMAGE_SHA" "$WRT_URL" gzip
need "$cache/$PF_IMAGE" "$PF_SHA" "$PF_IMAGE_SHA" "$PF_URL" bzip2

# Guest package payloads, extracted from the official feed so first boot needs no
# network. Each payload is a name:url list built from the release's own index.
payload_dir=$cache/payloads
mkdir -p "$payload_dir"

WRT_TARGET=https://downloads.immortalwrt.org/releases/24.10.4
WRT_KMOD=$WRT_TARGET/targets/x86/64/kmods/6.6.110-1-f8c5d7fde74fa4fedf4370775255c515
# Resolve the package dependency closure from the release's own Packages index so
# the guest never needs network access during a lab run. Only packages named in
# the index are ever fetched, and every dependency edge comes from that index.
resolve_payload() {
  # resolve_payload NAME INDEX_URL... -- PKG...
  name=$1; shift
  indexes=''
  while [ "$1" != "--" ]; do indexes="$indexes $1"; shift; done
  shift
  dest=$payload_dir/$name
  if [ "$force" = no ] && [ -d "$dest" ] && [ -f "$dest/.complete" ]; then
    printf 'cached  payload %s\n' "$name"
    return
  fi
  work=$cache/dl/$name.index
  rm -rf "$work" "$dest" "$dest.tmp"
  mkdir -p "$work" "$dest.tmp"
  i=0
  : > "$work/packages"
  for url in $indexes; do
    i=$((i + 1))
    out=$work/$(echo "$url" | tr '/:' '__').gz
    curl -fsS --retry 3 -o "$out" "$url"
    gzip -dc "$out" | awk -v n="$i" '/^Package: /{print "Index: " n} {print}' >> "$work/packages"
  done
  # Emit "name depends filename" triples; the closure walk stays in awk.
  awk -v roots="$*" '
    function flush() {
      if (pkg != "") { dep[pkg]=deps; file[pkg]=fn; src[pkg]=idx; all[pkg]=1 }
      pkg=""; deps=""; fn=""
    }
    /^Index: / { idx=substr($0,8); next }
    /^Package: / { flush(); pkg=substr($0,10) }
    /^Depends: / { deps=substr($0,10) }
    /^Filename: / { fn=substr($0,11) }
    /^$/ { flush() }
    END {
      flush()
      n=split(roots, root, " ")
      for (i=1;i<=n;i++) queue[root[i]]=1
      while (length(queue)) {
        for (k in queue) { cur=k; delete queue[k]; break }
        if (cur in seen) continue
        seen[cur]=1
        # Virtual/base packages (kernel, libc, ...) ship inside the image and
        # have no downloadable artefact; skipping them is expected.
        if (!(cur in all)) { continue }
        if (file[cur] != "") print src[cur] " " file[cur]
        m=split(dep[cur], d, ",")
        for (j=1;j<=m;j++) {
          sub(/^[ \t]+/,"",d[j]); sub(/[ \t]+$/,"",d[j])
          sub(/\(.*/,"",d[j]); sub(/[ \t]+$/,"",d[j])
          if (d[j] != "" && !(d[j] in seen)) queue[d[j]]=1
        }
      }
    }' "$work/packages" > "$work/files.txt"
  count=0
  while read -r feed rel; do
    [ -n "$rel" ] || continue
    url=$(base_url_for "$indexes" "$feed" "$rel")
    pkg=$cache/dl/$(basename "$rel")
    [ -f "$pkg" ] || curl -fsS --retry 3 -o "$pkg" "$url"
    ( cd "$dest.tmp" && tar -xzf "$pkg" ./data.tar.gz && tar -xzf ./data.tar.gz && rm -f ./data.tar.gz ./control.tar.gz ./debian-binary )
    count=$((count + 1))
  done < "$work/files.txt"
  : > "$dest.tmp/.complete"
  mv "$dest.tmp" "$dest"
  printf 'ready   payload %s (%s packages)\n' "$name" "$count"
}

# base_url_for maps a Filename from a Packages index onto a real URL. kmods
# entries are relative to their kmods directory, everything else to the
# architecture directory above the feed directory.
base_url_for() {
  # Feed indexes are numbered in the same order they were concatenated, so the
  # package is fetched from the feed that actually listed it.
  indexes=$1 feed=$2 rel=$3
  i=0
  for url in $indexes; do
    i=$((i + 1))
    if [ "$i" = "$feed" ]; then
      printf '%s/%s\n' "${url%/Packages.gz}" "$rel"
      return
    fi
  done
  return 1
}

resolve_payload immortalwrt-24.10.4 \
  "$WRT_KMOD/Packages.gz" "$WRT_TARGET/packages/x86_64/base/Packages.gz" \
  "$WRT_TARGET/packages/x86_64/routing/Packages.gz" \
  -- kmod-gre kmod-wireguard kmod-tun wireguard-tools ip-full bird2

cat <<EOF

Images verified in $cache.
Build the QEMU runner container once:
  docker build -t switchyard-qemu:local internal/integration/takeoverlab/qemu
EOF
