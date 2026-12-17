#!/bin/sh
# 一键构建现网接管发布候选（icsm-1566），全部落在 dist/（不入库）：
#   - Debian deb、ImmortalWrt ipk、linux/amd64 与 freebsd/amd64 的静态二进制与 tar 包（make packages）
#   - 本机工具 swy-bundle（脱敏与离线影子比对）的 linux/amd64 静态二进制
#   - 只读导出脚本包 swy-takeover-export-<版本>.tar.gz
#   - deploy/openwrt/postgres18 的 PG18 tarball（需要 docker 与访问 Alpine 官方仓库；SKIP_PG18=1 跳过）
#   - SHA256SUMS（全部产物）、BUILD-INFO.txt（构建 SHA、工作区是否干净、工具版本）、manifest.json（版本清单）
#
# 用法：deploy/takeover-prep/release-candidate.sh        在仓库根目录或任意子目录运行
# 环境：VERSION（默认取 Makefile 的 0.1.0）、SKIP_PG18=1
# 本脚本不连接任何现网设备，不推送，不发布。
set -eu
root=$(git rev-parse --show-toplevel)
cd "$root"
version=${VERSION:-$(sed -n 's/^VERSION ?= //p' Makefile | head -1)}
epoch=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
commit=$(git rev-parse HEAD)
dirty=no
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then dirty=yes; fi

make packages VERSION="$version" SOURCE_DATE_EPOCH="$epoch"

CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -buildvcs=false \
  -ldflags='-s -w -buildid=' -o dist/bin/swy-bundle-linux-amd64 ./cmd/swy-bundle

stage=dist/export-stage/swy-takeover-export
rm -rf dist/export-stage
mkdir -p "$stage"
cp deploy/takeover-prep/export/swy-export-*.sh "$stage/"
chmod 0755 "$stage"/*.sh
tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner -C dist/export-stage -cf - swy-takeover-export \
  | gzip -n > "dist/swy-takeover-export_${version}.tar.gz"
rm -rf dist/export-stage

pg18=skipped
if [ "${SKIP_PG18:-0}" != 1 ]; then
  # build.sh 在 Alpine 仓库的包版本与 apk-pins.txt 不一致时会失败（这是它的设计）。失败不掩盖：
  # 其余产物照常生成，清单里记 postgres18=FAILED，脚本最终以非零退出。
  if deploy/openwrt/postgres18/build.sh dist; then pg18=built; else pg18=FAILED; fi
fi

(
  cd dist
  find . -type f ! -name SHA256SUMS ! -name BUILD-INFO.txt ! -name manifest.json ! -name apk-pins.txt ! -name tarball.sha256 \
    | LC_ALL=C sort | sed 's|^\./||' | xargs sha256sum > SHA256SUMS
  sha256sum -c SHA256SUMS > /dev/null
)

{
  echo "commit=$commit"
  echo "worktree-dirty=$dirty"
  echo "version=$version"
  echo "source-date-epoch=$epoch"
  echo "go=$(go version)"
  echo "nfpm=$(sed -n 's/^NFPM_VERSION := //p' Makefile)"
  echo "postgres18=$pg18"
  echo "host-kernel=$(uname -sr)"
} > dist/BUILD-INFO.txt

{
  printf '{\n  "commit": "%s",\n  "worktreeDirty": "%s",\n  "version": "%s",\n  "artifacts": [\n' "$commit" "$dirty" "$version"
  first=1
  while read -r sum path; do
    [ "$first" = 1 ] || printf ',\n'
    first=0
    printf '    {"path": "%s", "sha256": "%s", "bytes": %s}' "$path" "$sum" "$(wc -c < "dist/$path" | tr -d ' ')"
  done < dist/SHA256SUMS
  printf '\n  ]\n}\n'
} > dist/manifest.json

echo "dist/ 清单（构建 SHA $commit，工作区脏=$dirty，postgres18=$pg18）："
cat dist/SHA256SUMS
[ "$pg18" != FAILED ] || { echo "release-candidate.sh: PG18 包构建失败，候选不完整" >&2; exit 1; }
