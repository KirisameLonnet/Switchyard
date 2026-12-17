#!/bin/sh
# 生成 wrtdorm（ImmortalWrt 24.10，x86_64，musl）用的 PostgreSQL 18 tarball。
#
# 来源是 Alpine Linux v3.23 官方仓库（dl-cdn.alpinelinux.org）的 postgresql18 与
# postgresql18-client：它们与 OpenWrt 同为 musl，无需交叉编译。apk 用 Alpine 的签名密钥
# 校验仓库索引与软件包；之后再把安装结果与 apk-pins.txt 逐包比对，不一致即失败。
# 产物（tarball）不入库，只有本脚本、apk-pins.txt 与 tarball.sha256 入库。
#
#   deploy/openwrt/postgres18/build.sh [输出目录]     需要 docker 与 sha256sum；默认输出到当前目录
#   PINS=update deploy/openwrt/postgres18/build.sh DIR 升级时在 DIR 生成新的 apk-pins.txt 与 tarball.sha256，复核后再复制回本目录
#
# 布局保持 Alpine 编译时写死的路径（postgres 的 bindir、sharedir、pkglibdir 不能随意搬动）：
#   /usr/libexec/postgresql18/   服务器与客户端程序（平铺，无 bin 子目录）
#   /usr/share/postgresql18/     共享数据   /usr/lib/postgresql18/  扩展库
#   /usr/lib/swy-postgresql18/   依赖库（libpq、openssl、icu、xml2 等）；所有 ELF 的 RPATH 都指向这里，
#                                不会遮蔽系统自带的同名库
#   /usr/share/icu, /usr/share/zoneinfo   运行期数据（zoneinfo 在设备已有时由 install.sh 跳过）
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
out=$(CDPATH= cd -- "${1:-.}" && pwd)
alpine_image=${ALPINE_IMAGE:-alpine:3.22}
release=v3.23
version=18.7-r0
name=switchyard-postgresql18-$version-x86_64-musl.tar.gz
mode=${PINS:-check}

docker run --rm -v "$here:/in:ro" -v "$out:/out" -e MODE="$mode" -e VERSION="$version" -e RELEASE="$release" -e NAME="$name" -e OWNER="$(id -u):$(id -g)" \
  "$alpine_image" sh -eu -c '
apk add --no-cache patchelf tar >/dev/null
root=/stage/root
mkdir -p "$root" /stage/pkg
base=https://dl-cdn.alpinelinux.org/alpine/$RELEASE
# 容器自带的密钥（alpine-keys）签署了 v3.23 的索引；--keys-dir 让 apk 在新根里同样校验。
apk --repository $base/main --repository $base/community --root "$root" --keys-dir /etc/apk/keys \
  --initdb --no-cache --update-cache add "postgresql18=$VERSION" "postgresql18-client=$VERSION" >/dev/null
# 逐包钉住：包名、版本与 apk 数据库里的包校验和（来自已签名的索引）。
awk "/^P:/{p=\$0} /^V:/{v=\$0} /^C:/{print substr(p,3) \" \" substr(v,3) \" \" substr(\$0,3)}" "$root/lib/apk/db/installed" | sort > /stage/pins.txt
if [ "$MODE" = update ]; then cp /stage/pins.txt /out/apk-pins.txt
elif ! diff -u /in/apk-pins.txt /stage/pins.txt; then echo "build.sh: 安装的软件包与 apk-pins.txt 不一致" >&2; exit 1; fi

pkg=/stage/pkg
lib=$pkg/usr/lib/swy-postgresql18
mkdir -p "$pkg/usr/libexec/postgresql18" "$pkg/usr/lib" "$pkg/usr/share" "$lib"
for b in postgres initdb pg_ctl psql pg_dump pg_dumpall pg_restore pg_basebackup pg_isready \
         pg_controldata pg_resetwal pg_waldump pg_createsubscriber PG_VERSION; do
  cp "$root/usr/libexec/postgresql18/$b" "$pkg/usr/libexec/postgresql18/"
done
cp -a "$root/usr/lib/postgresql18" "$pkg/usr/lib/"
cp -a "$root/usr/share/postgresql18" "$pkg/usr/share/"; rm -rf "$pkg/usr/share/postgresql18/man"
cp -a "$root/usr/share/icu" "$pkg/usr/share/"
for l in libpq.so.5 libssl.so.3 libcrypto.so.3 libicuuc.so.76 libicui18n.so.76 libicudata.so.76 libicuio.so.76 \
         libxml2.so.2 liblz4.so.1 libzstd.so.1 libz.so.1 liblzma.so.5 libldap.so.2 liblber.so.2 libsasl2.so.3 \
         libreadline.so.8 libncursesw.so.6 libgdbm.so.6 libgdbm_compat.so.4 libstdc++.so.6 libgcc_s.so.1; do
  cp -L "$root/usr/lib/$l" "$lib/$l"
done
# zoneinfo 为 --with-system-tzdata 所需，放在专用目录，由 install.sh 在设备没有时才安装。
mkdir -p "$pkg/usr/share/swy-postgresql18-extra"
cp -a "$root/usr/share/zoneinfo" "$pkg/usr/share/swy-postgresql18-extra/zoneinfo"
for f in $(find "$pkg" -type f); do
  if head -c4 "$f" | grep -q ELF; then patchelf --force-rpath --set-rpath /usr/lib/swy-postgresql18 "$f"; fi
done
# 依赖闭包检查：所有 DT_NEEDED 要么在依赖库目录，要么是 musl 本身。
for f in $(find "$pkg" -type f); do
  head -c4 "$f" | grep -q ELF || continue
  patchelf --print-needed "$f" | while read -r n; do
    case $n in libc.musl-x86_64.so.1) continue;; esac
    [ -e "$lib/$n" ] || { echo "build.sh: $f needs missing $n" >&2; exit 1; }
  done
done
cd /stage/pkg
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -czf "/out/$NAME" .
cd /out
sha256sum "$NAME" > /stage/tarball.sha256
if [ "$MODE" = update ]; then cp /stage/tarball.sha256 /out/tarball.sha256; fi
chown "$OWNER" "/out/$NAME" /out/apk-pins.txt /out/tarball.sha256 2>/dev/null || true
cat /stage/tarball.sha256
'
if [ "$mode" != update ]; then
  (cd "$out" && sha256sum -c "$here/tarball.sha256") || echo "build.sh: tarball 摘要与 tarball.sha256 不同（工具版本漂移时需 PINS=update 复核后更新）" >&2
fi
