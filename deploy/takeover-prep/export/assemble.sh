#!/bin/sh
# 由 <role>.in 与 lib.sh 生成独立的 swy-export-<role>.sh（每个脚本必须能单文件拷到设备上运行）。
#   assemble.sh           重新生成
#   assemble.sh --check   成品与生成结果不一致则失败
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
mode=${1:-write}
status=0
for in in "$here"/*.in; do
  role=$(basename "$in" .in)
  out="$here/swy-export-$role.sh"
  tmp=$(mktemp)
  awk -v lib="$here/lib.sh" '/^@@LIB@@$/ { while ((getline line < lib) > 0) print line; close(lib); next } { print }' "$in" > "$tmp"
  if [ "$mode" = "--check" ]; then
    if ! cmp -s "$tmp" "$out"; then echo "assemble.sh: $out 与生成结果不一致" >&2; status=1; fi
    rm -f "$tmp"
  else
    mv "$tmp" "$out"; chmod 0755 "$out"
  fi
done
exit $status
