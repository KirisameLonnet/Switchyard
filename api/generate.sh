#!/bin/sh
set -eu

# Pinned inputs for reproducible Linux amd64 generation. The Go toolchain is
# downloaded by Go if needed; protoc is checksum-verified before extraction.
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
case "$(uname -s):$(uname -m)" in
  Linux:x86_64) ;;
  *) echo "API generation currently supports Linux x86_64 only" >&2; exit 1 ;;
esac

mode=${1:-write}
case "$mode" in write|--check) ;; *) echo "usage: api/generate.sh [--check]" >&2; exit 2 ;; esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
cache_dir="${XDG_CACHE_HOME:-${HOME:?HOME is required}/.cache}/switchyard/protoc"
archive="$cache_dir/protoc-36.1-linux-x86_64.zip"
archive_sha=c4bc672d9d49214dc8cafdceadf4df92182d6ca8e3ec65a56b2d7de5602669b4
mkdir -p "$cache_dir" "$tmp/bin" "$tmp/out"
if [ ! -f "$archive" ]; then
  curl -fsSL --retry 2 --connect-timeout 15 --max-time 120 https://github.com/protocolbuffers/protobuf/releases/download/v36.1/protoc-36.1-linux-x86_64.zip -o "$tmp/protoc.zip"
  printf '%s  %s\n' "$archive_sha" "$tmp/protoc.zip" | sha256sum -c -
  archive_tmp=$(mktemp "$cache_dir/.protoc.XXXXXX")
  cp "$tmp/protoc.zip" "$archive_tmp"
  mv "$archive_tmp" "$archive"
fi
printf '%s  %s\n' "$archive_sha" "$archive" | sha256sum -c -
unzip -q "$archive" -d "$tmp/protoc"

# Vendored googleapis files are pinned to commit 56eddd2a45213efec86ad4a36246923b0b7a1a58.
printf '%s  %s\n' e79ea741cb605a65e78ca322174764a4af9fde1962c1631e12b84c4934ba9a6c api/third_party/google/api/annotations.proto | sha256sum -c -
printf '%s  %s\n' ead99129aa15dd5f6233942030c72eec33bc0d7b1c7c260dc143293ef66c5b78 api/third_party/google/api/http.proto | sha256sum -c -
printf '%s  %s\n' e2a1ac88c49909d4579bacbb18519085e82da32c2c7bb15c31037f3be19f667f api/third_party/google/api/field_behavior.proto | sha256sum -c -

export GOTOOLCHAIN=go1.27.4
export GOBIN="$tmp/bin"
go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.6
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.5.1
go install github.com/go-kratos/kratos/cmd/protoc-gen-go-http/v2@v2.0.0-20260404020628-f149714c1d54
go install github.com/google/gnostic/cmd/protoc-gen-openapi@v0.7.1
PATH="$tmp/bin:$PATH" "$tmp/protoc/bin/protoc" \
  -I api -I api/third_party -I "$tmp/protoc/include" \
  --go_out=paths=source_relative:"$tmp/out" \
  --go-grpc_out=paths=source_relative:"$tmp/out" \
  --go-http_out=paths=source_relative:"$tmp/out" \
  --openapi_out=fq_schema_naming=true,default_response=false,enum_type=string:"$tmp/out" \
  --descriptor_set_out="$tmp/out/descriptor.pb" --include_imports \
  api/switchyard/v1/inventory.proto api/switchyard/v1/release.proto api/switchyard/v1/work.proto api/switchyard/v1/current_intent.proto api/switchyard/v1/preview.proto api/switchyard/v1/role_binding.proto api/switchyard/v1/object_library.proto api/switchyard/v1/egress_target.proto api/switchyard/v1/audit.proto api/switchyard/v1/console.proto api/switchyard/v1/node_enrollment.proto api/switchyard/v1/policy_package.proto api/switchyard/v1/local_accounts.proto api/switchyard/v1/dns_rule_sources.proto api/switchyard/v1/native_policy_import.proto api/switchyard/v1/egress_registration.proto api/switchyard/v1/egress_health.proto api/switchyard/v1/device_policy.proto api/switchyard/v1/dns_domain_groups.proto api/switchyard/v1/dns_runtime.proto api/switchyard/v1/topology_links.proto api/switchyard/v1/topology_paths.proto api/switchyard/v1/tenant_members.proto api/switchyard/v1/site_conflict.proto
PATH="$tmp/bin:$PATH" "$tmp/protoc/bin/protoc" \
  -I api -I api/third_party -I "$tmp/protoc/include" \
  --go_out=paths=source_relative:"$tmp/out" \
  --go-grpc_out=paths=source_relative:"$tmp/out" \
  api/switchyard/sitereplication/v1/site_replication.proto
# Gnostic currently omits REQUIRED field behavior on query parameters.
go run ./api/tools/openapi "$tmp/out/openapi.yaml" "$tmp/out/descriptor.pb"
web/node_modules/.bin/openapi-typescript "$tmp/out/openapi.yaml" -o "$tmp/out/schema.gen.ts"

for file in switchyard/sitereplication/v1/site_replication.pb.go switchyard/sitereplication/v1/site_replication_grpc.pb.go switchyard/v1/inventory.pb.go switchyard/v1/inventory_grpc.pb.go switchyard/v1/inventory_http.pb.go switchyard/v1/release.pb.go switchyard/v1/release_grpc.pb.go switchyard/v1/release_http.pb.go switchyard/v1/work.pb.go switchyard/v1/work_grpc.pb.go switchyard/v1/work_http.pb.go switchyard/v1/current_intent.pb.go switchyard/v1/current_intent_grpc.pb.go switchyard/v1/current_intent_http.pb.go switchyard/v1/preview.pb.go switchyard/v1/preview_grpc.pb.go switchyard/v1/preview_http.pb.go switchyard/v1/role_binding.pb.go switchyard/v1/role_binding_grpc.pb.go switchyard/v1/role_binding_http.pb.go switchyard/v1/object_library.pb.go switchyard/v1/object_library_grpc.pb.go switchyard/v1/object_library_http.pb.go switchyard/v1/egress_target.pb.go switchyard/v1/egress_target_grpc.pb.go switchyard/v1/egress_target_http.pb.go switchyard/v1/audit.pb.go switchyard/v1/audit_grpc.pb.go switchyard/v1/audit_http.pb.go switchyard/v1/console.pb.go switchyard/v1/console_grpc.pb.go switchyard/v1/console_http.pb.go switchyard/v1/node_enrollment.pb.go switchyard/v1/node_enrollment_grpc.pb.go switchyard/v1/node_enrollment_http.pb.go switchyard/v1/policy_package.pb.go switchyard/v1/policy_package_grpc.pb.go switchyard/v1/policy_package_http.pb.go switchyard/v1/local_accounts.pb.go switchyard/v1/local_accounts_grpc.pb.go switchyard/v1/local_accounts_http.pb.go switchyard/v1/dns_rule_sources.pb.go switchyard/v1/dns_rule_sources_grpc.pb.go switchyard/v1/dns_rule_sources_http.pb.go switchyard/v1/native_policy_import.pb.go switchyard/v1/native_policy_import_grpc.pb.go switchyard/v1/native_policy_import_http.pb.go switchyard/v1/egress_registration.pb.go switchyard/v1/egress_registration_grpc.pb.go switchyard/v1/egress_registration_http.pb.go switchyard/v1/egress_health.pb.go switchyard/v1/egress_health_grpc.pb.go switchyard/v1/egress_health_http.pb.go switchyard/v1/device_policy.pb.go switchyard/v1/device_policy_grpc.pb.go switchyard/v1/device_policy_http.pb.go switchyard/v1/dns_domain_groups.pb.go switchyard/v1/dns_domain_groups_grpc.pb.go switchyard/v1/dns_domain_groups_http.pb.go switchyard/v1/dns_runtime.pb.go switchyard/v1/dns_runtime_grpc.pb.go switchyard/v1/dns_runtime_http.pb.go switchyard/v1/topology_links.pb.go switchyard/v1/topology_links_grpc.pb.go switchyard/v1/topology_links_http.pb.go switchyard/v1/topology_paths.pb.go switchyard/v1/topology_paths_grpc.pb.go switchyard/v1/topology_paths_http.pb.go switchyard/v1/tenant_members.pb.go switchyard/v1/tenant_members_grpc.pb.go switchyard/v1/tenant_members_http.pb.go switchyard/v1/site_conflict.pb.go switchyard/v1/site_conflict_grpc.pb.go switchyard/v1/site_conflict_http.pb.go openapi.yaml; do
  if [ "$mode" = --check ]; then
    if ! cmp -s "$tmp/out/$file" "api/$file"; then
      echo "generated API differs: api/$file" >&2
      exit 1
    fi
  else
    cp "$tmp/out/$file" "api/$file"
  fi
done
if [ "$mode" = --check ]; then
  cmp -s "$tmp/out/schema.gen.ts" web/src/api/schema.gen.ts || { echo 'generated API differs: web/src/api/schema.gen.ts' >&2; exit 1; }
else
  mkdir -p web/src/api
  cp "$tmp/out/schema.gen.ts" web/src/api/schema.gen.ts
fi
