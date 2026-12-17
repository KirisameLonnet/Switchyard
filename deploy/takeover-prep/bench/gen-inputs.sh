#!/bin/sh
# Generates the benchmark inputs for both scales with the production compiler.
#
#   sh deploy/takeover-prep/bench/gen-inputs.sh OUT_DIR
#
# OUT_DIR/a and OUT_DIR/b each get RULES.nft, ROUTES.batch and INPUTS.json
# (entry counts and digests). The data is synthetic; the generated files are not
# committed.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
repo=$(CDPATH= cd -- "$here/../../.." && pwd -P)
out=${1:?usage: gen-inputs.sh OUT_DIR}
for scale in a b; do
  ( cd "$repo" && CGO_ENABLED=0 go run -buildvcs=false ./internal/integration/takeoverlab/benchgen \
      -profile "$here/profile-wrtdorm.json" -scale "$scale" -out "$out/$scale" ) > /dev/null
  echo "scale $scale: $out/$scale"
done
