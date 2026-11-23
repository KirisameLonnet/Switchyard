.PHONY: bootstrap validate status check go-check web-check api-generate api-check mcp-smoke

bootstrap:
	git submodule update --init --recursive
	npm --prefix tools/icsm ci
	npm --prefix tools/icsm run build
	npm --prefix web ci --ignore-scripts
	npm --prefix web run patch:history

validate:
	./tools/icsm-cli validate --json

status:
	./tools/icsm-cli status --json
	./tools/icsm-cli todo --no-claim --json

mcp-smoke:
	node tools/check-mcp.mjs

go-check:
	@test -z "$$(gofmt -l cmd internal api)" || (gofmt -l cmd internal api; exit 1)
	go vet ./...
	go test ./...

api-generate:
	./api/generate.sh

api-check:
	./api/generate.sh --check

web-check:
	npm --prefix web test
	npm --prefix web run typecheck
	npm --prefix web run build

check: validate go-check api-check web-check
	node tools/check-workspace.mjs
	git diff --check
	git diff --cached --check
