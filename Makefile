.PHONY: bootstrap validate status check go-check api-generate api-check mcp-smoke

bootstrap:
	git submodule update --init --recursive
	npm --prefix tools/icsm ci
	npm --prefix tools/icsm run build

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

check: validate go-check api-check
	node tools/check-workspace.mjs
	git diff --check
	git diff --cached --check
