.PHONY: bootstrap validate status check go-check mcp-smoke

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
	@test -z "$$(gofmt -l internal)" || (gofmt -l internal; exit 1)
	go vet ./...
	go test ./...

check: validate go-check
	node tools/check-workspace.mjs
	git diff --check
	git diff --cached --check
