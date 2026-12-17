.PHONY: bootstrap validate status check go-check web-check api-generate api-check mcp-smoke packages packages-clean release-candidate export-scripts-check

VERSION ?= 0.1.0
NFPM_VERSION := v2.49.1
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct)
PACKAGE_BINARY := dist/bin/switchyard-linux-amd64
PACKAGE_FREEBSD_BINARY := dist/bin/switchyard-freebsd-amd64
NFPM := go run github.com/goreleaser/nfpm/v2/cmd/nfpm@$(NFPM_VERSION)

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

packages:
	rm -rf dist
	mkdir -p dist/bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -buildvcs=false \
		-ldflags='-s -w -buildid=' -o $(PACKAGE_BINARY) ./cmd/switchyard
	CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 go build -mod=readonly -trimpath -buildvcs=false \
		-ldflags='-s -w -buildid=' -o $(PACKAGE_FREEBSD_BINARY) ./cmd/switchyard
	VERSION=$(VERSION) SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) $(NFPM) package \
		-f packaging/nfpm/switchyard-deb.yaml -p deb -t dist/switchyard_$(VERSION)_amd64.deb
	VERSION=$(VERSION) SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) $(NFPM) package \
		-f packaging/nfpm/control-deb.yaml -p deb -t dist/switchyard-control_$(VERSION)_amd64.deb
	VERSION=$(VERSION) SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) $(NFPM) package \
		-f packaging/nfpm/node-deb.yaml -p deb -t dist/switchyard-node_$(VERSION)_amd64.deb
	VERSION=$(VERSION) SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) $(NFPM) package \
		-f packaging/nfpm/switchyard-ipk.yaml -p ipk -t dist/switchyard_$(VERSION)_x86_64.ipk
	VERSION=$(VERSION) SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) $(NFPM) package \
		-f packaging/nfpm/control-ipk.yaml -p ipk -t dist/switchyard-control_$(VERSION)_x86_64.ipk
	VERSION=$(VERSION) SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) $(NFPM) package \
		-f packaging/nfpm/node-ipk.yaml -p ipk -t dist/switchyard-node_$(VERSION)_x86_64.ipk
	mkdir -p dist/tar/switchyard
	cp $(PACKAGE_BINARY) dist/tar/switchyard/switchyard
	cp LICENSE dist/tar/switchyard/LICENSE
	chmod 0755 dist/tar/switchyard dist/tar/switchyard/switchyard
	chmod 0644 dist/tar/switchyard/LICENSE
	tar --sort=name --mtime=@$(SOURCE_DATE_EPOCH) --owner=0 --group=0 --numeric-owner \
		-C dist/tar -cf - switchyard | gzip -n > dist/switchyard_$(VERSION)_linux_amd64.tar.gz
	rm -rf dist/tar
	mkdir -p dist/tar/switchyard
	cp $(PACKAGE_FREEBSD_BINARY) dist/tar/switchyard/switchyard
	cp LICENSE dist/tar/switchyard/LICENSE
	chmod 0755 dist/tar/switchyard dist/tar/switchyard/switchyard
	chmod 0644 dist/tar/switchyard/LICENSE
	tar --sort=name --mtime=@$(SOURCE_DATE_EPOCH) --owner=0 --group=0 --numeric-owner \
		-C dist/tar -cf - switchyard | gzip -n > dist/switchyard_$(VERSION)_freebsd_amd64.tar.gz
	rm -rf dist/tar
	cd dist && LC_ALL=C sha256sum switchyard_$(VERSION)_amd64.deb switchyard-control_$(VERSION)_amd64.deb \
		switchyard-node_$(VERSION)_amd64.deb switchyard_$(VERSION)_x86_64.ipk \
		switchyard-control_$(VERSION)_x86_64.ipk switchyard-node_$(VERSION)_x86_64.ipk \
		switchyard_$(VERSION)_linux_amd64.tar.gz switchyard_$(VERSION)_freebsd_amd64.tar.gz > SHA256SUMS

packages-clean:
	rm -rf dist

# 现网接管发布候选（icsm-1566）：包、静态二进制、导出脚本包、PG18 与校验清单，输出到 dist/。
release-candidate:
	deploy/takeover-prep/release-candidate.sh

export-scripts-check:
	deploy/takeover-prep/export/assemble.sh --check
	for f in deploy/takeover-prep/export/swy-export-*.sh; do sh -n $$f; done
	for f in deploy/takeover-prep/bench/*.sh; do sh -n $$f; done
