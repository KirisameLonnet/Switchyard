# Development

English | [简体中文](../zh-CN/development.md)

This guide covers building Switchyard from source, running its tests, regenerating the API and working with the specifications. Read [AGENTS.md](../../AGENTS.md) (in Chinese) for the engineering conventions that every change follows.

## Prerequisites

| Tool | Version | Used for |
| --- | --- | --- |
| Go | 1.26 or newer (`go.mod` declares `go 1.26.0`) | Everything under `cmd/`, `internal/`, `api/` |
| Node.js / npm | Node.js 24, npm 12 | Web console in `web/` and repository check scripts |
| make, Git | any recent version | Repository targets, submodules |
| curl, unzip, sha256sum | any | `api/generate.sh` (downloads a checksum-verified `protoc` 36.1) |

Optional, only for integration tests: an etcd v3.6.17 linux/amd64 binary, Docker (PostgreSQL), a Chromium executable, QEMU/GNS3 images. See [Integration tests](#integration-tests).

## Build

```sh
# Single binary: controller, operator commands, node agents, offline analysis
CGO_ENABLED=0 go build -trimpath -o bin/switchyard ./cmd/switchyard
bin/switchyard            # prints the list of subcommands

# Container image (final stage is scratch, runs as 65532:65532)
docker build -f deploy/Dockerfile -t switchyard:local .
```

Node agents are cross-compiled with the usual `GOOS`/`GOARCH` variables. Platform-specific agent code is split by build tags (`_linux`, `_freebsd`, `_unix`). The OPNsense agent is built for `GOOS=freebsd`.

### Web console

The console lives in [`web/`](../../web) and uses Umi, React, TypeScript, Ory Elements and Ant Design.

```sh
npm --prefix web ci --ignore-scripts
npm --prefix web run patch:history      # required: build, test and typecheck verify this patch first
npm --prefix web run typecheck
npm --prefix web test
npm --prefix web run build
```

Point the `webRoot` setting of `switchyard serve` at the build output. The production server serves the login and console pages over same-origin HTTPS. See [web/README.md](../../web/README.md) for the local debug stack and browser tests.

## Tests

### Unit tests

```sh
test -z "$(gofmt -l cmd internal api)"
go vet ./...
go test ./...
```

`go test ./...` runs the pure unit tests. Integration tests are present in the same packages (often in `*_isolated_test.go`). They **skip themselves** unless their environment is provided, so a green `go test ./...` is a partial check only.

### Integration tests

Integration tests run against real etcd, PostgreSQL, Kratos, Linux network namespaces, QEMU guests or GNS3 topologies. Each one is enabled by environment variables. The most common are:

| Variable | Enables |
| --- | --- |
| `SWITCHYARD_ETCD_TEST_BINARY` | Path to a verified etcd v3.6.17 linux/amd64 binary for the etcd adapter and controller tests |
| `SWITCHYARD_ETCDCTL_TEST_BINARY`, `SWITCHYARD_ETCDUTL_TEST_BINARY` | Verified etcdctl and etcdutl v3.6.17 binaries for `TestSnapshotRestoreDrill`; the test runs only when all three variables are set and skips otherwise. Steps are in [etcd snapshots and off-site backup](backup.md#restore-drill). |
| `SWITCHYARD_ISOLATED_PG_ICS432=only-network-none-v1` | PostgreSQL identity store tests in an isolated container |
| `SWITCHYARD_SERVE_TEST_MODE`, `SWITCHYARD_SERVE_ISOLATED` | End-to-end `serve` tests |
| `SWITCHYARD_CHROMIUM` | Browser tests (`npm --prefix web run test:browser` and console workflows) |
| `SWITCHYARD_OPENWRT_TEST_APPLY`, `SWITCHYARD_PF_TEST_APPLY`, `SWITCHYARD_PF_TEST_GUARDED`, … | Native install tests against OpenWrt and OPNsense guests |
| `SWITCHYARD_QEMU_ROOT`, `SWITCHYARD_GNS3_ROOT`, … | Multi-node QEMU and GNS3 acceptance topologies |

Many of these tests create network namespaces or virtual machines and need privileges and prepared images. Run them only on a disposable test host. The fixtures for the GNS3 "delivery B" acceptance are versioned in [`internal/integration/deliveryb`](../../internal/integration/deliveryb).

Acceptance runs are recorded as JSON in [`verification/`](../../verification). A record states the environment, versions, commands and the scope it covers. A passing documentation or specification check is never recorded as a routing, isolation, recovery or throughput result.

### Field takeover replica

The takeover rehearsal environment rebuilt from the 2026-12-10 read-only survey lives in [`internal/integration/takeoverlab`](../../internal/integration/takeoverlab). The dorm router and the company firewall run as QEMU guests on the same firmware releases as the field (ImmortalWrt 24.10.4, OPNsense 26.1.11_10); every other object (TUN backends, tunnels, peers, the two-site control plane) is materialised in Linux network namespaces with real kernel objects: six TUN exits (tun2 and tun3 start with an unreachable backend and a link that stays UP), the dnsmasq → gate → mosdns chain, the existing fwmarks and routing tables, the dorm eBGP session to Ailelix, 21 wg0 peers, the company OPNsense route-to toward LXC 110 which does no address translation, CT 120 masquerading, Unbound forwarding, and netem latency between the two control-plane sites (two peer sites, no third-site arbiter). All addresses are documentation addresses; no production device is contacted.

Firmware is downloaded only from the official sources and verified against the official sha256, then cached in `~/.cache/switchyard/images`; the repository holds only the download and verification script. QEMU runs inside a pinned container (with `/dev/kvm` and `/dev/net/tun`), so no host package is needed.

```sh
sh internal/integration/takeoverlab/fetch-images.sh  # fetch and verify firmware and offline packages (once)
docker build -t switchyard-qemu:local internal/integration/takeoverlab/qemu   # once
sh internal/integration/takeoverlab/lab.sh up      # one command builds every namespace and guest (uses sudo -n)
sh internal/integration/takeoverlab/lab.sh verify  # reachability, guest firmware, TUN toggle, DNS chain, latency
sh internal/integration/takeoverlab/lab.sh toggle tun0 down   # backend unreachable while the link stays UP
sh internal/integration/takeoverlab/lab.sh reset   # one command removes every namespace, guest and TAP
```

Isolation: every node lives in its own network namespace (prefix `swy1422-`), guests attach only to private bridges inside the replica, and the host firewall and global routes are untouched. The OPNsense 26.1 release feed publishes only 26.1.6 while the field runs 26.1.11, so the first `up` builds an upgraded base once: a throw-away guest with a single user-mode NIC runs `opnsense-update -bkp` against the official mirror, reboots, confirms `opnsense-version` reports 26.1.11_10, removes `config.xml`, and the disk is flattened into `~/.cache/switchyard/images/OPNsense-26.1.6-nano-amd64-to-26.1.11.qcow2`. This is the only step that reaches the public network and it is not part of the replica network; every later `up` boots from that cache and no replica guest has an outside NIC. The first `up` takes about 8 minutes, later ones about 1.5; delete the cache file to rebuild it.

The runtime directory defaults to `/var/tmp/swy-takeover-lab`, and `verify` writes its machine-readable result to `verify.json` there. Memory: 384 MiB for the ImmortalWrt guest and 1536 MiB for the OPNsense guest (both exist during the base build). The item-by-item checklist with replicated/difference/reason per fact is [`verification/takeover-replica-2026-12-10.json`](../../verification/takeover-replica-2026-12-10.json). The rehearsal scenarios and their recording requirements are in `spec/modules/verification/real-network-takeover.yaml`.

### Local console debug stack

[`tools/console-debug.sh`](../../tools/console-debug.sh) starts an isolated Kratos, PostgreSQL (via Docker, so `DOCKER_HOST` must be set), two etcd instances and a real `serve`. It needs `SWITCHYARD_ETCD_TEST_BINARY`, `SWITCHYARD_CHROMIUM` and a built console. The default URL is `https://127.0.0.1:8443/login`. Set `SWITCHYARD_CONSOLE_DEBUG_LISTEN_IP` to listen on another local IPv4 address. The test database has a single account `admin` / `admin`, which is reset on restart and must never be used outside this stack.

## API generation

The public API is defined in Protobuf under [`api/switchyard/v1`](../../api/switchyard/v1). Go messages, gRPC and HTTP services and clients, and [`api/openapi.yaml`](../../api/openapi.yaml) are generated from it, and the console's TypeScript types are generated from the OpenAPI document.

```sh
make api-generate   # regenerate
make api-check      # fail if generated files differ from the contracts
```

`api/generate.sh` currently supports Linux x86_64 only. It downloads `protoc` 36.1 into `~/.cache/switchyard/protoc` and checks its SHA-256, installs four pinned protoc plugins with `go install` under `GOTOOLCHAIN=go1.27.4` (network access required), and uses `web/node_modules/.bin/openapi-typescript` (run `npm --prefix web ci` first). An OpenAPI post-processor checks required-field annotations against the Protobuf descriptors and adds constraints such as resource IDs and commit preconditions. Neither the annotations nor the OpenAPI document perform validation by themselves; the server still validates every request.

## Repository checks

| Target | What it runs |
| --- | --- |
| `make go-check` | `gofmt` check, `go vet ./...`, `go test ./...` |
| `make web-check` | Console unit tests, typecheck and build |
| `make api-check` | Generated API is up to date |
| `make validate` | ICSM specification validation (needs the ICSM tool) |
| `make check` | All of the above plus [`tools/check-workspace.mjs`](../../tools/check-workspace.mjs) (pinned tool and skill parity, documentation links, credential patterns) and `git diff --check` |
| `make mcp-smoke` | MCP handshake against the real workspace (needs the ICSM tool) |

These checks do not prove end-to-end routing behaviour or performance.

## Specifications and ICSM

Requirements, design, interfaces, decisions and evidence are maintained as YAML in [`spec/`](../../spec). The design prose is in `designDescriptions[].views[].description`, and acceptance criteria are in `requirements`. [`spec/tasks.yaml`](../../spec/tasks.yaml) is the only task ledger. The repository keeps no Markdown design documents, milestone plans or `tasks.md`. The documents under `docs/` are operator guides and point back to the specifications.

The specifications and tasks are managed with **ICSM**, a development tool pinned as the Git submodule `tools/icsm`. The pinned revision is in [`tools/icsm.lock.json`](../../tools/icsm.lock.json), and its skill is installed at [`.agents/skills/icsm`](../../.agents/skills/icsm/SKILL.md). The ICSM upstream repository is private. Without access you can still build, test and change Switchyard with the Go and npm commands above; only `make bootstrap`, `make validate`, `make check` and `make mcp-smoke` need it.

With access to ICSM:

```sh
make bootstrap                            # init the pinned submodule, build the tool, install console deps
make check
make mcp-smoke
./tools/icsm-cli status --json
./tools/icsm-cli todo --no-claim --json
```

After changing a specification:

```sh
./tools/icsm-cli validate --json
./tools/icsm-cli --dry-run --json          # exit code 4 means work is pending materialization, not a schema error
./tools/icsm-cli --no-commit --json        # reconcile; review the diff and commit it yourself
git diff --check
git diff
```

Reconciliation generates tasks and gates from the specification. Do not delete them to get an empty list. Change task state only through the CLI lifecycle commands, never by editing `spec/tasks.yaml` by hand. [`.mcp.json`](../../.mcp.json) and [`.codex/config.toml`](../../.codex/config.toml) expose the same project-local tool to MCP clients and the Codex CLI. MCP is read-only unless a write session explicitly passes `ICSM_MCP_ALLOW_WRITE=1`.

## Git workflow

Commit metadata was cleaned up before the first public push on 2026-12-10. Historical verification records retain their original commit IDs; the [commit map](../commit-map-2026-12-10.tsv) maps those IDs to the published history (old ID in the first column, new ID in the second). All 852 mapped commits retain the same file trees and parent relationships. The map does not change artifact digests or the scope of the recorded tests.

- Keep `main` reviewable; work on short-lived feature branches.
- A commit carries the matching specification, implementation and verification changes together.
- Never commit keys, tokens, real proxy credentials or unredacted device configuration. `tools/check-workspace.mjs` rejects common private-key and token patterns.
- Run `make check` (or, without ICSM, `make go-check web-check api-check`; `api-check` needs network access and installed console dependencies) before submitting.

## License notes

Switchyard is licensed under the [Apache License 2.0](../../LICENSE). The following files retain their upstream licensing:

- `.agents/skills/icsm/` contains skill documentation copied from ICSM and is not covered by Switchyard's license. The private ICSM source remains a submodule dependency.
- `api/third_party/` contains Google API definitions under [their own license](../../api/third_party/LICENSE.googleapis).
