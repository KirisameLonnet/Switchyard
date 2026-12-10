# Switchyard

English | [简体中文](README.zh-CN.md)

Switchyard manages Internet egress policy for networks that span several gateways. You describe which sources leave through which egress, which alternatives to try when it is down, and what to block. Switchyard compiles that into native configuration for Linux (nftables, policy routing, BIRD), OpenWrt (fw4) and OPNsense (PF, FRR), installs it on the gateways you already run, and keeps checking that what is installed still matches.

It was written for small multi-site networks: a home lab, a few offices, a dorm plus a VPS. In networks like these, each gateway tends to grow its own rules and its own failover script. Switchyard keeps one versioned copy of the policy in etcd. Changes are previewed and committed, and nodes install them in signed stages. If a gateway was edited by hand, a source can't be identified or an egress is unreachable, Switchyard reports it. It never quietly falls back to a direct route.

Switchyard does not create tunnels, manage WireGuard peers or run proxies. It works with the interfaces and links your gateways already have.

The project is pre-1.0. Delivered features have passed acceptance in isolated test environments (QEMU, Kubernetes/k3s and GNS3), not on production networks. [Delivery status](docs/en/status.md) lists what has been verified and the known limitations.

## Try it

You need Go 1.26 or newer.

```sh
git clone https://github.com/KirisameLonnet/Switchyard.git
cd Switchyard
CGO_ENABLED=0 go build -trimpath -o bin/switchyard ./cmd/switchyard
```

[`docs/examples/intent.json`](docs/examples/intent.json) is a small policy. Lab hosts go out through `tunnel-a` with `tunnel-b` as the fallback, guests are blocked, and everything else uses `wan`. You can evaluate flows against it offline:

```sh
bin/switchyard analyze --tenant demo --version v1 --file docs/examples/intent.json

# tunnel-a is down, tunnel-b is up: the lab flow falls back to tunnel-b
bin/switchyard evaluate --tenant demo --version v1 --file docs/examples/intent.json \
  --src 192.0.2.10 --dst 203.0.113.5 --protocol 6 --port 443 \
  --unavailable tunnel-a --available tunnel-b
# → "status":"routed","egress":"tunnel-b","tried":["tunnel-a","tunnel-b"]

# No egress state supplied: the result is "unknown", never an implicit fallback
bin/switchyard evaluate --tenant demo --version v1 --file docs/examples/intent.json \
  --src 192.0.2.10 --dst 203.0.113.5
# → "status":"unknown","reason":"egress-availability-unknown"
```

These commands only read the file and change nothing on your network. [Offline intent analysis](docs/en/intent-analysis.md) covers `compare`, `diff` and `compile`.

## How it works

Everything ships as one binary, `switchyard`. On the control plane, `switchyard serve` runs the API, a compiler that turns frozen inputs into deterministic plans, and a coordinator that drives rollouts. Network intent is stored in etcd, and a second etcd cluster acts as an independent recovery authority. PostgreSQL and Ory Kratos handle accounts and sessions.

On each gateway the same binary runs as a node agent. It reports the gateway's interfaces and clients, installs its part of the plan and sends back a signed receipt. Day-to-day work happens in the Clear Track web console or through the gRPC and HTTPS API.

| Platform | Native mechanisms | Tested on |
| --- | --- | --- |
| Linux | nftables, policy routing, BIRD, existing WireGuard interfaces | Network namespaces and QEMU guests |
| OpenWrt | fw4, UCI, netifd, procd | OpenWrt 25.12.6 x86/64 |
| OPNsense | PF, FRR, configd | OPNsense 26.1.11_10 (FreeBSD 14.3) |

The control plane runs on Kubernetes or k3s with the bundled Helm chart, or as a plain `switchyard serve` process.

## Documentation

To set up a control plane and enroll gateways, start with the [deployment guide](docs/en/deployment.md). Each platform has its own page: [Linux](docs/en/platform-linux.md), [OpenWrt](docs/en/platform-openwrt.md) and [OPNsense](docs/en/platform-opnsense.md). Backup and disaster recovery are in [Recovery](docs/en/recovery.md). The [documentation index](docs/en/README.md) lists every guide, the design specifications and a map of the code.

## Development

`go test ./...` runs the unit tests. Integration tests need etcd, PostgreSQL, network namespaces or VMs, and skip themselves when those aren't set up. `make check` additionally validates the specifications with ICSM, a private development tool pinned as a submodule; you can build and test without it. See [Development](docs/en/development.md).

## License

[Apache License 2.0](LICENSE), with two exceptions: `.agents/skills/icsm/` is documentation copied from the ICSM tool, and `api/third_party/` contains Google API definitions under [their own license](api/third_party/LICENSE.googleapis).
