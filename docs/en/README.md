# Documentation

English | [简体中文](../zh-CN/README.md)

Operator guides for Switchyard. For an overview of the project, see the [repository README](../../README.md).

## Guides

| Guide | Contents |
| --- | --- |
| [Delivery status](status.md) | Verified capabilities, evidence and what it does not prove, known limitations |
| [Deployment and operations](deployment.md) | Install and upgrade, `serve` configuration, login and accounts, authorization, node enrollment, console, observability, audit |
| [Inventory and role binding](inventory-and-binding.md) | Native inventory per platform, interface identity confirmation, role binding |
| [Offline intent analysis](intent-analysis.md) | `analyze`, `evaluate`, `compare`, `diff`, `compile` |
| [Mixed routing](mixed-routing.md) | Staged Linux and OPNsense rollout: return path, egress, ingress protection, activation |
| [Linux nodes](platform-linux.md) | Block install, resident routed node, coordination, route and WireGuard diagnostics |
| [OpenWrt nodes](platform-openwrt.md) | `fw4` leases, block and routed install, `procd` service, failure behaviour |
| [OPNsense nodes](platform-opnsense.md) | Scoped PF rules, install and receipts, local recovery, upstream guard |
| [etcd snapshots and off-site backup](backup.md) | Periodic snapshots of both etcd clusters, off-site copy, metrics and alerts, restore drill and snapshot restore |
| [Backup, recovery and takeover](recovery.md) | Maintenance, checkpoints, restore audit, successor authority, node takeover |
| [Development](development.md) | Build, tests, API generation, repository checks, specification workflow |

## Specifications

Authoritative requirements and design live in [`spec/`](../../spec) as YAML. Design prose is in each file's `designDescriptions[].views[].description`, and `requirements` defines the acceptance criteria. Specifications are written in Chinese.

| Specification | Scope |
| --- | --- |
| [Architecture and terminology](../../spec/shared/architecture.yaml) | Product boundary, containment and references, modules, public interfaces |
| [Components](../../spec/shared/components.yaml), [interfaces](../../spec/shared/interfaces.yaml), [views](../../spec/shared/views.yaml) | Module responsibilities, call contracts, data exchange |
| [Design decisions](../../spec/shared/decisions.yaml) | Technology choices, reuse, alternatives, and trade-offs |
| [Inventory and access roles](../../spec/modules/inventory/design.yaml) | Native names, aliases, stable identity, visibility |
| [Policy packages and rule semantics](../../spec/modules/policy/design.yaml) | Rule order, default and split egress, alternatives, connection handling |
| [Core compiler](../../spec/modules/compiler/design.yaml) | Frozen inputs, deterministic plans, path verification, and explanation |
| [Distributed coordination](../../spec/modules/coordination/design.yaml) | etcd authority, versions, fencing, failure recovery, drift |
| [Linux / OpenWrt](../../spec/modules/linux/design.yaml) | `nftables`, `RPDB`, and BIRD integration, ownership, reload, leak prevention |
| [OPNsense](../../spec/modules/opnsense/design.yaml) | PF routing, ACLs, native API, FRR, and save points |
| [Rule sources and DNS](../../spec/modules/rule-sources/design.yaml) | Importing existing rules, snapshots, resolved sets |
| [API and security](../../spec/modules/api-security/design.yaml) | Typed protocol, concurrency, tenant isolation, authorization, audit |
| [Console](../../spec/modules/console/design.yaml) | Framework, information architecture, tables, forms, installation state |
| [Deployment and performance](../../spec/modules/operations/design.yaml) | Kubernetes/k3s, multi-site deployment, baselines, observability |
| [Engineering](../../spec/modules/engineering/design.yaml) | Module dependencies, versioning, workflow, delivery requirements |
| [Verification](../../spec/modules/verification/design.yaml) | Native platform tests, fault injection, release criteria |
| [Environment baseline](../../spec/environment/baseline.yaml) | Observed device versions and limits (not a compatibility certification) |

Acceptance evidence is stored as JSON records in [`verification/`](../../verification); each record states its environment, version, and scope.

## Code map

| Layer | Responsibility | Code |
| --- | --- | --- |
| Core compiler | Pure computation from frozen inputs: intent snapshots, address/DNS groups, egress targets, deterministic plans, and explanations. No platform, database, network, or command dependencies. | [`internal/compiler`](../../internal/compiler), [`internal/domain`](../../internal/domain) |
| Controller and services | Preview/commit, current intent, role binding, object library, egress targets, inventory, node enrollment, audit | [`internal/controller`](../../internal/controller), [`internal/service`](../../internal/service) |
| Coordination and storage | etcd intent store and fencing, PostgreSQL identity and sessions, external release objects | [`internal/adapters`](../../internal/adapters) |
| Authentication and authorization | Kratos login, sessions, client and node mTLS, grant publication, commit policy | [`internal/auth`](../../internal/auth) |
| Node agents | Inventory, staged install, `watch`/`follow`, receipts, recovery fences | [`internal/agent`](../../internal/agent), [`internal/inventory`](../../internal/inventory) |
| Platform adapters | `nftables`, Linux routes, OpenWrt `fw4`, OPNsense PF/`configd` native assets | [`internal/platform`](../../internal/platform) |
| Public API | Protobuf contracts with generated gRPC, HTTP, and OpenAPI | [`api/switchyard/v1`](../../api/switchyard/v1), [`api/openapi.yaml`](../../api/openapi.yaml) |
| Console | Clear Track web console | [`web`](../../web) |
| Deployment | Container image, Helm chart, `systemd` units, OPNsense service, alert rules | [`deploy`](../../deploy) |

## Repository layout

```
api/            Protobuf contracts, generated Go/gRPC/HTTP code, OpenAPI
cmd/switchyard/ Single switchyard binary (server, operator, node, and analysis commands)
deploy/         Dockerfile, Helm chart, systemd units, OPNsense service, alert rules
docs/           User documentation (en, zh-CN) and examples
internal/       Compiler, services, adapters, agents, platform integrations
spec/           Authoritative YAML specifications and task ledger
tools/          Repository checks and the pinned ICSM development tool
verification/   Acceptance evidence records
web/            Clear Track console (Umi, React, Ant Design)
```
