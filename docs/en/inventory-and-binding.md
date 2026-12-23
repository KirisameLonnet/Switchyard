# Native Inventory, Interface Identity Confirmation and Role Binding

English | [简体中文](../zh-CN/inventory-and-binding.md)

This document describes how to collect native inventory from Linux, OpenWrt and OPNsense nodes, how to query inventory through the production API, how to explicitly confirm interface identity, and how to create, compile, authorize and automatically install role bindings on top of confirmed identities. Links are repository-relative paths.

## 1. Native inventory

Each platform has its own node collection command. Results are reported as signed snapshots over the mTLS node RPC of `grpc.inventory`. Nodes never write to etcd directly.

### 1.1 Linux

Run `switchyard node-linux-inventory --config PRIVATE_FILE --sign-key SEED_FILE`; it collects the real interfaces once and reports them.

The private JSON contains:

- `authority`: the existing intent and independent authority connections;
- `scope`: `tenantId`, `nodeId`, `namespaceId`, `ingressPointId`;
- `sourceKey`;
- `receiver`: the existing node receipt connection format;
- `journalDirectory`;
- `collector`: the network namespace's `namespaceDevice` and `namespaceInode`.

Deployment requirements:

1. First create the node's `0700` journal directory;
2. The config and the 32-byte Ed25519 seed are private files owned by this user;
3. Register the certificate digest in `routedReceiptNodes` and the public key in the independent authority's `routedSigners`, both under the same node scope;
4. The read-only authority credential covers the exact head/epoch and the intent authority mirror.

Renaming an interface keeps an ID that has been proven continuous; recreating an interface of the same name after deletion gets a new ID. Current Linux kernel observation lacks a configuration identity that persists across boots, so it explicitly returns uncertain/unmanaged with visibility unknown. It cannot be used directly for automatic binding policy or to infer egress reachability.

Evidence: [Native inventory channel verification](../../verification/inventory-native-2026-12-01.json)

### 1.2 OpenWrt

Applicable version: OpenWrt 25.12.6 x86/64.

- `node-openwrt-inspect --inventory` is a read-only diagnostic of the UCI/netifd and kernel inventory; the `collector` it returns can be used to explicitly configure the current network namespace scope;
- `node-openwrt-inventory --config PRIVATE_FILE --sign-key SEED_FILE` reuses the node config and signing sender described above; its query source is `INVENTORY_SOURCE_KIND_OPENWRT_NETIFD`.

Logical configuration keys are kept separate from kernel device names; staged (uncommitted) configuration is rejected for collection, and configuration without runtime state stays visible and is marked unknown. UCI section names can be reused, so the result is still uncertain and policy is not inherited automatically. On a real virtual machine, mTLS reporting to two replicas, paged reads, delete-and-recreate, and resumed reporting after a full-machine reboot have been verified.

Evidence: [OpenWrt native collection](../../verification/openwrt-inventory-native-2026-12-01.json) · [Production joint acceptance](../../verification/openwrt-inventory-serve-2026-12-01.json)

### 1.3 OPNsense

Applicable version: the native root network domain of OPNsense 26.1.11_10 / FreeBSD 14.3-RELEASE-p16.

- `node-opnsense-inspect --inventory` for diagnostics;
- `node-opnsense-inventory --config PRIVATE_FILE --sign-key SEED_FILE` for reporting. `collector` explicitly provides `{"expectedJailId":0}`, and the query source is `INVENTORY_SOURCE_KIND_OPNSENSE_CONFIGD`.

Collection projects only the native interface configuration key, device name and description, and reads the actual address family, link and MTU; credentials in the configuration are never output. Collection is refused on an unsupported version or inside a jail. Interface slots can be reused, so results are still uncertain. The node's private journal must be on a supported persistent filesystem; UFS requires verified VirtIO writethrough. Two production replicas, real device renames, delete-and-recreate, and resumed reporting after a full-machine reboot have been verified.

Evidence: [OPNsense inventory joint acceptance](../../verification/opnsense-inventory-serve-2026-12-01.json)

### 1.4 Read-only suggested names (wg-portal)

A node may add an optional read-only source to the private `collector` configuration to attach suggested aliases to WireGuard candidates:

```json
"wgPortal": {"baseUrl": "https://wgportal.example", "credentialsFile": "/etc/switchyard/wg-portal.json", "timeout": "3s"}
```

- `baseUrl` carries no `/api/v1` suffix. `credentialsFile` is a node-private `0600` JSON file owned by the service user: `{"username": "<user identifier>", "apiToken": "<user API token>"}`. The credential is read into memory only for the request and never written to logs, reports, snapshots or audit.
- The node only sends `GET /api/v1/peer/by-interface/<interface>` (wg-portal REST API v1; the official base path of the 2.x product is `/api/v1`, not `/api/v2`) with HTTP Basic authentication, and matches peer display names by public key.
- Only `Identifier` (the public key) and `DisplayName` are decoded. `PrivateKey`, `PresharedKey` and other fields are ignored even when present in a response. Conflicting or invalid display names leave that key without a suggestion.
- A suggested alias fills only WireGuard candidates that have no native name yet; a kernel or native name always wins. Registration may accept or edit it, aliases are stored independently, and names never drive product logic.
- An unreachable, slow, non-200 or malformed source only omits suggestions; discovery, identity and fingerprints are unchanged, and the node never writes to wg-portal or WireGuard.

On an enrolled node, add the same object to the `wgPortal` field of `route-executor.json` to enable it for resident device-policy collection.

Evidence: `internal/inventory/wgportal_test.go`, `internal/agent/inventory_wgportal_unix_test.go` (httptest covers the normal case, unreachability, malformed responses and no key leakage).

### 1.5 Source version `nativeVersion`

All three native collectors write `nativeVersion` into the signed snapshot, and production reads return the source version from the same original. A historical observation without this field means the version is unknown.

## 2. Inventory query API

### 2.1 Read a node observation

Once `nodeId` has been granted the separate `inventory.get-observation`, a production client can read `/v1/inventory/observation` page by page.

- Required query parameters: `tenantId`, `nodeId`, `namespaceId`, `ingressPointId`, `sourceKind=INVENTORY_SOURCE_KIND_LINUX_NETLINK` (use the corresponding source enum above for other platforms), `sourceKey`;
- Optional: `pageSize`, `pageToken`.

Authorization is re-verified on every page; if the snapshot changes the call returns 409 and requires a re-read.

### 2.2 Catalog

A production client can call `InventoryService.ListInventory` or `GET /v1/inventory` to read the four kinds of catalog; `tenantId` and `kind` are required.

| `kind` | Additionally required | Authorization operation |
| --- | --- | --- |
| `INVENTORY_CATALOG_KIND_NODES` | none | `inventory.list-nodes` (granted on the tenant ID) |
| `INVENTORY_CATALOG_KIND_INTERFACES` | `nodeId` | `inventory.list-interfaces` |
| `INVENTORY_CATALOG_KIND_SUBJECTS` | `nodeId` | `inventory.list-subjects` |
| `INVENTORY_CATALOG_KIND_EGRESSES` | compilation resource `resourceId` | `inventory.list-egresses` |

Other parameters:

- `pageSize` and `pageToken` may be passed; after data changes, re-read from the first page;
- interfaces accept an optional `namespaceId`, and roles accept an optional `ingressPointId`;
- egress candidates keep the frozen input epoch and digest and require identity confirmation; their native reference cannot be used directly as an interface UUID or as real-time reachability.

Evidence: [Catalog verification](../../verification/inventory-catalog-2026-12-01.json)

## 3. Interface identity confirmation

The authorized catalog is available. Resource identity confirmation is provided through the production session/mTLS API, the console confirmation interaction (see [inventory console](../../verification/inventory-console-2026-12-01.json) and [Delivery B full acceptance](../../verification/delivery-b-full-2026-12-06.json)) and the operator entry points below.

### 3.1 Production API

After a separate `commitGrants` operation `inventory.confirm-interface` has been published for `nodeId`, a production client can call `InventoryService.ConfirmInterfaceIdentity` or its same-origin `POST /v1/inventory/interface:confirm`.

Request fields: `tenantId`, `nodeId`, `namespaceId`, `ingressPointId`, `sourceKind`, `sourceKey`, `interfaceId`, `operationId`, `observationSha256` and `expectedRevision` (decimal string in HTTP JSON). The source enum is the same as in inventory reads, and the proof digest comes from the original observation.

Authentication: browsers use the production login session with same-origin protection; machines use the dedicated client CA of `grpc.inventory`. The return value is an immutable historical result; current validity must still be read from the inventory. A retry of the original operation is also rejected after the grant is revoked.

Evidence: [Production confirmation API verification](../../verification/interface-confirmation-api-2026-12-01.json)

### 3.2 Grant command version v2

When new operations are included, the grant command publishes `switchyard.commit-grants.v2` and keeps the old v1 digest and semantics. Upgrade all service replicas before granting the new permissions; older versions cannot read v2 grants. Inventory read and policy commit permissions are granted separately.

### 3.3 Operator entry points

```sh
switchyard confirm-interface-identity --config AUTHORITY_CONFIG --request CONFIRMATION_FILE
switchyard inspect-interface-identity --config AUTHORITY_CONFIG --reference REFERENCE_FILE
```

The private request JSON of `confirm-interface-identity` contains `reference`, `operationId`, `expectedRevision` and `observationSha256`.

- `reference` contains `scope` (`tenantId`, `nodeId`, `namespaceId`, `ingressPointId`), `source` (`kind` being `linux-netlink`, `openwrt-netifd` or `opnsense-configd`, plus `nativeKey`) and `interfaceId`;
- the proof digest is the `observationSha256` from a production read, and the precondition for the first revision is `0`;
- the operation identity comes from the intent-write certificate registered with the active authority.

An exact retry returns the original record. `inspect-interface-identity` shows whether a confirmation is still valid; its `REFERENCE_FILE` directly stores the `reference` object above.

### 3.4 `identityResolution` and confirmation semantics

`identityResolution` in the catalog shows confirmation status and the source record separately; native observation keeps its original signature and uncertain/unmanaged state. A rename keeps the confirmed reference; deletion, a reboot or a source change requires re-confirmation. Recreating an interface of the same name, or using another ingress point, does not inherit a confirmation. Bindings and egresses must subsequently pin the confirmation revision, and confirmation itself performs no network installation.

Evidence: [Resource identity confirmation verification](../../verification/interface-confirmation-2026-12-01.json)

## 4. Role binding

Role binding provides a deterministic policy version, a confirmation revision, an explicit managed scope, native preview, atomic commit with Work and audit, automatic coordination, and a console interface.

Evidence: [Binding core verification](../../verification/role-binding-core-2026-12-01.json) · [Production binding API verification](../../verification/role-binding-api-2026-12-01.json) · [Binding automatic coordination](../../verification/role-binding-coordination-2026-12-01.json) · [Resident binding node joint acceptance](../../verification/role-binding-native-joint-2026-12-01.json) · [Clear Track role binding](../../verification/console-role-binding-2026-12-01.json)

### 4.1 Model and scope

The standalone `RoleBindingService` currently compiles only the all-block bundle for Linux whole-interface aggregates. Per-client route policy binding on all three platforms is delivered through the device policy workbench (see [Delivery B full acceptance](../../verification/delivery-b-full-2026-12-06.json)).

### 4.2 Binding API

Production clients use `RoleBindingService` or the HTTP endpoints:

- `GET /v1/role-binding`
- `POST /v1/role-binding:preview`
- `POST /v1/role-binding:submit`

Conventions:

- Machine calls share the mTLS listener of `grpc.release`; browser writes use same-origin login protection.
- Every request specifies `tenantId`, `nodeId`, `ingressPointId` and `subjectId`; the binding resource ID is derived by the server.
- Grant `intent.get-current` for reads and `commit-intent` for commits on that ID; previewing and committing a managed configuration additionally requires a separate read grant on the policy bundle resource.
- `binding` contains `schemaVersion=switchyard.role-binding.v1` and an explicit `managed`; when managed it also carries a pinned policy reference and the managed scope.
- Creation uses `createIfAbsent=true` and updates use `expectedRevision`; a submit adds `requestId`, `idempotencyKey` and the preview's `planHash`.
- HTTP revisions are decimal strings; unknown, duplicate and null fields are rejected.
- Reading revision `0` means registered and not yet bound; the Work and version returned by a submit do not mean the binding has been installed.

For the complete fields see the generated [OpenAPI](../../api/openapi.yaml).

### 4.3 Compilation inputs

The operator compilation basis for a binding registers a whole-interface aggregate role through the existing `register-compilation-inputs`. Upgrade all services and operator programs first, then supply the optional `roleBinding`:

- `schemaVersion=switchyard.role-binding-aggregate-assignment.v1`;
- `subject`: `tenantId`, `nodeId`, `ingressPointId`, `subjectId`;
- the complete `interface` reference;
- `confirmationRevision`.

Constraints:

- `resourceId` is `role-binding-` plus the SHA-256 of the complete canonical role JSON; the `leaseId` of a single Linux scoped attachment must equal it.
- The input accepts exactly one native entry point, and each explicit address family uses a single `/0` to represent the whole interface; declaring client identity on this basis is not supported.
- Registration pins the current role and interface confirmation and keeps the dedicated chain and the aggregate entry point; when the confirmation expires or the native name changes, the new epoch rejects the old basis.
- A historical exact retry only means that the original registration exists.
- This entry point prepares the binding basis; ordinary policy preview and commit currently cannot write binding resources.

Evidence: [Aggregate basis verification](../../verification/role-binding-inputs-2026-12-01.json)

#### Removal-only successor inputs

For an existing binding, `roleBindingRemovalOnly=true` registers a successor input used only for removal. When updating the dedicated-chain baseline it keeps the original aggregate declaration, entry point and chain position; if the interface has disappeared, the original occupancy must still be complete. This mode cannot be used for a first registration or for a managed binding, and it does not automatically migrate or release native leases. The unbinding artifact only empties the dedicated chain and restores native filtering.

### 4.4 Authorization and node execution

A Linux whole-interface aggregate all-block binding is first issued an independent execution permit and then executed by the node:

```sh
switchyard authorize-binding --config AUTHORITY_CONFIG --permit PERMIT_FILE
switchyard node-binding-apply --config NODE_CONFIG --sign-key SEED_FILE
```

The node's private config contains:

- `authority`;
- the exact `permit`;
- `nftPath`;
- `lease`: the existing nftables lease and the namespace device/inode;
- `journalDir`: a private `0700` persistent directory shared with other native executions.

The permit pins the Work, artifact and inputs; a successor must reference the confirmed predecessor and the exact chain baseline. After the node outputs the original signed receipt, the operator atomically stores the receipt and the role confirmation watermark:

```sh
switchyard record-binding-receipt --config AUTHORITY_CONFIG --receipt RECEIPT_FILE
```

Evidence: [Binding node execution verification](../../verification/role-binding-installation-2026-12-01.json)

### 4.5 Automatic coordination

Automatic installation explicitly lists up to 32 `tenantId` / `resourceId` entries in `serve.bindingCoordinator`, and registers node certificates and scopes through `routedReceiptNodes`. The node runs:

```sh
switchyard node-binding-watch --config NODE_CONFIG
```

A registered node can set `enrollmentDirectory` in `receipt` to follow certificate rotation; see [Linux nodes](platform-linux.md#node-routed-watch).

The private config contains `authority`, `resourceId`, `signingKey`, `receipt` (the existing mTLS node receiver format), `nftPath`, `lease` and `journalDir`.

- The etcd runtime credential reads only its own assignment, the binding releases and inputs it references, registered roles, and its own source/confirmation/occupancy and the writer mirror;
- receipts are reported through the generated node RPC of `grpc.work`;
- unknown responses and restarts use the same persistent original; an expired unconfirmed attempt can be renewed only for the same target;
- when the target has advanced and the first result is unknown, the system keeps waiting for reconciliation.

Evidence: [Binding automatic coordination verification](../../verification/role-binding-coordination-2026-12-01.json)

### 4.6 Installation records

Installation records can query a binding Work and show the commit, target, assignment, node confirmation and native observation separately. After a receipt is confirmed, the node checks the dedicated rule chain read-only about every 10 seconds and signs a report as match, conflict or unknown; a matching sample older than 30 seconds is shown as stale, and repeated reports do not refresh the original time. `receipt-confirmed` is a historical installation confirmation, and native observation likewise does not prove Internet connectivity or the health of the whole platform.

Evidence: [Binding installation status and native observation verification](../../verification/role-binding-health-2026-12-01.json)

### 4.7 Linux all-block joint verification and limits

A Linux whole-interface aggregate all-block binding has been run end to end in one isolated environment, connecting real netlink collection, interface identity confirmation, the production session API, two `serve` instances, a read-only etcd node and `node-binding-watch`. The dual-stack test covered: another entry point staying independent, intranet/management address exemptions, resident process restart, external conflicts reported only, and unbinding restoring native filtering. Run `internal/integration/orykratos/test_isolated.sh serve-role-binding-native` to reproduce this scenario.

Limits: the complete role management interface, route/client/cross-platform bindings and cross-epoch recovery remain to be delivered.

Evidence: [Resident binding node joint acceptance](../../verification/role-binding-native-joint-2026-12-01.json)
