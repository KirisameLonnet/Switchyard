# OPNsense Node

English | [简体中文](../zh-CN/platform-opnsense.md)

This guide is for operators. It covers using Switchyard on OPNsense nodes: read-only diagnostics, managed rule registration and authorization, preflight, controlled installation and signed receipts, observation and reporting, resident following, successor revision installation, and recovery behaviour for reboot, power loss and upstream protection. For staged mixed Linux and OPNsense rollout see [mixed-routing.md](mixed-routing.md); for control-plane install and authorization see [deployment.md](deployment.md); for native inventory and role binding see [inventory-and-binding.md](inventory-and-binding.md); for Linux nodes see [platform-linux.md](platform-linux.md).

## Supported versions and prerequisites

- Validated platform: OPNsense 26.1.11_10 amd64 (FreeBSD 14.3, UFS).
- The node's `/conf` and log directories must be on stable persistent storage. FreeBSD 14.3/UFS currently supports kernel-verified VirtIO write-through disks (`writecache_mode=0`; QEMU configured with `cache=writethrough`). Write-back or unknown storage topologies are refused for persistent execution.
- The node is registered on the Work mTLS listener, and the independent authority has registered its Ed25519 public key in `routedSigners` (used with `--sign-key`).
- A management path independent of the managed PF rules is required (see `--management` in the preflight section).

## Installing the native components

First activation requires the local recovery service to hold the execution lease. The target guest needs the Switchyard configd actions and the fixed script registered, and the local recovery service installed.

| File | Destination | Purpose |
| --- | --- | --- |
| Delivered binary | `/usr/local/sbin/switchyard` | Node commands and recovery service |
| [actions_switchyard.conf](../../internal/platform/opnsense/native/actions_switchyard.conf) | Target guest | Registers the Switchyard configd actions |
| [scoped_filter.php](../../internal/platform/opnsense/native/scoped_filter.php) | Target guest | Fixed script for managed rules |
| [switchyard_gateway](../../internal/platform/opnsense/native/switchyard_gateway) | `/usr/local/etc/rc.d/switchyard_gateway` | rc recovery service |
| [switchyard_gateway.rc.conf](../../internal/platform/opnsense/native/switchyard_gateway.rc.conf) | `/etc/rc.conf.d/switchyard_gateway` | Service configuration |

Start the recovery service:

```sh
service switchyard_gateway start
```

[switchyard_stages](../../deploy/opnsense/switchyard_stages) is the rc script of the resident stage service on OPNsense. It runs `node-opnsense-follow-stages --config … --sign-key … --management …` through `daemon`; see [mixed-routing.md](mixed-routing.md) for what stage following does.

## Read-only diagnostics

### Gateway and overall state

```sh
switchyard node-opnsense-inspect --gateway NAME
```

On OPNsense 26.1.11_10 amd64 this reads the FIB count, a digest of active PF rules, the FRR version, DNS capability, the rule view, and the native gateway list. `gatewayListed` set to `true` means the list contains the gateway; `false` means its absence is confirmed; the field is omitted when the list cannot be read. Gateway reachability must be verified independently.

Evidence: [OPNsense isolated verification](../../verification/opnsense-observation-2026-11-25.json)

### Return-path prefix

```sh
switchyard node-opnsense-inspect --return-destination IP
```

Reads the current FIB-0 return-path prefix, native device, and direct-connect gateway evidence. The command refuses to emit output if there is no unique native route selection or if two observation rounds disagree.

Evidence: [Dual-stack return-path observation acceptance](../../verification/mixed-stage-compiler-2026-11-26.json)

### Existing managed rule

```sh
switchyard node-opnsense-inspect --rule UUID --lease ID
```

Reads the exact selector, the current and candidate gateways, and the active PF digest of an existing managed rule. If rule ownership, the model, or the actual PF check fails, the command refuses to emit evidence.

Evidence: [Managed rule isolated verification](../../verification/opnsense-scoped-observation-2026-11-25.json)

## Lease/rule registration and authorization

A verified native rule can be registered together with bidirectional path witnesses, and gateway changes of an existing managed pass rule are compiled with `switchyard.opnsense-scoped.release.v1`. Formal preview, commit and artifact lookup use the same PlanHash. Work shows the install as unknown until a trusted native receipt is received.

Evidence: [IPv4 TCP compilation and release acceptance](../../verification/opnsense-scoped-release-2026-11-25.json) · [IPv6 UDP guest and release acceptance](../../verification/opnsense-ipv6-udp-release-2026-11-25.json)

### Authorization and retrieval

```sh
switchyard authorize-opnsense --config FILE --permit FILE
switchyard node-opnsense-plan --config FILE
```

1. The operator uses `authorize-opnsense` to bind an exact UUID lease and the current release to a registered node scope.
2. The node uses `node-opnsense-plan` to retrieve the artifact with scoped mTLS permissions and verify the global PlanHash.

Retrieval is read-only; the installation result remains unknown.

Evidence: [Formal issuance and retrieval acceptance](../../verification/opnsense-scoped-assignment-2026-11-25.json)

## Preflight

```sh
switchyard node-opnsense-prepare --config FILE
```

Uses the same node config. It compares the frozen native rule against the current PF, verifies this batch's gateway under the native model lock, and checks the in-memory candidate configuration with `pfctl -nf`. The command returns a preflight digest bound to the release. The installation state still depends on actual activation and the receipt.

Evidence: [Native candidate rule preflight](../../verification/opnsense-gateway-preflight-2026-11-25.json) · [Formal node dual-stack integration test](../../verification/opnsense-formal-node-2026-11-25.json)

### Independent management path

Append `--management FILE` to verify the independent management path. Private JSON fields:

- `device`
- `source`
- `endpoint`
- `tlsName`
- `caPem`
- `peerKeySha256`

When a valid config is provided, a TLS connection is measured from the specified source address before and after preflight, and the native path and peer digest must match.

Evidence: [Management path failure and recovery integration test](../../verification/opnsense-management-path-2026-11-25.json)

### Ingress rule order

Append `--verify-ingress-rules` to verify the active PF rule order for managed hosts. Every authorized exact rule must come before that host's default block, with no permit path matching that source in between. The installation still has to check existing connection states.

Evidence: [Native ingress rule and persistent lock integration test](../../verification/opnsense-ingress-boundary-2026-11-25.json)

## Installation and signed receipts

### First installation

```sh
switchyard node-opnsense-apply --config NODE_CONFIG --management MANAGEMENT_FILE
```

Controlled first installation. The node verifies the formal Work, the gateway lease, the PF active order, the existing state, and the independent management path. configd saves this batch's gateway fields, invokes OPNsense `filter reload`, and the node reads the result back. Isolated verification covers the first IPv4 TCP install, replay of the same operation, recovery of the batch after a no-op reload, and serial recovery after the node process is killed during a native reload.

Evidence: [Native install verification](../../verification/opnsense-configd-apply-2026-11-25.json)

### Signed receipts

Append `--sign-key FILE` to `node-opnsense-apply` to sign the verified PF and management path. `FILE` is a 32-byte Ed25519 seed exclusive to this node; its public key is registered in the independent authority's `routedSigners`. The operator persists the receipt:

```sh
switchyard record-opnsense-receipt --config OPERATOR_CONFIG --receipt FILE
```

The center checks the current authorization, artifact and input generation, and retries the original receipt when the response to the same operation is unknown. Work shows waiting, confirmed or unknown per scope.

Evidence: [Native signed confirmation acceptance](../../verification/opnsense-signed-receipt-2026-11-25.json)

### Observation and readiness

```sh
switchyard node-opnsense-observe --config NODE_CONFIG --management MANAGEMENT_FILE
```

Reads the current gateway, active PF, connection state, and the independent management path in a confirmed scope. The node's mTLS ACL also permits reading this operation's receipt and this scope's confirmation watermark. The read-back preserves the original install receipt and local declarations. On an IPv4 TCP guest this has been measured for read-back after a native Web UI Apply, unrelated local modifications and managed object drift, permit expiry, and watermark corruption.

Evidence: [Native Web UI Apply acceptance](../../verification/opnsense-native-apply-webui-2026-11-26.json)

The observation entry point accepts `--sign-key FILE` to sign the current state, and the operator records it:

```sh
switchyard record-opnsense-readiness --config OPERATOR_CONFIG --observation FILE
```

Recording checks the original install receipt, the current release, and the input generation. A real guest has verified signed recording, exact retry, and rejection of an expired record.

Evidence: [Signed readiness acceptance](../../verification/opnsense-probe-budget-2026-11-26.json)

### Reporting to Work

```sh
switchyard node-opnsense-report --config RECEIVER_FILE --receipt FILE
```

Reports an installation. Replace `--receipt` with `--readiness` to report the current signed observation. Private receiver config fields:

- `address`
- `caPem`
- `clientCertFile`
- `clientKeyFile`
- `tlsServerName`: when a TLS verification name must be specified.

The Work mTLS listener binds the client certificate digest to the exact scope through `routedReceiptNodes`, and then performs independent signature and permit checks. If a successful ACK is lost, retry exactly with the original signature against another formal replica.

For a node registered with `node-enroll`, set `enrollmentDirectory` (its enrollment state directory, e.g. `/conf/switchyard-node`) instead of `clientCertFile` and `clientKeyFile`: the rotated certificate is picked up without a restart. A `routedReceiptNodes` scope also accepts that node's current enrolled certificate, so the digest does not need updating after rotation. Replaced static certificate files are reloaded too; a warning is logged when a static certificate has less than 48 hours left, or an enrolled one less than 12 hours (its rotation keeps failing). Upgrade order: the controller first (with `nodeEnrollment` enabled and the node's scope in `routedReceiptNodes`), then the node binary, then the node configuration; an older node binary rejects this field and does not start. When retiring or disabling a node, also remove its pinned digest from `routedReceiptNodes`.

Evidence: [OPNsense native Work mTLS reporting acceptance](../../verification/opnsense-work-report-2026-11-26.json) · [Real ACK loss and retry acceptance](../../verification/opnsense-work-ack-loss-2026-11-30.json)

## Resident service and continuous reconciliation

### Local recovery service and execution lease

Before writing, the node records the exact before and after state of this batch's objects and the confirmation deadline. The `switchyard_gateway` service can restore this batch's original gateway from the persistent record when the management interface is lost, while preserving independent native edits. A conflicting modification of the same managed object preserves the scene and records `conflict`.

Evidence: [Offline recovery and native concurrent modification acceptance](../../verification/opnsense-offline-recovery-2026-11-25.json)

### Resident follow node

```sh
switchyard node-opnsense-follow --config FILE
```

Starts the resident node on a device that is already running the local `switchyard_gateway` recovery service. Private config fields:

- `authority`
- `scope`
- `leases`
- `management`
- `signingKey`
- `receipt`: uses the same Work mTLS parameters.

The read-only node permissions cover its own `opnsense-current`, `opnsense-confirmed`, `opnsense-operations/` and `opnsense-receipts/`, plus the current release and dependency records required to retrieve artifacts for the scope. The node persists the signed original before reporting, so a restarted process can retry the same receipt; after the center confirms, it periodically re-checks native state and reports readiness.

The first retrieval also needs to read this scope's `opnsense-confirmed`. If the first permit expires before the node starts, the coordinator can renew an incremented fence for the same unconfirmed artifact. A node without a local journal executes only when the confirmation watermark does not exist and the actual native precondition matches exactly. An unknown watermark refuses issuance and retrieval.

Evidence: [Resident node and automatic issuance acceptance](../../verification/opnsense-automatic-follow-2026-11-26.json) · [OPNsense first permit renewal acceptance](../../verification/opnsense-initial-permit-renewal-2026-11-26.json)

## Successor updates

To install an adjacent OPNsense successor revision within the same authority epoch:

1. Collect the real current gateway as the new input.
2. Submit the new release.
3. The successor permit fills in the `expectedCurrentRevision` of the last confirmed version and an incremented `nodeFence`.
4. The node ACL must allow reading the signed receipts of the predecessor and the current operation, and the shared confirmation watermark.

The same guest has switched the IPv4 TCP egress through two formal releases, kept independent native rules, and read the new confirmed version from both replicas.

Evidence: [Formal successor install acceptance](../../verification/opnsense-successor-live-2026-11-26.json)

## Failure and recovery behaviour

### Reboot

A confirmed IPv4 TCP installation passed an OPNsense full reboot verification: native boot restores the persistent rules and the local recovery service, and the formal read-only entry point continues to verify the installation and the management path.

Evidence: [Full reboot acceptance](../../verification/opnsense-native-reboot-2026-11-26.json)

### Management path loss and concurrent modification

The local recovery service can restore this batch's original gateway from the persistent record when the management interface is lost, and preserves the conflict scene when a managed object is modified externally; see "Local recovery service and execution lease" above.

### Power loss (unsigned activation batches)

An unsigned ingress activation batch was accepted after a QEMU hard power-off and cold start on the same write layer: the native service restores the batch when management is lost, a manually modified managed object preserves the conflict, and independent ACLs and real packets behave as expected. After the preparation proof expires, both Work replicas show unknown and the confirmation watermark stays at zero.

Evidence: [Unsigned batch power-loss recovery acceptance](../../verification/opnsense-unsigned-power-recovery-2026-11-30.json)

### Upstream protection and explicit resume

An OPNsense upstream has been measured protecting dual-stack management traffic based on a real signed conflict from a Linux downstream, while keeping independent long-lived connections. After the Linux side is repaired, protection stays in place and must be explicitly resumed through the formal Work:

```sh
switchyard node-opnsense-change-guard --config FILE --management FILE --sign-key FILE --action resume
```

Evidence: [Two-platform protection and long-connection acceptance](../../verification/mixed-pf-upstream-guard-2026-11-30.json) · [Local signing executor verification](../../verification/opnsense-route-guard-executor-2026-11-30.json)

## Compatibility and acceptance evidence

Acceptance records for each feature are listed in the relevant sections above. The validation environment is OPNsense 26.1.11_10 amd64 / FreeBSD 14.3; other versions and storage topologies have not been validated.

## Limitations

- Persistent storage is limited to kernel-verified VirtIO write-through disks; write-back or unknown topologies are refused for persistent execution.
- Return-path compilation requires a complete bidirectional ingress proof and exact PF stage dependencies; exact host pairs are currently supported.
- Whole-machine and disk failures within the PF protection window are not yet accepted; see ICSM task `icsm-1349` (`spec/tasks.yaml`).
- Gateway reachability must be verified independently; `gatewayListed` in `node-opnsense-inspect` only indicates whether the list contains the gateway.
- The installation state is shown as unknown until a trusted native receipt is received.
