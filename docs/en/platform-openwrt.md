# OpenWrt Node

English | [简体中文](../zh-CN/platform-openwrt.md)

This guide is for operators. It covers the native install entry points for OpenWrt nodes: read-only diagnostics, fw4 forward lease registration, dual-stack source block, preflight and installation of the routed program, signed receipt reporting, continuous reconciliation, and failure recovery behaviour. For control-plane install and authorization see [deployment.md](deployment.md); for native inventory and role binding see [inventory-and-binding.md](inventory-and-binding.md); for mixed routing orchestration see [mixed-routing.md](mixed-routing.md); for Linux nodes see [platform-linux.md](platform-linux.md).

## Supported versions and prerequisites

- Validated platform: OpenWrt 25.12.6 x86/64. Compilation and formal release of the dual-stack source block support only the full-block plan for a specified ingress point on this version.
- The node must already have a dedicated UCI hook. For devices that declare offload or have an active flowtable, `node-openwrt-inspect` returns `unsupported-capability`.
- OpenWrt uses its own native install entry point. New compilations that carry the legacy OpenWrt capability encoding return `unsupported-capability`; historical artifacts can still be reviewed with `explain-plan`. The Linux write entry point inside a real OpenWrt 25.12.6 guest is rejected as well, and the native rpcd timeout experiment also observed that independent edits in the same package were revoked together. Evidence: [OpenWrt native capability and rollback boundary](../../verification/openwrt-native-boundary-2026-11-25.json)
- Signed installation requires an Ed25519 seed registered for the scope by the independent authority (`--sign-key`).

## Installing the native components

Install the binary to `/usr/sbin/switchyard`, install the [procd service](../../internal/platform/openwrt/native/switchyard_fw4) to `/etc/init.d/switchyard_fw4` with mode `0755`, then run `enable` and `start`:

```sh
/etc/init.d/switchyard_fw4 enable
/etc/init.d/switchyard_fw4 start
```

## Read-only diagnostics

### Native observation

Running `switchyard node-openwrt-inspect` on OpenWrt 25.12.6 x86/64 independently reads the committed UCI declarations, netifd interface state, the rendered fw4 output, and a digest of the active nftables table. It fails when shared UCI has pending uncommitted changes or when two samples disagree. The declaration and active digests can be used to detect changes across a native reload.

Evidence: [OpenWrt native observation acceptance](../../verification/openwrt-native-observation-2026-11-25.json)

### Forward lease check

```sh
switchyard node-openwrt-inspect --fw4-lease FILE
```

Checks a registered forward lease. Private JSON fields:

- `leaseId`
- `networkInterface`

The node checks the netifd interface, the named UCI include, the protected fragment, and the first jump in the active forward chain, and reports a declaration digest and an active chain digest separately. Devices that declare offload or have an active flowtable return `unsupported-capability`.

Evidence: [OpenWrt fw4 lease acceptance](../../verification/openwrt-native-fw4-lease-2026-11-25.json)

### Routed lease and return-path check

```sh
switchyard node-openwrt-inspect --routed-lease FILE
```

Read-only check of the existing dedicated OpenWrt routing table and next hop. Private config fields:

- `forward`: the forward lease.
- `egressNetwork`.
- `native`: root network namespace, ingress/egress, mark/mask, table, the two rule priorities, and the probe flow.
- For each address family in use, the committed UCI named sections `lookup`, `terminal` and `route` under `ipv4` or `ipv6`.

Output is refused when staged edits, the kernel, or the declarations disagree. The emitted `routingSha256` lets you compare the same routing proof before and after a candidate is loaded.

When `reply.ipv4` or `reply.ipv6` is provided, register the ingress direct-connect prefix for each probe address family. The command checks the source and destination of the probe flow, performs an unmarked return-path FIB lookup from the original egress, and requires the main table to select the original ingress with an exact prefix match. A successful `replySha256` is also folded into `pathSha256` so that candidate preflight can re-verify it. This evidence covers the return-path selection of the current router.

Evidence: [Routed lease native check](../../verification/openwrt-routed-lease-2026-12-01.json) · [Native return-path check](../../verification/openwrt-routed-reply-2026-12-01.json) · [Native platform specification](../../spec/modules/linux/design.yaml)

### Loaded program check

```sh
switchyard node-openwrt-inspect --routed-program FILE
```

`FILE` takes the `program` object from the preflight result. The command checks the loaded fw4 declaration, the two hooks, and the rule order and concrete expressions of the active chain. The emitted active-chain digest ignores counters and kernel handles, so it can be compared after a native reload. An isolated image has verified next-hop selection, native ACLs, and route-miss blocking with real dual-stack traffic. Use `--routed-lease` to query the current FIB.

Evidence: [Native active chain and packet test](../../verification/openwrt-routed-packets-2026-12-01.json) · [Native platform specification](../../spec/modules/linux/design.yaml)

## Lease/rule registration and authorization

### Registering a new lease

A new lease uses `node-openwrt-lease-prepare --request FILE` to produce two preflighted neutral includes; the private request supplies `scope` and `lease`.

1. Run `--request FILE` and save the generated proposal.
2. Use `--check-prepared FILE` to re-verify the baseline before the native UCI commit.
3. The operator places the fragments as proposed, commits UCI, and reloads the firewall.
4. Use `--registered FILE` to verify the activated hooks, native rules and their order, and to export the compile capability.

```sh
switchyard node-openwrt-lease-prepare --request FILE
switchyard node-openwrt-lease-prepare --check-prepared FILE
switchyard node-openwrt-lease-prepare --registered FILE
```

Evidence: [OpenWrt native lease registration acceptance](../../verification/openwrt-fw4-lease-registration-2026-11-26.json)

### Block release and capability records

The OpenWrt dual-stack source block supports compilation and formal release with `switchyard.openwrt-block.release.v1`. The `nodes` records of `switchyard.openwrt-fw4-capabilities.v1` provide:

- `nodeId`
- `namespaceId`
- `ownerTenant`
- `systemVersion`
- `target`
- `lease`
- `expected`

Only the full-block plan for a specified ingress point on OpenWrt 25.12.6 x86/64 is supported. `explain-plan` can look up, by PlanHash, the native chain and rule index of the specified ingress access role.

To reserve a classifier hook, set `neutralClassifier: true` in the block capability, and register `swy_<lease>_pre` only after the block release and signed confirmation are complete. The block release contains an empty classifier chain, and the registered hook keeps the same declaration digest. Routed preview and commit check the previous signed confirmation of the same lease and the same policy resource, and the commit transaction also compares the receipt history.

Evidence: [OpenWrt compilation and formal retrieval acceptance](../../verification/openwrt-fw4-block-release-2026-11-26.json) · [Signed baseline integration test](../../verification/openwrt-routed-predecessor-2026-12-01.json) · [Native platform specification](../../spec/modules/linux/design.yaml)

### Routed release

OpenWrt routed releases use `switchyard.openwrt-routed-capabilities.v1`. Register the following, then generate the Work through preview and commit of the same policy resource:

- The preflight result of a single root lease.
- Tenant and node scope.
- The verified egress identifier.
- The digest of the previous block receipt.

Currently supported: default block, one egress, and at most one exact host pair per address family. The central Work keeps the previous signed confirmation, and the current target waits for the routed receipt.

Evidence: [Dual control-plane release integration test](../../verification/openwrt-routed-release-2026-12-01.json) · [Native platform specification](../../spec/modules/linux/design.yaml)

### Authorization and retrieval

Block plans: run `authorize-block` for a released OpenWrt block plan, providing the release fields plus `platform: "openwrt-fw4"` and `inputGeneration` in the permit. The node retrieves the scoped plan with `switchyard node-openwrt-plan --config FILE`, or runs native preflight directly after retrieval with `switchyard node-openwrt-prepare --config FILE`. The config provides:

- `authority`
- `scope`
- `lease`
- `operationId`

The node certificate can read this scope's `initial-block`, `initial-block-artifact`, the operation index, the resource's current pointer, the input generation, and the authority mirror.

Routed plans: once the routed Work is released, the operator can use `authorize-block` to issue a scoped permit with `platform: openwrt-fw4-routed`. The node reads it with the command below; the private config must contain the matching `operationId`, `targetRevision` and lease. The command returns the permit, the plan this node needs, and the signed predecessor receipt.

```sh
switchyard node-openwrt-plan --routed --config FILE
```

Evidence: [OpenWrt compilation and formal retrieval acceptance](../../verification/openwrt-fw4-block-release-2026-11-26.json) · [Node permit integration test](../../verification/openwrt-routed-assignment-2026-12-01.json) · [Native platform specification](../../spec/modules/linux/design.yaml)

## Preflight

### Dual-stack source block preflight

```sh
switchyard node-openwrt-prepare --plan FILE
```

Preflights the dual-stack source block on a lease. Plan fields:

- `schemaVersion`: the value `switchyard.openwrt-fw4-forward-block.v1`.
- `lease`: the same lease.
- `expected`: the frozen `l3Device`, `networkSha256`, `firewallSha256`, `definitionsSha256`, `forwardJumpSha256` and `activeChainSha256`.
- `sourcePrefixes`: non-overlapping source prefixes in ascending address order.

The command generates the fw4 candidate in memory and invokes the nftables check. It returns the candidate and the precondition digests, leaving declarations and active rules untouched.

Evidence: [OpenWrt dual-stack native preflight acceptance](../../verification/openwrt-fw4-block-prepare-2026-11-26.json)

### Routed candidate preflight

```sh
switchyard node-openwrt-prepare --routed-plan FILE
```

Generates and preflights the same fw4 candidate for the registered prerouting and forward hooks. Input fields:

- The original `lease`.
- The `pathSha256` returned by observation.
- `sources` covering every probe source.

The candidate only marks matching sources and destinations; after checking the egress and next hop it hands traffic back to the native firewall, and it drops forwarded traffic from the other managed sources. The command returns a candidate digest and writes no rules while it runs.

Evidence: [Native preflight integration test](../../verification/openwrt-routed-preflight-2026-12-01.json) · [Native platform specification](../../spec/modules/linux/design.yaml)

## Installation and signed receipts

### First write (block)

```sh
switchyard node-openwrt-apply --config FILE --management MANAGEMENT_FILE
```

Performs the formal first write. The management file provides an independent netifd `networkInterface`, plus `source`, `endpoint`, `tlsName`, `caPem` and `peerKeySha256`. The node first saves the pre-change declaration state of this batch, then updates the leased fragment and invokes native fw4. The install result is printed only after management connectivity and the actual active chain both pass.

Evidence: [Real OpenWrt native install and recovery acceptance](../../verification/openwrt-fw4-native-apply-2026-11-26.json)

### Routed candidate installation

```sh
switchyard node-openwrt-apply --config FILE --management FILE --routed-lease FILE
```

Installs the candidate using the node config above, the independent management link, and the same private routed lease. The node first verifies the signed predecessor and writes the local journal, then replaces its own fw4 declaration. On success it re-checks the two hooks, the active rules, the forward and return paths, and the management connection; an exact retry returns the original result. On failure it restores the signed block or reports a conflict.

Evidence: [Native install and compensation integration test](../../verification/openwrt-routed-activation-2026-12-01.json) · [Two-replica signed receipt integration test](../../verification/openwrt-routed-receipt-2026-12-01.json) · [Native platform specification](../../spec/modules/linux/design.yaml)

### Signed receipts and reporting

Append `--sign-key FILE` to the install command to produce a signed receipt from the verified native installation. The key file is the Ed25519 seed registered for the scope by the independent authority. Persist the command output, then report it to Work:

```sh
switchyard node-openwrt-report --config RECEIVER_FILE --receipt SIGNED_FILE
```

For a routed installation receipt use:

```sh
switchyard node-openwrt-report --routed --config FILE --receipt FILE
```

Receiver config fields:

- `address`
- `caPem`
- `clientCertFile`
- `clientKeyFile`
- `tlsServerName` (optional)

Work binds the client certificate scope through `routedReceiptNodes`. Work shows confirmation after the exact signature is recorded, and two replicas can confirm a retry of the same receipt. Once a routed receipt is confirmed, the revision and digest corresponding to the signature can be read.

For a node registered with `node-enroll`, set `enrollmentDirectory` (its enrollment state directory, e.g. `/etc/switchyard-node`) instead of `clientCertFile` and `clientKeyFile`: the rotated certificate is picked up without a restart. A `routedReceiptNodes` scope also accepts that node's current enrolled certificate, so the digest does not need updating after rotation. Replaced static certificate files are reloaded too; a warning is logged when a static certificate has less than 48 hours left, or an enrolled one less than 12 hours (its rotation keeps failing). Upgrade order: the controller first (with `nodeEnrollment` enabled and the node's scope in `routedReceiptNodes`), then the node binary, then the node configuration; an older node binary rejects this field and does not start. When retiring or disabling a node, also remove its pinned digest from `routedReceiptNodes`.

Evidence: [OpenWrt signed Work receipt acceptance](../../verification/openwrt-fw4-work-receipt-2026-11-26.json)

## Resident service and continuous reconciliation

The procd service continuously checks the bridge binding, managed declarations, and active rules of the confirmed policy. It reports unknown when the actual bridge is removed, reports a conflict when the binding is changed or the managed declaration is modified externally, and checks again once the original configuration is restored.

Evidence: [OpenWrt device rebuild and native state acceptance](../../verification/openwrt-native-fw4-health-2026-11-26.json)

## Successor updates

To update the same OpenWrt lease:

1. Keep the most recent signed receipt confirmed by Work, and run `node-openwrt-inspect --fw4-lease FILE` to collect the current native precondition state.
2. Register a higher input generation, and add `previousReceiptSha256` to that capability node: the SHA-256 of the original signed receipt as a single line of JSON with the trailing newline removed.
3. The update provides the complete new managed sources. To delete this lease's block rule, provide `remove: true` and remove this scope's managed sources from the inventory. After deletion the neutral chain and the existing UCI hook remain, and traffic returns to native rule evaluation.
4. Preview and commit the target against the current revision of the original resource.
5. The successor `authorize-block` permit adds `previousRevision`, pinning the most recently confirmed revision, and specifies the new `targetRevision` and Work.
6. Add the same `targetRevision` to the node's private config. It reads the original scoped operation index, current pointer, input fence and mirror, and the two install keys are replaced by `initial-block-successor/<revision>` and `initial-block-successor/<revision>-artifact`.
7. The node goes through the same preflight, apply, sign and report entry points.

After a failure, verify the rollback against the local journal and native state; Work keeps the last confirmation. If the same object is modified externally, the node preserves the conflict scene and stops writing, and the operator checks the local journal and the rules. The old permit becomes invalid as the target or input advances, while historical receipts can still be replayed.

Evidence: [Same-lease update, deletion and failure recovery acceptance](../../verification/openwrt-fw4-successor-2026-12-01.json)

## Failure and recovery behaviour

- Failure during installation: the node first saves the pre-change declaration state of the batch, and procd uses the local persistent record to restore fragments that still belong to that batch. If a routed install fails, the signed block is restored or a conflict is reported.
- Full reboot: after a full reboot of a real OpenWrt guest, native boot loads the confirmed declarations and the procd service. After the netifd interface is actually taken down and up and fw4 is reloaded, the dual-stack block declarations and hooks can still be verified. An unconfirmed batch restores that batch's original fragments in the new boot generation and keeps independent UCI edits. Evidence: [OpenWrt reboot and interface cycle acceptance](../../verification/openwrt-fw4-native-reboot-2026-11-26.json)
- Reboot while a candidate is loaded but not yet confirmed: procd restored the declarations and active rules of the signed predecessor, and the restored dual-stack packets and both Work replicas matched the predecessor. Evidence: [Unconfirmed routed reboot integration test](../../verification/openwrt-routed-reboot-2026-12-01.json)
- Management TCP loss, egress port down and netifd recovery: native integration tests cover block recovery when management TCP is lost after installation, egress port down, and netifd recovery. Existing dual-stack connections keep sending and receiving across an ordinary fw4 reload. After the dedicated table and terminal rules are removed, next-hop protection blocks managed connections while independent connections continue over the available main table. Evidence: [Connectivity loss, link and existing connection integration test](../../verification/openwrt-routed-lifecycle-2026-12-01.json)
- External modification: when the same object is modified externally, the node preserves the conflict scene and stops writing.

## Compatibility and acceptance evidence

### Real packets

Two independent Linux endpoints connect over real TCP through a signed OpenWrt router. After the formal install, the dual-stack managed sources are dropped, while independent sources can still reach the permitted service and continue to be denied by native rules from reaching another real service. Guest counters confirm that packets hit the managed chain.

Evidence: [OpenWrt real dual-stack packet acceptance](../../verification/openwrt-fw4-native-packets-2026-11-26.json)

### UCI and existing connections

On a real router, an independent rule is committed through UCI, the native firewall service is reloaded, and the result is checked through ubus and the active rules. The node re-reads the same install record; an independent dual-stack TCP connection established before the change keeps communicating, and the managed connection is blocked on the same socket.

Evidence: [OpenWrt UCI apply and existing connection acceptance](../../verification/openwrt-uci-native-apply-2026-11-26.json)

### LuCI coexistence

An additional compatibility check logs in to LuCI with a real Chromium, modifies an independent rule under Traffic Rules, completes Save & Apply and confirmation, and checks the same read-back and existing-connection behaviour.

Evidence: [OpenWrt LuCI coexistence and existing connection verification](../../verification/openwrt-luci-native-apply-2026-11-26.json)

## Limitations

- Validated only on OpenWrt 25.12.6 x86/64; block plans support only the full block for a specified ingress point.
- Routed releases currently support only default block, one egress, and at most one exact host pair per address family.
- Devices that declare offload or have an active flowtable are not supported (`unsupported-capability` is returned).
- The return-path check evidence covers only the return-path selection of the current router.
- The Linux write entry point rejects OpenWrt targets; OpenWrt must use the native entry points in this guide.
