# Linux Node

English | [简体中文](../zh-CN/platform-linux.md)

This page covers Switchyard operations on a Linux node: preparing and first-installing the block policy, the resident routed node and its receipts, conflict and dependency protection, automatic coordination, read-only route and WireGuard diagnostics, and the direct-WireGuard release versions. For the staged rollout in a mixed topology see [mixed-routing.md](mixed-routing.md), for offline compilation see [intent-analysis.md](intent-analysis.md), and for OPNsense nodes see [platform-opnsense.md](platform-opnsense.md).

## Overview and prerequisites

On a Linux node the plan delivered to the node is produced by the compiler; the node commands verify the raw output against the actual nftables state, install it and read it back. Node commands read a private JSON configuration (written `NODE_CONFIG` below).

- Role binding runs under [switchyard-binding.service](../../deploy/systemd/switchyard-binding.service) (`node-binding-watch --config /etc/switchyard/binding.json`); the binding flow is in [inventory-and-binding.md](inventory-and-binding.md).
- The systemd unit of the resident staged routing agent is [switchyard-node.service](../../deploy/systemd/switchyard-node.service); it requires `/etc/switchyard/node.json` and `/etc/switchyard/node.seed`.

### Node preparation

A Linux node can run `switchyard node-prepare --config NODE_CONFIG --plan PLAN_JSON` to verify the raw compiler output and the actual nftables attachments. The private configuration contains `nftPath`, the expected `planHash` and `lease`; the lease fields match the [local isolated example](../../internal/integration/linux/test_block_isolated.sh). Preparation only checks the plan, the base ruleset and the kernel generation.

Evidence: [node preparation isolated verification](../../verification/linux-node-preparation-2026-11-25.json)

## Installing the block policy

### First installation

The first Linux block installation pins a short-lived permit through the protected `switchyard authorize-block --config OPERATOR_CONFIG --permit PERMIT_JSON`. The node runs `switchyard node-apply --config NODE_CONFIG --plan PLAN_JSON` to check the active authority, install and read back.

- The node configuration adds a read-only `authority`, `operationId` and an exclusive private `journalDir`.
- Currently only one first-block permit is supported per tenant, node and namespace.

Evidence: [authorization and crash recovery isolated verification](../../verification/linux-node-activation-2026-11-25.json)

### Plans published by the formal control plane

For a block plan published by the formal control plane, fill in the Work `releaseResourceId`, `releaseWorkId`, `targetRevision` and `artifactDigest` in the same permit. The node runs `switchyard node-apply --config NODE_CONFIG` to fetch the artifact from the authority and returns the read-back Work ID and target revision.

- The node certificate's intent read access must cover this permit, the operation index, the current pointer of the resource, the exact release key and the active-authority mirror.
- Once a new version is published, the old permit stops activating; the installed data plane stays in place until later coordination.
- After entering maintenance, `switchyard node-inspect --config NODE_CONFIG` can rebuild the local watermark from the exact checkpoint and the sealed release.

Evidence: [formal release to isolated kernel acceptance](../../verification/published-linux-block-2026-11-25.json)

### Externally stored large artifacts

Large artifacts stored externally require `releaseObjects` in the operator configuration of `authorize-block`. Authorization persists the single-node artifact and the global PlanHash proof together with the permit. The node certificate must also read the `initial-block-artifact` key of its scope, and during takeover must read the same permit and artifact keys on the recovery cluster. The node claims through etcd and needs no S3 credentials.

Evidence: [node claim of an externally stored release](../../verification/scoped-s3-block-2026-11-25.json)

### Recovery signing keys and watermark

`initialHead.recoverySigners` in the first issuance can pin an Ed25519 public key for each managed scope.

- Each record contains `tenantId`, `nodeId` and `namespaceId` under `scope`, plus the unpadded Base64URL-encoded `ed25519PublicKey`, ordered by the encoded scope key.
- After sealing, run `prepare-node-recovery` with a configuration containing `etcd`, `recoveryAuthority` and `recoveryId`. When rotating the round, add `previousRecoveryId`.
- The node runs `node-inspect --config NODE_CONFIG --recovery-id ID --sign-key SEED_FILE` to read back and sign; the key file is the node's exclusive 32-byte Ed25519 seed.
- The operator records the receipt with `record-node-recovery --config RECOVERY_CONFIG --proof PROOF_JSON`, then runs `confirm-node-recovery --config RECOVERY_CONFIG` to check the registered set.
- The node additionally needs read access to the independent authority's current round and its own challenge key.

Evidence: [signed watermark isolated acceptance](../../verification/node-recovery-signatures-2026-11-25.json)

### Node inspection after sealing

Once the sealed checkpoint is retained, the node runs `switchyard node-inspect --config NODE_CONFIG --plan PLAN_JSON` with the same configuration and plan. The node credentials must be able to read that epoch's independent checkpoint, the old intent mirror and this node's permit record. The command checks the checkpoint, the confirmed local journal and the current nftables rules, then prints the observation conclusion for the first block.

This record covers single-machine native verification only; central watermark signature verification and the recovery handshake are in [signed watermark isolated acceptance](../../verification/node-recovery-signatures-2026-11-25.json), [node takeover isolated verification](../../verification/recovery-node-takeover-2026-11-25.json) and [two-platform native takeover acceptance](../../verification/mixed-native-takeover-2026-12-01.json).

Evidence: [node native inspection record](../../verification/linux-node-inspection-2026-11-25.json)

## Resident routed node

### Route preflight and installation

The node is first authorized with `authorize-routed` and fetches its native program with `node-routed-plan`, as described in [deployment.md](deployment.md#routed-node-permits-and-linux-routed-installation). Then:

```sh
switchyard node-routed-prepare --config NODE_CONFIG   # check the two attached nftables lease chains and the actual dual-stack paths
switchyard node-routed-apply --config NODE_CONFIG     # install or update this node's routes
```

- The node config extends the fetch config with `nftPath`, `leases.prerouting`, `leases.forwarding` and `returnTable`.
- Installation also needs a persistent `journalDirectory` owned by the running user with mode `0700`.
- Each later version must be issued against the previous version's confirmed chain digest with an incremented fence. During a switch, addresses and ports on the same path that satisfy both the old and the new protection are kept.
- To restore an old policy, publish a new version.
- If a response is unknown, retry the same artifact; the node confirms from its persistent journal and kernel read-back.
- Artifacts must include next-hop protection; deployments with older artifacts must be previewed and published again.

Evidence: [Linux routed preflight](../../verification/linux-routed-preflight-2026-11-25.json) · [first dual-stack install](../../verification/linux-routed-install-2026-11-25.json) · [dual-stack version switch](../../verification/linux-routed-transition-2026-11-25.json) · [interval change acceptance](../../verification/linux-routed-interval-transition-2026-11-25.json)

### Signed receipts

The first issuance can register independent Ed25519 public keys by encoded tenant, node and namespace in `initialHead.routedSigners`; the fields are the same as in `recoverySigners`.

- A Linux node runs `switchyard node-routed-apply --config NODE_CONFIG --sign-key SEED_FILE` to install or re-verify the local result and print a signed receipt.
- The formal `serve` can configure `certificateSha256` and `scope` (`tenantId`, `nodeId`, `namespaceId`) under `routedReceiptNodes`, and records receipts through `RoutedReceiptService` on the Work mTLS gRPC.
- The operator can also use `switchyard record-routed-receipt --config OPERATOR_CONFIG --receipt RECEIPT_FILE`.
- After a lost response the call can be retried exactly.

Evidence: [isolated signing and recording acceptance](../../verification/routed-installation-receipts-2026-11-25.json) · [formal mTLS recording acceptance](../../verification/routed-receipt-service-2026-11-25.json)

### node-routed-watch

`switchyard node-routed-watch --config FILE` starts a resident Linux node.

- The configuration reuses the installer's `authority`, native `leases`, `journalDirectory`, `nftPath` and `returnTable`.
- `scope`, `egressLeases` and `signingKey` constrain the scope.
- `receipt` configures the formal Work gRPC `address`, `caPem`, `clientCertFile` and `clientKeyFile`.
- For a node registered with `node-enroll`, set `enrollmentDirectory` (its enrollment state directory, e.g. `/etc/switchyard-node`) instead of `clientCertFile` and `clientKeyFile`: the rotated certificate is picked up without a restart. A `routedReceiptNodes` scope also accepts that node's current enrolled certificate, so the digest does not need updating after rotation. Replaced static certificate files are reloaded too; a warning is logged when a static certificate has less than 48 hours left, or an enrolled one less than 12 hours (its rotation keeps failing). Upgrade order: the controller first (with `nodeEnrollment` enabled and the node's scope in `routedReceiptNodes`), then the node binary, then the node configuration; an older node binary rejects this field and does not start. When retiring or disabling a node, also remove its pinned digest from `routedReceiptNodes`.
- The node discovers permits with read-only access, installs automatically and persists the signed receipt first. After a permit expires, the recorded history can still be verified with the original signature.
- Once the formal receiver confirms, the node prints a `confirmed` event.

The repository's [switchyard-node.service](../../deploy/systemd/switchyard-node.service) runs the resident agent as `node-routed-follow-stages --config /etc/switchyard/node.json --sign-key /etc/switchyard/node.seed`; for the stage flow see [mixed-routing.md](mixed-routing.md).

### Router-originated traffic egress

Traffic the router originates itself (resolver upstreams abroad, NTP) uses a separate OUTPUT lease and shares the same selector groups as forwarded traffic:

- The private configuration adds `localLease` (`table`, `chain`, `hookChain`, `hookPriority`, `leaseId` and the namespace device/inode) and `localPolicy`: `probeMark` (a reserved probe mark that no business policy uses), `underlayPrefixes` (proxy-client server prefixes kept on native static routes) and `classes[]` with `id`, family, destination prefixes, protocols, destination ports, an optional `socketOwnerUid`, `sourcePorts` (one TCP or UDP protocol; a class may omit destinations when it has source ports) and the ordered `egresses` (a single entry is a fixed egress that marks directly, without a selector group) and optional `excludeDestinations` (prefixes the class never matches, compiled to `ip daddr != { ... }`). The OUTPUT hook chain must be `type route hook output`; a lone filter-typed hook holding only the jump is replaced atomically on install, anything else is refused.
- Candidates derive the group identity from the ordered egress tuple, exactly as the forwarded path does; a switch rewrites that group's single verdict-map element and moves both directions together.
- Classification uses only native conditions — destination address, transport ports and socket owner — never a hostname, place or interface display name.
- Render order is fixed: the reserved probe mark is excluded first, then the underlay prefixes, and only then the registered classes. Neither can be reclassified by business policy.
- The forwarded and local chains never overwrite each other: the local install writes only its own OUTPUT chain and the shared selector groups, and tests assert the forwarded chain is byte-identical before and after.
- The resident flow installs the local policy after a confirmed activation and reports `local-policy-failed` with a reason on failure. On an offline reboot, `node-routed-restore-offline` reinstalls the local rules and approved positions from the same signed activation after replaying the guard change.

OpenWrt uses the same element: `RenderOpenWrtPolicy` appends an `swy_<lease>_local` OUTPUT chain when a local policy is present, while the selector definitions stay in the forwarded fragment; `LocalPolicyMatchesRouting` rejects any local group that differs from a published routed group.

Evidence: `internal/integration/linux/test_local_policy_isolated.sh` (a local connection follows the switch to the next candidate, probes and underlay are unaffected, the forwarded chain is byte-identical) · `internal/integration/linux/test_openwrt_local_policy_isolated.sh` (fw4 fragment installs, exclusions come first, the atomic switch leaves the classifier unchanged).

### Boot-time recovery while the control plane is unreachable

A reboot removes the kernel nftables rules. With [switchyard-node-restore.service](../../deploy/systemd/switchyard-node-restore.service) deployed, each boot first runs `switchyard node-routed-restore-offline --config /etc/switchyard/node.json --sign-key /etc/switchyard/node.seed`:

- The unit wants and starts after `network-online.target`, is ordered after `nftables.service` when that unit exists, and is ordered before `switchyard-node.service` through `Wants=`/`After=`. It never `Requires` a control-plane service.
- The command probes the authority with a bounded number of timeouts (three attempts of five seconds by default). If the authority is reachable and the local signing key matches its registration, it prints `state=online` and exits; the resident flow still performs all reconciliation.
- If the authority stays unreachable, the command reads the last signed and confirmed ingress activation checkpoint from `journalDirectory`. It verifies the node's Ed25519 signature, the authority permit's projected artifact digest and PlanHash, the tenant/node/namespace, both native chain leases and the signed receipt. Only a confirmed activation with a receipt is restored; unconfirmed or compensating batches are refused.
- The restore reuses the existing installation path: the drop-only ingress protection derived from the same artifact is installed first, then the recorded DNS change is applied, and finally the classifier and forwarding guard are switched in one nftables transaction. Managed sources are dropped until the activation completes, so unclassified traffic is not released.
- If a guard change (`protect` or `resume`) was confirmed after that activation, the restore replays the latest locally signed one to the same state: `protect` reduces the classifier to the recorded drop-only form, while `resume` is already covered by the rewritten activation. A mismatch in the change record, its signed result, scope or fence refuses the restore and stays fail-closed.
- A signature, version, digest or node identity mismatch refuses the restore, installs an unconditional managed block in the leased forwarding chain, leaves the classifier empty and prints `state=refused` with a reportable error. A later restore clears only that exact fail-closed shape.
- After the control plane returns, `switchyard-node.service` discovers permits, verifies native state and reports through the normal stage flow. Events for the same activation carry an `offlineRestore` field with `workId`, `revision`, `planHash` and the restored chain digests.

The same command can be run manually after stopping `switchyard-node.service` to avoid contending for the journal lock; it does not replace the resident reconciliation. The base chains must already exist and be attached by the node's native configuration, otherwise both the restore and the managed block report an error.

Evidence: `internal/integration/linux/test_offline_restore_isolated.sh` (netns isolation: offline reboot restore, tampered artifact refusal, post-recovery reconciliation).

## Conflicts and Dependencies

### Local conflicts

The node continuously reads back the confirmed local program. When a stable difference appears in a managed chain or attachment, it prints `conflicted` and suspends execution for that scope.

1. Run `switchyard node-routed-observe --config FILE` with the same private configuration to verify the local machine immediately.
2. Stop the external writes and restore the native state.
3. Run `switchyard node-routed-resume --config FILE`; the node verifies the original rules, attachments and path, then lifts the local suspension.

Evidence: [local conflict and recovery acceptance](../../verification/linux-routed-local-conflict-2026-11-25.json)

### Reporting signed conflicts to the control plane

A resident node reports signed conflicts over the existing mTLS receipt connection. The control plane revokes the readiness proof of the affected node, refuses new upstream permits that depend on it, and shows the conflict reason and the last confirmed version in the installation record. After explicit recovery, the same target also needs a new fence and native confirmation before admission is restored.

Evidence: [signed conflict and cross-node admission acceptance](../../verification/routed-central-conflict-2026-11-25.json)

### dependencyConflictHold

Configure `dependencyConflictHold: true` on a Linux upstream that already has cross-node dependencies, and grant its read-only etcd identity read access to the exact `routed-conflict` keys of the plan's direct or transitive dependencies.

- Once the node confirms a downstream signed conflict for the current target, it blocks the managed sources in the existing protection chain and reports `dependency-held`.
- When the control plane is unreachable, the existing protection state is kept.
- After the downstream recovers, the same target resumes upstream forwarding through a new fence and native read-back.

Evidence: [activated-upstream compensation acceptance](../../verification/linux-routed-dependency-hold-2026-11-25.json)

### OPNsense dependency read grants for mixed plans

A Linux node in a mixed plan must also read `opnsense-ready/<epoch>`, `opnsense-conflict/<epoch>` and the `history/` prefix under that active conflict key in the authorized OPNsense dependency scope.

- The grant follows the dependency scope and authority epoch, and covers keys not yet written and future signed history.
- OPNsense reports with a signature when it observes stable drift of the same managed rules.
- Work keeps the confirmed revision and shows the active conflict; the conflict clears after the native readiness is updated.

Evidence: [OPNsense native conflict and mixed dependency acceptance](../../verification/mixed-opnsense-conflict-2026-11-26.json)

### Installing a new release under stable protection

A Linux node under stable protection can install a new release directly. The coordinator takes the most recently confirmed original version as the baseline and replaces the unconfirmed renewal of that target. The upstream keeps the managed sources blocked until the new downstream signature is confirmed and the local switch completes.

Evidence: [switch to a new version under protection acceptance](../../verification/linux-routed-held-upgrade-2026-11-25.json)

### Interruption after a recovery write and before confirmation

If an old recovery write has not yet been confirmed, the node first verifies that the current native rules are indeed the old version, then re-blocks the managed sources and switches to the new version.

Evidence: [interruption after recovery write and new-version switch acceptance](../../verification/linux-routed-restore-supersession-2026-11-25.json)

## Automatic coordination

The formal `serve` can list the automatically coordinated `tenantId` and `resourceId` under `routedCoordinator`. It recovers the targets from the published Work and issues permits according to the actual signed dependencies.

- Read-only access for automatic operations is granted on each node's own `routed-current` key and `routed-operations/` prefix, plus the required `routed-ready` dependency keys and the resource's current pointer according to the authorized topology.
- Node receipts are recorded by the formal receiver configured in `routedReceiptNodes`.

Evidence: [two-replica and serial two-node acceptance](../../verification/routed-automatic-coordination-2026-11-25.json) · [automatic follow-up versions and rollback acceptance](../../verification/routed-automatic-versions-2026-11-25.json)

### Upstream waits for the downstream receipt

An upstream ingress point of the same release can obtain a valid permit only after the downstream native receipt has been recorded.

- The upstream certificate gains read-only access, per plan, to the small digest key `routed-ready` of the corresponding dependency scope.
- Reassigning the downstream invalidates the existing upstream permit.
- After a new downstream confirmation arrives, the permit is reissued by incrementing the upstream fence.

Evidence: [two-node serial dual-stack acceptance](../../verification/routed-cross-node-dependencies-2026-11-25.json)

## Read-only diagnostics

### Route inspection

`switchyard node-route-inspect --config ROUTE_CONFIG` read-only verifies a Linux node's trusted namespace, the leased RPDB table selection and terminating rule, and the BIRD default next hop for the given packet.

- A packet may add `destinationLast`, making the check cover the closed interval from `destination` to that address.
- A more specific route inside the interval, a local destination, multiple next hops, or a change during the read makes the verification fail.
- For the configuration format see the [real dual-stack example](../../internal/integration/linux/test_bird_route_isolated.sh).

Evidence: [BIRD native verification](../../verification/linux-bird-route-2026-11-25.json) · [destination range acceptance](../../verification/linux-native-route-range-2026-11-25.json)

### WireGuard inspection

`switchyard node-wireguard-inspect --config FILE` read-only verifies the kernel WireGuard interface in the given namespace, the MTU, the digests of both public keys, the peer UDP endpoint observed on this side, and AllowedIPs.

- The private configuration provides `namespaceDevice`, `namespaceInode`, `interface`, `peerPublicKeySha256` and `destinations`.
- The given prefix must be fully covered by that peer and disjoint from the other peers.

Evidence: [real WireGuard two-ended observation](../../verification/linux-wireguard-observation-2026-11-25.json)

### WireGuard pinning in route inspection

`node-route-inspect` can use `wireGuard` to pin the peer public-key digest, `endpoint`, `mtu` and `routeProtocol`. In this mode it verifies the table selection and terminating rule, plus an exact gateway-less host route for each address family. The packet still provides source and destination addresses. The real isolated verification covers a bound static route, a wrong gateway and a withdrawn route.

Evidence: [WireGuard direct route selection and real forwarding](../../verification/linux-wireguard-direct-fib-2026-11-25.json)

## Shadow run

A shadow run computes the candidate and compares it with the live egress of every device without installing anything.

- `switchyard node-egress-shadow --config FILE` sets the process write gate to shadow first: nftables batch commits, RPDB lease install and retirement, fw4 reload and the UCI registration script are refused at the native write primitive, so a caller cannot write by forgetting to check the mode.
- Each class reads the device's mark from the node's own nftables ruleset for its `device`, `source` and `destination`, then reads the egress the kernel selects with one route lookup. The candidate egress never participates, so the observation cannot confirm itself.
- A native name must resolve to a published egress. An unresolvable name, two marks for one device, or a lookup that names no output device reports the class as an `unknown` divergence, never as a match.
- `report` and `table` write the machine-readable JSON and the operator table with private permissions; the table prints only the device, the destination class and the native egress name.
- The comparison itself is pure calculation: the same native read always produces the same report.
- A batch check (`nft --check`) does not pass through the commit path, so a shadow run can still validate a candidate without installing it.

Evidence: [shadow write gate and native egress observation](../../verification/linux-egress-shadow-2026-12-11.json)

## Host route release versions

### Route capability encodings v1–v6

`switchyard compile` selects the compiler from the `schemaVersion` of the capabilities snapshot and also accepts the Linux host route capabilities and inventory encodings (`switchyard.linux-host.release.v1` to v6):

- v1 supports exact host addresses.
- v2 adds TCP, UDP and a closed range of destination ports.
- v3 supports destination prefixes.
- v4 supports owned source prefixes.
- v5 selects the egress in order according to an explicit frozen state.
- v6 supports an existing downstream one-to-one SNAT in the frozen path, with exact reverse restoration.

The node checks the forward and return paths across the complete address range, and checks the native dedicated routing tables of skipped egresses. Every version emits guard and ingress classification artifacts and a PlanHash.

Evidence: [Fixed host route compilation acceptance](../../verification/linux-host-route-compile-2026-11-25.json) · [Transport-layer route isolation acceptance](../../verification/linux-routed-transport-2026-11-25.json) · [Destination range install acceptance](../../verification/linux-routed-destination-range-2026-11-25.json) · [Source prefix install acceptance](../../verification/linux-routed-source-range-2026-11-25.json) · [Ordered egress acceptance](../../verification/linux-routed-egress-choice-2026-11-25.json) · [Existing downstream SNAT acceptance](../../verification/linux-existing-snat-2026-11-25.json)

## Direct WireGuard release versions

### switchyard.linux-host.release.v7

`switchyard.linux-host.release.v7` brings the exact host route of an existing direct WireGuard, the two-ended path witness and local node protection into one PlanHash.

- A real signed guest exports the frozen input, and two formal `serve` replicas publish Work.
- The same online guest claims through the dual mTLS authority, activates with `node-routed-apply` and signs.
- After central confirmation both replicas report the confirmed revision.
- Acceptance covers actual dual-stack packets, a wrong next hop, prefix withdrawal and retry after a lost response.
- Cross-node failure joint testing is still to be completed.

Evidence: [WireGuard native compilation](../../verification/linux-wireguard-compiled-program-2026-11-25.json) · [formal release and delivery](../../verification/linux-wireguard-live-work-2026-11-25.json)

### switchyard.linux-host.release.v8

`switchyard.linux-host.release.v8` adds dual-stack source and destination closed intervals for direct WireGuard.

- The node snapshot must explicitly declare `wireGuardIntervals` and provide the two-ended AllowedIPs, the selected gateway-less prefix and the complete return path.
- The formal node compares the actual destination and next hop packet by packet, rejecting an inconsistent FIB or peer selection inside the interval.
- The capability has been verified on a Linux 6.18 signed guest through formal Work delivery and receipts.

Evidence: [v8 interval acceptance](../../verification/linux-wireguard-interval-work-2026-11-25.json)

### Backup egress

Direct WireGuard supports choosing a backup egress in declared order.

- The release binds the lease, peer and dedicated routing table of the preceding unavailable egress; the node switches only after confirming that table is empty.
- An unknown state refuses publication; when all are known to be unavailable, managed traffic is blocked.
- A signed Linux guest has been tested through four formal releases covering primary egress, independent backup, block and primary-egress recovery.

Evidence: [v8 backup egress acceptance](../../verification/linux-wireguard-standby-work-2026-11-25.json)

## Failure and recovery behaviour

- Loss of majority in the intent cluster or the independent recovery cluster: in the same isolated topology, when either loses its majority, new permits and operation replays are refused, while the installed block and other tenants' forwarding continue. After the majority returns, the original permit's operation key is reused to verify the result.
- Node interruption: a resident node persists the signed receipt first; after a lost response the call can be retried exactly, and after a permit expires the recorded history can be verified with the original signature.
- Local or downstream conflict: execution of that scope is suspended and reported; external modifications remain a conflict, and recovery needs an explicit command, a new fence and native confirmation (see "Conflicts and Dependencies").
- Control plane unreachable: the existing protection state is kept; on reboot `switchyard-node-restore.service` restores rules from the last locally signed confirmed artifact (see "Boot-time recovery while the control plane is unreachable").
- Interruption after a recovery write and before confirmation: first verify that the native rules are indeed the old version, then re-block the managed sources and switch to the new version.
- For takeover and watermark recovery see [recovery.md](recovery.md).

Evidence: [dual-cluster and dual-stack joint test](../../verification/linux-native-quorum-2026-11-25.json)
