# Maintenance and Independent Recovery

English | [简体中文](../zh-CN/recovery.md)

This document describes how to hand the control plane to a new successor authority when the intent store and identity store must move to a new cluster, or when the original cluster is lost. The procedure is strictly ordered: enter maintenance, seal the checkpoint, audit the restore, reserve the successor epoch, recover grants, take over nodes, and activate. Each step has its own acceptance record; links are repository-relative paths.

## Overview

Periodic snapshots, off-site copies, backup metrics and restoring from a snapshot are covered in [etcd snapshots and off-site backup](backup.md). The maintenance and restore audit below handle authority migration; routine snapshots do not replace them.

### What recovery achieves

After recovery, the new successor epoch (`nextEpoch`) holds write authority in the independent authority, and the production `serve` runs with the new epoch, the restored storage and restricted runtime credentials. Rules already installed on nodes stay in place, and the persistent node fence rejects the previous epoch. Except for the final `activate-recovered-authority`, the control plane stays in maintenance throughout.

### Roles and configurations involved

| Config | Used for | Key fields |
| --- | --- | --- |
| Operator config `OPERATOR_CONFIG` | Entering maintenance, `checkpoint-authority`, `prepare-node-takeover` | The existing operator config |
| Identity recovery config `IDENTITY_RECOVERY_CONFIG` | Identity store checkpoint and restore audit | `recoveryAuthority`, `intentRoot`, `principalBinding`, `productPostgresDSN`, `kratosPostgresDSN`, `kratosSchema`, `productPostgresClusterId`, `kratosPostgresClusterId` |
| Restore config `RESTORE_CONFIG` | Restore audit and reading sealed artifacts | `etcd` mTLS connection to the target cluster, `restoredClusterId`, the original intent namespace, `recoveryAuthority` of the retired epoch |
| Recovery reservation config `RECOVERY_RESERVATION_CONFIG` | Every step from reserving the successor epoch to activation | The identity recovery config plus `restoredIntent`, `restoredIntentClusterId`, `restoredIntentServerKeySha256`, `recoveryId`, `nextEpoch`; activation adds `restoredIntentOperator` and `restoredKratos` |
| Recovery round config `RECOVERY_CONFIG` | Node and route recovery rounds (`prepare/record/confirm-node-recovery`, `prepare/record/confirm-route-recovery`) | `etcd`, `recoveryAuthority`, `recoveryId`; add `previousRecoveryId` when replacing a round |
| Node config `NODE_CONFIG` | Native node inspection and takeover | The existing node config plus `recoveryId` or `nextEpoch`, `restoredIntent`, etc. |

Credential principle: each step is granted only the read/write permissions it needs; the phases below list them one by one.

### What stays in maintenance

Maintenance closes new sessions, account changes and grant changes. The maintenance config gains an optional `identity` section, where `postgresDSN` and `principalBinding` identify the identity store used to drain already-permitted operations. Production browser requests and account operations share an admission lock on that identity store. The private config of `disable-account` must also contain `etcd` and `recoveryAuthority` to verify the active epoch.

The candidate successor stays in maintenance through reservation, grant recovery and node takeover; successor write authority is enabled only by `activate-recovered-authority`, after the recovery handshake.

Evidence: [Identity maintenance isolation acceptance](../../verification/identity-maintenance-2026-11-25.json)

### General retry rule

When the result of a command is unknown, retry with the same command and the same config. An exact retry performs the same checks and returns the original result. Where a phase states otherwise, the phase rule applies.

## Runbook

The eight phases below must be executed in order.

### 1. Enter maintenance

Purpose: freeze new sessions, account changes and grant changes so that the sealed epoch is quiescent.

Prerequisite: an operator config exists; to drain already-permitted operations in the identity store, add `identity` (`postgresDSN`, `principalBinding`) to the maintenance config.

Action: enter maintenance with operator credentials that have separated privileges, which closes the old epoch, then continue with step 2. This operator config contains the intent cluster connection `etcd`, the independent recovery authority `recoveryAuthority` and the optional `identity`. Issuing a new epoch still requires recovery reconciliation and node verification.

```sh
switchyard maintenance --config OPERATOR_CONFIG
```

Retry rule: account operations such as `disable-account` use a private config that contains `etcd` and `recoveryAuthority` to verify the active epoch.

Evidence: [Identity maintenance isolation acceptance](../../verification/identity-maintenance-2026-11-25.json) · [Old snapshot lockout test](../../verification/serve-restore-2026-11-25.json)

### 2. Seal the checkpoint

Purpose: store the intent content digest of the sealed epoch and the identity store digest in the independent authority.

Prerequisite: maintenance has been entered and the maintenance seal is complete.

1. (Must be configured at first issuance, before entering maintenance.) For a planned identity recovery, pin `principalBinding` and the `clusterId`, `database` and `schema` of each of `product` and `kratos` in `initialHead.identityOrigin` of the first issuing config. The cluster ID is the decimal string of `system_identifier` from PostgreSQL `pg_control_system()`.
2. With the same operator config, write the intent content digest of the sealed epoch to the independent authority:

   ```sh
   switchyard checkpoint-authority --config OPERATOR_CONFIG
   ```

3. Store the paired identity digest:

   ```sh
   switchyard checkpoint-identity --config IDENTITY_RECOVERY_CONFIG
   ```

   `IDENTITY_RECOVERY_CONFIG` contains `recoveryAuthority`, `intentRoot`, `principalBinding`, `productPostgresDSN`, `kratosPostgresDSN`, `kratosSchema`, `productPostgresClusterId` and `kratosPostgresClusterId`.

Retry rule: when the result is unknown, retry with the same config.

Evidence: [Paired identity restore acceptance](../../verification/identity-restore-pair-2026-11-25.json)

### 3. Restore audit

Purpose: confirm that what was restored to the new cluster matches what was sealed; the system stays in maintenance after a successful audit.

Prerequisite: step 2 is complete and the data has been restored to the target PostgreSQL and etcd clusters.

1. Identity store audit. After restoring to a different PostgreSQL cluster, set the target DSN and target cluster ID in `IDENTITY_RECOVERY_CONFIG`; remote databases use hostname-verified TLS:

   ```sh
   switchyard audit-identity-restore --config IDENTITY_RECOVERY_CONFIG
   ```

2. Intent store audit, which checks the restore result of the sealed snapshot. The restore config uses the `etcd` mTLS connection of the target cluster and `restoredClusterId`, and keeps the original intent namespace and the `recoveryAuthority` of the retired epoch:

   ```sh
   switchyard audit-restore --config RESTORE_CONFIG
   ```

3. While in maintenance, read the exact sealed artifact:

   ```sh
   switchyard read-restored-release --config RESTORE_CONFIG --tenant TENANT --resource RESOURCE --work WORK
   ```

   The command verifies the independent checkpoint and the complete restored namespace and returns `GetCommitWorkArtifactResponse` JSON; the configured credential needs read access to the full sealed scope. It refuses to output if the artifact, inventory or authority does not match. Both mixed v1 and v2 can be handed to `explain-plan` and `project-route-plan` for verification; a v1 projection returns the node artifact of the corresponding platform, a v2 projection returns the staged node artifacts. This read does not enable successor write authority.

External artifacts: history that contains external artifacts requires `releaseObjects` of the same artifact store in the seal, restore audit and successor recovery configs; the operator credential needs read access only. Maintenance continues if the inventory or the original bytes cannot be verified. Once the exact objects are restored, issuing can continue, and nodes still take over from the scoped etcd records.

Retry rule: audit commands can be run repeatedly; the system is still in maintenance after a successful audit.

Evidence: [Restore verification isolation test](../../verification/restore-checkpoint-2026-11-25.json) · [Mixed artifact restore acceptance](../../verification/mixed-release-restore-2026-11-30.json) · [Cross-store restore acceptance](../../verification/s3-checkpoint-recovery-2026-11-25.json) · [Paired identity restore acceptance](../../verification/identity-restore-pair-2026-11-25.json)

### 4. Reserve the successor epoch

Purpose: register a successor candidate in the independent authority and fix its `recoveryId` and `nextEpoch`.

Prerequisite: the identity store is restored and the signed receipts of the current node round have been collected (see "Node signature watermark" below).

#### Node signature watermark

`initialHead.recoverySigners` of the first issuance can pin an Ed25519 public key for each managed scope. Each record contains `tenantId`, `nodeId` and `namespaceId` under `scope`, plus `ed25519PublicKey` in unpadded Base64URL, ordered by the encoded scope key. After sealing:

1. Run `prepare-node-recovery` with a config that contains `etcd`, `recoveryAuthority` and `recoveryId`; when replacing a round, add `previousRecoveryId`.
2. The node reads back and signs. The key file is a 32-byte Ed25519 seed owned exclusively by the node:

   ```sh
   switchyard node-inspect --config NODE_CONFIG --recovery-id ID --sign-key SEED_FILE
   ```

3. The operator records the receipts and then verifies the registered set:

   ```sh
   switchyard record-node-recovery --config RECOVERY_CONFIG --proof PROOF_JSON
   switchyard confirm-node-recovery --config RECOVERY_CONFIG
   ```

The node additionally needs read access to the current round and its own challenge key in the independent authority. Single-host native inspection (`node-inspect --plan`) and the quorum-loss test belong to the Linux node documentation; see [platform-linux.md](platform-linux.md#node-inspection-after-sealing).

Evidence: [Signature watermark isolation acceptance](../../verification/node-recovery-signatures-2026-11-25.json) · [Node native inspection record](../../verification/linux-node-inspection-2026-11-25.json) · [Dual-cluster and dual-stack joint test](../../verification/linux-native-quorum-2026-11-25.json)

#### Reservation command

After the identity store is restored and the signed receipts of the current node round are collected:

```sh
switchyard reserve-recovered-authority --config RECOVERY_RESERVATION_CONFIG
```

Add the following to the identity recovery config:

- `restoredIntent`: the mTLS connection to the new cluster and the original namespace;
- `restoredIntentClusterId`;
- `restoredIntentServerKeySha256`: an array of server public key digests;
- `recoveryId`;
- `nextEpoch`.

A given predecessor epoch has only one candidate, and an exact retry performs the same checks. The candidate stays in maintenance; successor write authority is activated only after the recovery handshake.

Evidence: [Successor epoch isolation test](../../verification/recovery-reservation-2026-11-25.json)

### 5. Route recovery proof (mixed v2 only)

Purpose: under mixed v2 routing, verify all exactly sealed route nodes, the original activation and the release history, and store a source signature per node.

Prerequisite: step 4 is complete; source nodes can use their staged node configs (the old intent cluster may be offline).

1. The operator prepares, records and confirms. The config contains `etcd`, `recoveryAuthority` and `recoveryId`; a replacement preparation uses `previousRecoveryId`, and recording uses `--proof FILE`:

   ```sh
   switchyard prepare-route-recovery --config RECOVERY_CONFIG
   switchyard record-route-recovery --config RECOVERY_CONFIG --proof FILE
   switchyard confirm-route-recovery --config RECOVERY_CONFIG
   ```

2. Source nodes run the following (PF additionally requires `--management FILE`):

   ```sh
   switchyard node-routed-inspect-recovery --config FILE --sign-key FILE --projection FILE
   switchyard node-opnsense-inspect-recovery --config FILE --sign-key FILE --projection FILE --management FILE
   ```

   The existing staged node config gains `recoveryId`. Read-only access to the independent authority covers the original head/epoch/checkpoint, the current route recovery round pointer and the node's own challenge. The projection must be the exact scoped artifact of the original Work.

The tools store signatures per node and reject missing, forged or stale-round proofs. The source summary is wired into the successor candidate and checks everything against the declared first block and route set; maintenance continues if any node is missing. The node verifies its real native state under the execution lock and persists the source signature; a retry returns the same original. This command still does not advance the takeover fence or enable the successor.

Evidence: [Control-plane source proof joint test scope](../../verification/route-recovery-round-2026-12-01.json) · [Dual-platform source proof joint test after stopping the old intent store](../../verification/mixed-native-recovery-source-2026-12-01.json)

### 6. Recover grants

Purpose: advance the tenant grant epoch to the successor ledger in both restored stores.

Prerequisite: the successor epoch is reserved. All three commands use the same `RECOVERY_RESERVATION_CONFIG`, and the production control plane remains in maintenance.

1. Verify the tenant grants in both restored stores and save an incrementing epoch ledger in the independent authority. The ledger is bound to the same successor and rejects incomplete or contradictory grants:

   ```sh
   switchyard prepare-recovered-grants --config RECOVERY_RESERVATION_CONFIG
   ```

2. Atomically advance the grant epoch in the restored PostgreSQL. This stage is run by an operator account with write access to the target identity store; the intent cluster and the production service remain in maintenance. After a timeout or lost output, retry with the same config:

   ```sh
   switchyard stage-recovered-grant-ledger --config RECOVERY_RESERVATION_CONFIG
   ```

3. After PostgreSQL has advanced, advance the intent grant fences. The operator credential must be able to update the tenant grant fences in the restored intent store and to record the verification result in the independent authority. The command can resume a recovery in which some tenants are already fully advanced, and both write gates stay sealed:

   ```sh
   switchyard stage-recovered-grant-fences --config RECOVERY_RESERVATION_CONFIG
   ```

Evidence: [Recovered grant ledger isolation test](../../verification/recovery-grants-2026-11-25.json) · [PostgreSQL grant recovery isolation test](../../verification/recovery-grant-ledger-2026-11-25.json) · [Intent grant fence isolation test](../../verification/recovery-intent-grants-2026-11-25.json)

### 7. Node takeover

Purpose: have every node keep its installed rules while persistently advancing its fence, so that the previous epoch is rejected by the local execution entry point.

Prerequisite: step 6 is complete and the control plane remains in maintenance.

1. The operator prepares the takeover with the same operator config:

   ```sh
   switchyard prepare-node-takeover --config OPERATOR_CONFIG
   ```

2. A Linux node adds `nextEpoch`, `restoredIntent` (with a new read-only credential) and `restoredIntentServerKeySha256` to its existing node config, then runs:

   ```sh
   switchyard node-stage-takeover --config NODE_CONFIG --sign-key KEY_FILE
   ```

3. The operator records each node's receipt and verifies all nodes:

   ```sh
   switchyard record-node-takeover --config RECOVERY_RESERVATION_CONFIG --receipt FILE
   switchyard confirm-node-takeover --config RECOVERY_RESERVATION_CONFIG
   ```

Nodes keep installed rules and persistently advance their fence; the control plane remains in maintenance.

#### Mixed v2

Mixed v2 uses the same `prepare-node-takeover` / `confirm-node-takeover`. Route nodes run the following (all take `--config FILE --sign-key FILE`; PF additionally takes `--management FILE`):

```sh
switchyard node-routed-stage-takeover --config FILE --sign-key FILE
switchyard node-opnsense-stage-takeover --config FILE --sign-key FILE --management FILE
```

The config adds `nextEpoch`, the read-only `restoredIntent` of the new cluster and `restoredIntentServerKeySha256`. Permissions in the independent authority must cover the original head/epoch/checkpoint and the node's own route takeover challenge; permissions in the new cluster cover only the mirror and the exact assignment, history, current permit and activation of that scope. The operator records receipts with `record-route-takeover --receipt FILE`. The node's persistent fence takes effect before output, and the previous epoch is rejected by the local execution entry point. On the same Linux/PF dual-stack topology the following were tested: stopping the old intent store, per-node persistent takeover, isolation of a resurrected old cluster and old controller, and release publication and native installation after the new epoch was formally activated.

After mixed routing is activated, the runtime credential also needs read-only access to `headKey/successors/<epoch>/node-takeover/routes/receipt/<tenant>/<node>/<namespace>` of the original epoch, with each segment using the existing unpadded Base64URL encoding. Grant only the exact keys of registered scopes. The first new release assignment binds that original signature and the original confirmation watermark, and the node also verifies its own persistent fence; later releases within the same epoch use the ordinary predecessor. Without the proof or permission the request stays rejected and the verifiable original installation confirmation is retained.

Retry rule: an exact retry of a node command returns the same original.

Evidence: [Node takeover isolation test](../../verification/recovery-node-takeover-2026-11-25.json) · [Dual-platform native takeover acceptance](../../verification/mixed-native-takeover-2026-12-01.json) · [Post-takeover publication control-plane acceptance scope](../../verification/mixed-recovered-publication-2026-12-01.json)

### 8. Activation

Purpose: promote the successor epoch to the production authority and start the production `serve` with the new epoch.

Prerequisite: node takeover has been verified. `RECOVERY_RESERVATION_CONFIG` needs:

- `restoredIntent`: the successor runtime credential;
- `restoredIntentOperator`: an independent operator connection that can write the authority mirror;
- `restoredKratos`: the HTTPS `endpoint` and `caPem` of the reviewed restored instance.

The config still references the old maintenance epoch. Run in order:

```sh
switchyard stage-recovered-writer --config RECOVERY_RESERVATION_CONFIG
switchyard activate-recovered-authority --config RECOVERY_RESERVATION_CONFIG
```

The production `serve` uses the new epoch, the restored storage and restricted runtime credentials. When the result is unknown, retry the same command with the same config.

The recovery constraints for Kratos and sessions (public key pinning with `initialHead.kratosServerKeySha256` / `restoredKratosServerKeySha256`, session epoch binding, `reset-account-password --replace-retired`) belong to identity and accounts; see [deployment.md](deployment.md#account-recovery-topics).

Evidence: [Production recovery activation isolation test](../../verification/recovery-activation-2026-11-25.json) · [Three-member joint recovery isolation test](../../verification/recovery-quorum-activation-2026-11-25.json)

## Command quick reference

| Order | Phase | Command | Config | Run by |
| --- | --- | --- | --- | --- |
| 1 | Enter maintenance | `switchyard maintenance` | `OPERATOR_CONFIG` | Operator |
| 2 | Seal the checkpoint | `switchyard checkpoint-authority` | `OPERATOR_CONFIG` | Operator |
| 2 | Seal the checkpoint | `switchyard checkpoint-identity` | `IDENTITY_RECOVERY_CONFIG` | Operator |
| 3 | Restore audit | `switchyard audit-identity-restore` | `IDENTITY_RECOVERY_CONFIG` | Operator |
| 3 | Restore audit | `switchyard audit-restore` | `RESTORE_CONFIG` | Operator |
| 3 | Restore audit | `switchyard read-restored-release --tenant --resource --work` | `RESTORE_CONFIG` | Operator |
| 4 | Node signature watermark | `prepare-node-recovery`, `node-inspect --recovery-id ID --sign-key`, `record-node-recovery --proof`, `confirm-node-recovery` | `RECOVERY_CONFIG`, `NODE_CONFIG` | Operator, node |
| 4 | Reserve successor epoch | `switchyard reserve-recovered-authority` | `RECOVERY_RESERVATION_CONFIG` | Operator |
| 5 | Route recovery proof (mixed v2) | `prepare-route-recovery`, `node-routed-inspect-recovery` or `node-opnsense-inspect-recovery`, `record-route-recovery --proof`, `confirm-route-recovery` | `RECOVERY_CONFIG`, staged node config | Operator, route node |
| 6 | Recover grants | `switchyard prepare-recovered-grants` | `RECOVERY_RESERVATION_CONFIG` | Operator |
| 6 | Recover grants | `switchyard stage-recovered-grant-ledger` | `RECOVERY_RESERVATION_CONFIG` | Operator (write access to the target identity store) |
| 6 | Recover grants | `switchyard stage-recovered-grant-fences` | `RECOVERY_RESERVATION_CONFIG` | Operator |
| 7 | Node takeover | `switchyard prepare-node-takeover` | `OPERATOR_CONFIG` | Operator |
| 7 | Node takeover | `switchyard node-stage-takeover --sign-key` (mixed v2: `node-routed-stage-takeover`, `node-opnsense-stage-takeover`) | `NODE_CONFIG` | Node |
| 7 | Node takeover | `switchyard record-node-takeover --receipt` (mixed v2: `record-route-takeover --receipt`) | `RECOVERY_RESERVATION_CONFIG` | Operator |
| 7 | Node takeover | `switchyard confirm-node-takeover` | `RECOVERY_RESERVATION_CONFIG` | Operator |
| 8 | Activation | `switchyard stage-recovered-writer` | `RECOVERY_RESERVATION_CONFIG` | Operator |
| 8 | Activation | `switchyard activate-recovered-authority` | `RECOVERY_RESERVATION_CONFIG` | Operator |
