# Mixed Linux and OPNsense Staged Rollout

English | [简体中文](../zh-CN/mixed-routing.md)

This page describes how a v2 release (`switchyard.mixed-route.release.v2`, see [intent-analysis.md](intent-analysis.md)) is executed on the nodes of a mixed Linux and OPNsense topology, stage by stage: return-path preparation, egress preparation, ingress protection and ingress activation, followed by resident following, recovery of unsigned activations and downstream-conflict protection. For per-platform node installation, configuration and diagnostics see [platform-linux.md](platform-linux.md) and [platform-opnsense.md](platform-opnsense.md).

## Overview

### Stages and order

An initial release advances in the following order; each stage checks the results signed by the previous ones:

1. Return-path preparation (return): verify the actual return path.
2. Egress preparation (egress): verify egress routing.
3. Ingress protection (protect-ingress): install or verify the protection that blocks only managed sources.
4. Ingress activation (activate-ingress): after verifying the first three stages and (on OPNsense) the independent management path, switch the managed rules.
5. Resident following (follow-stages): keep processing the initial release and keep protection in conflict and recovery scenarios.

### Who signs what

- Each stage command signs the stage receipt on the node with the private key given by `--sign-key` and reports it over Work mTLS. The signature is persisted before it is reported, and after a lost response it can be resent exactly through another Work replica.
- On both platforms, when `--permit` is omitted Work returns the current permit for that certificate's scope.
- Only the activation receipt advances the Work installed version.
- The formal coordinator first issues the downstream permit, and issues the dependent Linux permit only after it has read the OPNsense installation receipt of the same release and a fresh signed observation.

### Common conventions

- The configuration file is a private node configuration containing the read-only recovery authority, the scope and the mTLS receiver.
- `--refresh` re-verifies and re-reports after a stage has completed; it can also be run after the original installation permit has expired.
- The stage control-plane commands (`assign-route-stages` and others) are described in [intent-analysis.md](intent-analysis.md#v2-stage-control-plane-commands).

## Stage 1: return-path preparation

### Linux

```sh
node-routed-prepare-return --config FILE --sign-key FILE [--permit FILE] [--refresh]
```

Verifies the actual dual-stack direct return path and reports it over Work mTLS.

- The node configuration contains the read-only recovery authority, the scope, the mTLS receiver, `journalDirectory`, `returnTable` and the two native chain leases.
- The frozen capabilities provide `table` and `directRoutes` for `linux.nodes[].return`; each entry registers a native `interface` and `prefix`.

Evidence: [Linux native return stage acceptance](../../verification/linux-native-stage-return-2026-11-26.json) · [Linux staged successor acceptance scope](../../verification/linux-staged-successor-native-2026-11-30.json) · [OPNsense staged successor acceptance scope](../../verification/opnsense-staged-successor-native-2026-11-30.json) · [two-platform joint successor acceptance](../../verification/mixed-native-successor-2026-11-30.json)

### Transit return through a Linux node

If OPNsense replies pass through a Linux node that has the actual egress interface, use `transitRoutingContextId` in that Linux node's frozen return capability to map the path's routing context to a `table`. The node verifies the actual FIB, ingress and egress interfaces, next hop and MTU flow by flow. This version supports IP return paths without address translation and without marks.

Evidence: [mixed transit-return compilation and Linux native acceptance](../../verification/linux-stage-transit-return-2026-11-26.json)

### OPNsense

```sh
node-opnsense-prepare-return --config FILE --sign-key FILE [--permit FILE] [--refresh]
```

Claims the v2 return stage, verifies FIB 0 and reports a persistent signature over the formal Work mTLS.

- The configuration contains the read-only recovery authority, the node scope and the mTLS receiver.
- After completion, add `--refresh` to re-verify the return path and re-report; this also works after the original installation permit has expired.

Evidence: [OPNsense native return stage acceptance](../../verification/opnsense-native-stage-return-2026-11-26.json) · [node permit discovery acceptance](../../verification/mixed-stage-discovery-2026-11-26.json)

## Stage 2: egress preparation

`node-routed-prepare-egress` and `node-opnsense-prepare-egress` use the same node configuration and claim flow, each persist the signature of the egress stage, and support `--refresh`.

- Linux verifies the RPDB and FIB selected by the managed mark, and the registered WireGuard state.
- OPNsense verifies the vendor gateway model, the active PF and the actual next hop in FIB 0.

Evidence: [native egress preparation acceptance](../../verification/mixed-native-stage-egress-2026-11-26.json)

## Stage 3: ingress protection

### OPNsense

`node-opnsense-protect-ingress` claims ingress protection with the same configuration and confirms the managed rules of the active PF, the default-deny order and the interfaces. If native rules are loosened the receipt is refused; once the configuration is restored it can be re-verified, and `--refresh` re-reports.

Evidence: [OPNsense native ingress protection acceptance](../../verification/opnsense-native-stage-protect-2026-11-26.json)

### Linux

`node-routed-protect-ingress` installs, for the initial release, nftables protection that blocks only the sources managed by this plan.

- The persistent record verifies the classification chains and the native pre-state, so that after an interruption the same batch of rules can be recognized and the original signature resent.
- After completion, `--refresh` verifies the active protection of that batch.

Evidence: [Linux native ingress protection acceptance](../../verification/linux-native-stage-protect-2026-11-26.json)

## Stage 4: ingress activation

### Linux

`node-routed-activate-ingress` uses the same node configuration. After verifying the signed egress, return and ingress-protection stages, it switches the two managed chains in a single nftables transaction.

- If the native write is interrupted, the original batch can be restored under the current permit; if prerequisite confirmation is lost, chains still controlled by this batch are rolled back to a drop-only state.
- After the initial Linux activation has been recorded, `node-routed-activate-ingress --observe-protection` verifies the current classification chains and forwarding protection and reports again. The observation references the two immutable receipts of the original ingress protection and activation. It can still be measured after the original permit expires; full path readiness continues to be verified by the corresponding stages.

Evidence: [Linux initial ingress activation acceptance](../../verification/linux-native-stage-activation-2026-11-26.json) · [Linux ingress protection handoff acceptance](../../verification/linux-stage-guard-handoff-2026-11-26.json)

### OPNsense

```sh
node-opnsense-activate-ingress --config FILE --management FILE --sign-key FILE [--permit FILE] [--refresh]
```

Verifies the three preparation stages and the independent management path, writes the managed gateway through a registered configd action and reloads the native PF.

- The first activation requires the local recovery service to be running.
- The node can resend the persistent receipt exactly, or re-verify the current gateway, through another Work replica.

Evidence: [OPNsense initial ingress activation acceptance](../../verification/opnsense-native-stage-activation-2026-11-26.json)

### Recovery and retry of an unsigned OPNsense activation

An OPNsense activation that produced no stage signature is verified and recovered by the local service after its deadline, even if the independent management path is down. Once the native rollback of the expired batch is confirmed and the frozen target still matches, activation can be repeated under a higher attempt fence.

Evidence: [OPNsense unconfirmed-batch recovery and retry acceptance](../../verification/opnsense-stage-recovery-retry-2026-11-26.json)

## Stage 5: resident following

Run `node-routed-follow-stages` or `node-opnsense-follow-stages` with `--config FILE --sign-key FILE` to keep processing the initial release.

- A Linux node automatically claims the current ingress-activation permit and verifies the active protection after installation.
- OPNsense activates automatically when `--management FILE` is added; without it the node keeps verifying the three preparation stages.
- After a node restart, native state and existing signatures can be re-verified through another Work replica.

Evidence: [resident node preparation acceptance](../../verification/mixed-native-stage-follow-2026-11-26.json) · [resident initial activation acceptance](../../verification/mixed-native-stage-follow-activation-2026-11-26.json)

## Offline recovery of an unsigned Linux activation

After an unsigned initial Linux activation expires, run with the same configuration and key:

```sh
node-routed-recover-activation --config FILE --sign-key FILE
```

This restores the original protection from this batch's journal while Work is offline. A resident node also checks for local expiry recovery.

- Recovery keeps the original protection receipt and signs the new readback after the handle change.
- After Work recovers, the same target can be reinstalled under a higher attempt fence.
- External modifications remain a conflict.

Evidence: [offline timeout recovery and reinstall acceptance](../../verification/linux-stage-expiry-retry-2026-11-30.json)

## Linux upstream protection on a downstream signed conflict

In an already-confirmed initial mixed release, a resident Linux node can enter managed-source protection based on a current downstream signed conflict, keeping the original installation history. After the native conflict is repaired, run with the same configuration and key:

```sh
node-routed-change-guard --config FILE --sign-key FILE --action resume
```

The node resumes after verifying a higher protection fence and fresh dependencies through the formal Work. On a communication failure it keeps the existing forwarding or the protection it has already entered. For `dependencyConflictHold` outside the mixed scenario see [platform-linux.md](platform-linux.md#conflicts-and-dependencies).

Evidence: [Linux upstream protection and explicit resume acceptance](../../verification/mixed-linux-guard-change-2026-11-30.json) · [interruption before protection and resume signature acceptance](../../verification/mixed-linux-guard-crash-2026-11-30.json)

## Stage and command reference

| Stage | Linux command | OPNsense command | Notes |
| --- | --- | --- | --- |
| Return-path preparation | `node-routed-prepare-return` | `node-opnsense-prepare-return` | `--config`, `--sign-key`, optional `--permit`, `--refresh`; Linux verifies the dual-stack direct return path, OPNsense verifies FIB 0 |
| Egress preparation | `node-routed-prepare-egress` | `node-opnsense-prepare-egress` | Same configuration and claim flow, supports `--refresh` |
| Ingress protection | `node-routed-protect-ingress` | `node-opnsense-protect-ingress` | Linux installs nftables protection that blocks only managed sources; OPNsense verifies the managed rules of the active PF and the default-deny order |
| Ingress activation | `node-routed-activate-ingress` (optionally `--observe-protection`) | `node-opnsense-activate-ingress` (also needs `--management FILE`) | Switches the managed rules after verifying the first three stages; only the activation receipt advances the Work installed version |
| Resident following | `node-routed-follow-stages` | `node-opnsense-follow-stages` | `--config`, `--sign-key`; OPNsense activates automatically only with `--management FILE` |
| Unsigned activation recovery | `node-routed-recover-activation` | Verified and recovered automatically by the local service after the deadline | Reinstall under a higher attempt fence |
| Downstream conflict protection | `node-routed-change-guard --action resume` | `node-opnsense-change-guard --action resume` (see [platform-opnsense.md](platform-opnsense.md)) | Verifies a higher protection fence and fresh dependencies through Work |
