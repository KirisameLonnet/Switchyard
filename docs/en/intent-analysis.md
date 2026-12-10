# Local Intent Analysis and Compilation

English | [简体中文](../zh-CN/intent-analysis.md)

This page covers the offline analysis and compilation commands of `switchyard`: `analyze`, `evaluate`, `compare`, `diff` and `compile`, plus the mixed release compiler versions `switchyard.mixed-route.release.v1` and `v2`. `analyze`, `evaluate`, `compare`, `diff` and `compile` run offline on the local machine, read only the local regular files you name, and make no network changes. Their output is not proof of path safety and not proof that a plan is installable; actual path safety and installation state must be verified separately.

For the staged rollout of mixed releases see [mixed-routing.md](mixed-routing.md); for node-side installation and observation on Linux see [platform-linux.md](platform-linux.md), and on OPNsense see [platform-opnsense.md](platform-opnsense.md).

## Command overview

| Command | Purpose | Input | Output |
| --- | --- | --- | --- |
| `analyze` | Offline analysis of one intent snapshot | `--tenant`, `--version`, `--file` (intent JSON) | JSON with rule sources and limited diagnostics, plus the SHA-256 of the input |
| `evaluate` | Offline policy evaluation of a single flow | Same as above, plus `--src`, `--dst`, optional `--protocol`, `--port`, `--available`, `--unavailable` | Evaluation result for that flow |
| `compare` | Compare how a baseline and a candidate snapshot evaluate one flow | Baseline and candidate version/file, plus flow and egress-state flags | Each side's version, content digest and evaluation result, plus `match` and `outcome` |
| `diff` | Structural difference of the parsed rules in two snapshots | Baseline and candidate version/file | Rule additions and removals, order and field changes, default action and related address sources |
| `compile` | Compile a pure block policy from four frozen snapshots | Intent, inventory, capabilities and rule-source snapshots with their versions, plus `--compiler-version` | The tenant's Linux nftables plan and its digest; the mixed compilers emit a two-platform artifact |
| `project-route-plan` | Extract a single-scope artifact from a mixed artifact by PlanHash | `--plan`, `--plan-hash`, `--node`, `--namespace`, `--platform` | Single-scope artifact |

## analyze: analyze one intent

Run an offline analysis on an existing intent JSON file, stating explicitly which tenant and snapshot version the file belongs to:

```sh
go run ./cmd/switchyard analyze --tenant TENANT --version VERSION --file PATH
```

The command prints rule sources and limited diagnostics as JSON and computes the SHA-256 of the input. It reads only the specified local regular file; it currently supports Unix platforms and refuses to run elsewhere. The result is not a full validation, a proof of path safety or an installable plan, and it performs no network changes.

## evaluate: evaluate a single flow

You can also evaluate the policy for a single flow offline:

```sh
go run ./cmd/switchyard evaluate --tenant TENANT --version VERSION --file PATH \
  --src SOURCE_IP --dst DESTINATION_IP --protocol 6 --port 443 \
  --unavailable PRIMARY_EGRESS --available BACKUP_EGRESS
```

- The protocol is an IP protocol number; protocol and port may be omitted, meaning unknown.
- `--available` and `--unavailable` may be repeated for different egress targets. An egress with no declared state is unknown; evaluation does not treat it as unavailable and does not fall back to direct.
- The operation assumes the policy is already bound to the subject being analyzed, and egress states are supplied by the user. The result does not prove actual reachability, ACLs or installation safety.

## compare: baseline versus candidate

Compare how a baseline snapshot and a candidate snapshot of the same tenant evaluate one flow:

```sh
go run ./cmd/switchyard compare --tenant TENANT \
  --baseline-version BASE_VERSION --baseline-file BASE_PATH \
  --candidate-version NEW_VERSION --candidate-file NEW_PATH \
  --src SOURCE_IP --dst DESTINATION_IP --protocol 6 --port 443 \
  --unavailable PRIMARY_EGRESS --available BACKUP_EGRESS
```

Both sides share the flow and the user-supplied egress states; the output gives each side's version, content digest and evaluation result.

- `match` only compares whether the matched rule ID or default action is the same; it does not prove that the rule definitions or identities in the two snapshots are the same.
- `outcome` compares status, reason and selected egress; an explicit block differs from a block caused by all egress targets being unavailable. When it cannot be determined the value is `unknown`.
- If an input or computation fails, no partial comparison is printed.
- The result covers only the specified flow; it is not a complete semantic difference or a proof of installation safety.

## diff: rule structure differences

You can also inspect, offline, the structural differences between the parsed rules of two snapshots:

```sh
go run ./cmd/switchyard diff --tenant TENANT \
  --baseline-version BASE_VERSION --baseline-file BASE_PATH \
  --candidate-version NEW_VERSION --candidate-file NEW_PATH
```

The output includes rule additions and removals, order and field changes, the default action and related address sources. Flow comparison covers the IPv4, IPv6, protocol and transport destination-port classes induced by the rules on both sides. The formal preview can show affected examples and states that cannot be decided or that exceed the computation limit. Actual path safety and installation state must be verified separately.

Evidence: [flow comparison acceptance record](../../verification/policy-impact-2026-11-25.json)

## compile: compile a Linux block plan

Compile a pure block policy from four local frozen snapshots, producing the tenant's Linux nftables plan and its digest. For the format of the inventory and capability snapshots see the [core calculator](../../spec/modules/compiler/design.yaml).

```sh
go run ./cmd/switchyard compile --tenant TENANT --compiler-version COMPILER_VERSION \
  --intent INTENT_FILE --intent-version INTENT_VERSION \
  --inventory INVENTORY_FILE --inventory-version INVENTORY_VERSION \
  --capabilities CAPABILITIES_FILE --capabilities-version CAPABILITIES_VERSION \
  --rule-sources SOURCES_FILE --rule-sources-version SOURCES_VERSION
```

Compilation reads only the specified snapshots. An isolated test verified, through the Linux kernel, the scope of the generated transaction over IPv4/IPv6 ingress.

Evidence: [isolated verification record](../../verification/linux-block-compile-2026-11-25.json)

## Mixed compiler v1

`--compiler-version switchyard.mixed-route.release.v1` produces a mixed Linux and OPNsense artifact. Formal preview, commit and artifact download also support this compiler.

- The mixed inventory and capability snapshots each contain a `linux` section and an `opnsense` section.
- The artifact binds the native plans of both platforms, one dependency graph and a single PlanHash.
- `explain-plan` uses that hash to explain a specific ingress point; Work reports confirmation progress per node.
- The formal coordinator first issues the downstream permit, and issues the dependent Linux permit only after it has read the OPNsense installation receipt of the same release and a fresh signed observation.
- Failure compensation of an already-activated upstream and real mixed forwarding still await joint testing.

Evidence: [mixed offline compilation verification](../../verification/mixed-route-compiler-2026-11-25.json) · [formal mixed release joint test](../../verification/mixed-route-formal-release-2026-11-26.json) · [formal automatic coordination acceptance](../../verification/opnsense-automatic-follow-2026-11-26.json)

## Mixed compiler v2

`--compiler-version switchyard.mixed-route.release.v2` compiles the newer mixed snapshot offline, separating ingress protection, return-path preparation and ingress activation; `explain-plan` can check the PF return-path selection by PlanHash.

With the same hash, a single-scope artifact can be extracted:

```sh
switchyard project-route-plan --tenant TENANT --plan FILE --plan-hash SHA256 --node NODE --namespace NAMESPACE --platform linux|opnsense
```

A formal release picks v1 or v2 according to the frozen capability snapshot. v2 already supports initial native activation on both platforms. Linux staged successors have been tested with the original version, a tightened version and a new version that copies the original intent, including offline expiry recovery and retry after a process interruption. OPNsense staged successors have been tested on a single node with a B to A to B gateway switch and archival of the original signature and native log. The same two-platform topology has also been tested with three-version automatic progression, offline recovery after an unconfirmed Linux write, per-version dual-stack allow/deny, and preservation of four existing TCP connections. Cross-authority epoch takeover and the remaining capability combinations are still being implemented.

Evidence: [staged compilation and native FIB-0 observation acceptance](../../verification/mixed-stage-compiler-2026-11-26.json) · [scoped artifact verification](../../verification/mixed-stage-projection-2026-11-26.json)

## v2 stage control-plane commands

The v2 operator commands `assign-route-stages`, `issue-route-stage`, `claim-route-stage` and `record-route-stage-receipt` use a private `--config` and `--input`. These commands belong to the release control flow; they are not offline read-only commands.

- The assignment input binds the release and the node scope.
- Issuing then specifies the stage, an operation ID and the validity in seconds.
- The claim input is the complete permit; the record input is the node-signed stage receipt.
- A node with a registered certificate can claim and record through the Work mTLS `ClaimRouteStage` and `RecordRouteStageReceipt` calls.
- Only an activation receipt advances the Work installed version.

For how each stage runs on the node see [mixed-routing.md](mixed-routing.md).

Evidence: [formal mixed stage control-plane acceptance](../../verification/mixed-stage-authority-2026-11-26.json) · [formal node mTLS acceptance](../../verification/mixed-stage-mtls-2026-11-26.json)
