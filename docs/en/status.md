# Delivery Status and Known Limitations

English | [简体中文](../zh-CN/status.md)

This page lists the capabilities Switchyard has delivered, the scope each acceptance record applies to, and the known limitations. For install and upgrade steps see [deployment.md](deployment.md); for recovery procedures see [recovery.md](recovery.md).

## How status is determined

Status below follows the acceptance records under `verification/` in this repository. A capability whose evidence does not state a clear pass, or whose full acceptance run is still being repeated, is not listed as delivered. Every record is limited to its stated environment and scope; passing documentation checks does not mean routing, isolation, fault recovery, or throughput tests passed.

## Delivered capabilities

### Platforms and inventory

- Native inventory collection, interface identity confirmation, and authorized aggregate queries are available through formal interfaces for Linux, OpenWrt, and OPNsense.
  Evidence: [Linux native inventory](../../verification/inventory-native-2026-12-01.json) · [interface confirmation API](../../verification/interface-confirmation-api-2026-12-01.json) · [inventory catalog](../../verification/inventory-catalog-2026-12-01.json) · [OpenWrt inventory](../../verification/openwrt-inventory-serve-2026-12-01.json) · [OPNsense inventory](../../verification/opnsense-inventory-serve-2026-12-01.json)
- Enrolled clients can complete native discovery and wiring on Linux, OpenWrt, and OPNsense.
  Evidence: [enrolled client discovery](../../verification/enrolled-client-discovery-2026-12-02.json)
- Managed blocking on Linux nodes can run within an explicit scope.
  Evidence: [Linux block scope](../../verification/linux-block-scope-2026-12-01.json)
- OpenWrt supports successor update/delete of same-tenant managed declarations and controlled routed-egress installation.
  Evidence: [OpenWrt declaration successor](../../verification/openwrt-fw4-successor-2026-12-01.json) · [OpenWrt routed activation](../../verification/openwrt-routed-activation-2026-12-01.json)
- OPNsense releases can carry an authorized DNS policy projection.
  Evidence: [DNS policy projection](../../verification/opnsense-dns-policy-projection-2026-12-03.json)

### Role binding

- Role binding provides the core model, formal preview/commit APIs, native installation, and automatic coordination.
  Evidence: [binding core](../../verification/role-binding-core-2026-12-01.json) · [formal binding API](../../verification/role-binding-api-2026-12-01.json) · [native installation](../../verification/role-binding-installation-2026-12-01.json) · [automatic coordination](../../verification/role-binding-coordination-2026-12-01.json)
- Role binding and commit operations produce authorization audit events.
  Evidence: [audit events](../../verification/audit-events-2026-12-01.json)

### Objects and egress

- Address object groups and stable egress targets have formal APIs.
  Evidence: [object library API](../../verification/object-library-api-2026-12-01.json) · [stable egress API](../../verification/egress-target-api-2026-12-01.json) · [object selection groups](../../verification/object-selection-groups-2026-12-03.json)

### Routing, takeover, and recovery

- Two-platform native takeover under a new independent authority, isolation of the old instance, and post-takeover releases are verified.
  Evidence: [two-platform takeover](../../verification/mixed-native-takeover-2026-12-01.json) · [old intent store source proof](../../verification/mixed-native-recovery-source-2026-12-01.json) · [post-takeover release](../../verification/mixed-recovered-publication-2026-12-01.json)
- PF successor-generation nodes have verified local controlled-retirement recovery and signed-report replay after an activation failure.
  Evidence: [PF local retirement recovery](../../verification/pf-scope-retirement-local-2026-12-05.json) · [PF activation failure replay](../../verification/pf-activation-failure-replay-2026-12-05.json)
- Cross-site policy rebinding after PF retirement has passed acceptance: references to the retired scope are rejected, an explicit selection lets a new PF bind to the same peer, the native installation is confirmed, and real traffic uses the new PF.
  Evidence: [PF rebind after retirement](../../verification/pf-retired-scope-rebind-2026-12-05.json) · [Delivery B retirement-rebind re-verification](../../verification/delivery-b-retire-rebind-2026-12-06.json)

### Clear Track console

- The Clear Track console is wired to real services. Real-browser flows for roles, objects, egress, policies, installation records, and conflict repair pass, and visual sign-off was given by an independent review. Role and interface inventories use signed synthetic observations reported over real mTLS; the currently committable scope is Linux whole-interface `all-block`. The audit interface has no timestamp or cross-resource filtering yet; where browser write interfaces for accounts and authorization are missing, the console stays read-only.
  Evidence: [frontend acceptance record](../../verification/console-clear-track-full-frontend-2026-12-01.json)
- The console provides screens for access roles, node interface inventory, and identity confirmation.
  Evidence: [inventory console](../../verification/inventory-console-2026-12-01.json)
- Console protocol fields follow the [Protobuf definitions](../../api/switchyard/v1) and [OpenAPI](../../api/openapi.yaml).

### Scale and joint acceptance

- The backend has completed a cluster deployment and rolling drill, a 20-node 1000-role steady-state baseline, and a three-platform GNS3 joint acceptance on the same control plane.
  - The Kubernetes and k3s drills each performed an actual rolling update of three Deployments and verified majority read/write and recovery after a minority etcd member failure; an external Linux gateway passed 136 rounds of dual-stack packets and a managed-chain digest check during the drill.
  - The 20-node 1000-role steady-state measurement ran on a fixed physical host with 20 QEMU Linux guests; product throughput over four rounds was 104.32% of the native baseline, meeting the 95% threshold.
  - The three-platform joint acceptance covers signing, native installation, fault blocking, and recovery for a mixed Work shared by Linux and OPNsense and an independent OpenWrt Work.

  Evidence: [cluster deployment and rolling drill](../../verification/operations-kubernetes-k3s-2026-12-01.json) · [20-node 1000-role steady-state baseline](../../verification/routed-scale-steady-measurement-2026-12-01.json) · [three-platform GNS3 joint acceptance on one control plane](../../verification/final-gns3-topology-2026-12-01.json)
- The [personal-network GNS3 acceptance](../../spec/modules/verification/design.yaml) covers the original fifteen-client target: 22 virtual machines stayed running, and the formal control plane and browser identified 10 LAN and 5 WireGuard clients; direct, proxy, split, and cross-site residential broadband policies on both sides completed formal commit, native installation, and signed confirmation. Native UCI, BIRD, and PF rules support explicit copy-import, and modifying an imported platform rule actually changed the egress while the original declarations stayed unchanged. The final record contains 45 real accesses: 33 succeeded, 6 were blocked by policy, 6 were rejected by the website with an alert, plus evidence of cross-site link break, recovery, and a ban on reaching residential broadband directly. Copy-import does not take over the original files.
  Evidence: [final record](../../verification/personal-network-import-and-closure-2026-12-02.json) · [native baseline](../../verification/personal-network-native-baseline-2026-12-01.json) · [first two-sided installation record](../../verification/personal-network-client-policies-2026-12-02.json) (the last two retain their stage scope)
- All 14 stages of Delivery B passed GNS3 isolated-environment regression acceptance on trunk commit `b39f3ab` (after all UI changes from `icsm-1334` through `icsm-1341` were merged), with zero receipt rejections throughout, live desktop/mobile screenshots of the whole site, an independent final UX review (PASS), and in-repository fixture versioning ([`internal/integration/deliveryb/README.md`](../../internal/integration/deliveryb/README.md)).
  Evidence: [Delivery B full regression acceptance](../../verification/delivery-b-full-2026-12-07.json) · [final console UX review](../../verification/console-final-review-2026-12-07.json) · [earlier bd433a6 acceptance](../../verification/delivery-b-full-2026-12-06.json)

## Acceptance scope and boundaries

An acceptance record proves only the environment and scope it states. What the records do not prove:

- The cluster deployment and rolling drill covers a single isolated host only; it does not cover multi-host failure domains, cross-cluster backup and restore, or issuing new Work to OpenWrt or OPNsense in that environment.
- The 20-node 1000-role steady-state measurement does not cover physical NICs, other platforms, or sustained synchronization load on a production control plane.
- The three-platform joint acceptance does not infer physical-device throughput, other protocols, or the complete frontend.
- The personal-network GNS3 acceptance does not prove current backend restart recovery, the standalone role-binding drawer, or automatic mesh/DNS splitting over arbitrary three-hop paths.
- The Delivery B full acceptance is limited to the isolated GNS3 topology; it does not prove headroom under extreme host load, production networks, or physical NIC throughput, nor stage-report headroom under extreme host load (tracked as `icsm-1351`). For the complex-site withdraw preview (Q1), structured logs for four rejection paths were added and a 9-minute block was not reproduced in real testing at the complex site (`icsm-1344` is closed).
  Evidence: [Q1 measurement record](../../verification/q1-withdraw-preview-2026-12-07.json)
- Clear Track desktop and mobile motion has completed two targeted browser acceptance phases; an independent visual review has not been separately signed off.
  Evidence: [motion phase one](../../verification/console-motion-phase-one-2026-12-05.json) · [motion phase two](../../verification/console-motion-phase-two-2026-12-05.json)
- Cross-site residential broadband, multi-hop mesh, and dual-stack DNS splitting are verified in the Delivery B full acceptance and the three per-platform records; they do not extend to arbitrary unverified multi-hop topologies.
  Evidence: [Delivery B full acceptance](../../verification/delivery-b-full-2026-12-06.json) · [Linux Mesh DNS](../../verification/linux-mesh-browser-dns-2026-12-03.json) · [OpenWrt domain splitting](../../verification/openwrt-ordered-dns-browser-2026-12-03.json) · [OPNsense DNS](../../verification/opnsense-dns-browser-2026-12-03.json)

### OpenWrt and OPNsense platform tests

OpenWrt has been tested for real forwarding of the first dual-stack block, existing connections, whole-device reboot, rollback of an unconfirmed batch, and netifd interface cycling. Platform acceptance uses UCI/ubus and the native service lifecycle; LuCI is an optional UI. OPNsense has been tested for native gateway installation, local rollback, and cross-platform fault protection in a mixed topology. For native declaration configuration, managed-object ownership, and per-batch rollback, see the [Linux/OpenWrt spec](../../spec/modules/linux/design.yaml), the [OPNsense spec](../../spec/modules/opnsense/design.yaml), and the [platform acceptance requirements](../../spec/modules/verification/design.yaml).

## Known limitations

- Linux kernel inventory observation lacks a configuration identity that persists across boots. It currently returns `uncertain`/`unmanaged` with visibility `unknown`, so it cannot be used directly for automatic policy binding or to infer egress reachability. Reusable interface slots on OpenWrt and OPNsense are likewise still marked `uncertain`.
- Role binding can currently compile only the Linux whole-interface aggregated `all-block` bundle; routing, other classifications and platform capabilities, the console, and continuous installation across epochs are not covered by that evidence.
- The object library and stable egress targets only store configuration and return a Work; they do not install network rules directly. Full policy consumption and the object, egress, and audit screens are still incomplete.
- Whole-machine and disk failures inside the PF protection window, reconciliation of unknown state after a binding target changes, and cross-epoch recovery takeover have not completed acceptance. The first-round record of the PF controlled-retirement mesh variant is a failure: when a new PF was registered but had no predecessor, the native preparation entry rejected it with `native-preparation-required`. That path was later resolved by explicit rebinding (`icsm-1325`) and `icsm-1316` is closed; the original record is kept as stage scope.
  Evidence: [PF retirement mesh record](../../verification/pf-scope-retirement-2026-12-05.json) · [PF replacement re-verification](../../verification/pf-scope-retirement-replacement-2026-12-05.json)
- Switchyard does not manage WireGuard authorization, create cross-site tunnels, or take over proxy subscriptions and proxy lifecycle. External modification conflicts, unidentifiable source traffic, unknown versions, and unreachable egress are always reported explicitly rather than masked by implicit direct connection or continuous overwriting.
