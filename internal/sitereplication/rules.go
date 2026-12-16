package sitereplication

// IntentRules is the replication classification of the intent etcd, keyed by
// the key path relative to the configured root. First match wins, so the
// specific families come before the general ones.
//
// The recorded principle: a key is replicated only when a human, not a site's
// run loop, decided its content (Intent), or when it is immutable history that
// the other site's console must be able to show (Append). Everything that is
// tied to a site's writer epoch, fence, lease, claim, node session or node
// command/plan version stays Local: replicating it would let one site's
// authority state overwrite the other's, and node-scoped artifacts are
// serialized by the node itself (see the node-side version rule), not here.
//
// Key families that were read but not placed with confidence are marked
// Undecided. They behave as Local and are listed in the report so that a later
// task can decide them deliberately.
var IntentRules = []Rule{
	// ---- Local: authority, fencing, run state ----
	{Pattern: "authority/**", Class: Local, Reason: "writer head and epochs are the site's own authority chain"},
	{Pattern: "tenants/*/auth/**", Class: Local, Reason: "write fence, epoch mirror and auth snapshots are per-site writer fencing"},
	{Pattern: "tenants/*/idempotency/**", Class: Local, Reason: "request replay records are verified against the local epoch chain; a client retries against one site"},

	// ---- Intent: resource chain (current pointer, identity, immutable versions) ----
	{Pattern: "tenants/*/resources/*/current", Class: Intent, Reason: "current revision pointer of an intent resource"},
	{Pattern: "tenants/*/resources/*/identity", Class: Intent, Reason: "resource identity marker; moves with the chain it belongs to"},
	{Pattern: "tenants/*/resources/*/versions/*", Class: Intent, Reason: "version content; the same revision number written at both sites differs in content and must conflict"},
	{Pattern: "tenants/*/resources/*/work-index/*", Class: Intent, Reason: "revision to work index; part of the chain integrity check"},
	{Pattern: "tenants/*/resources/*/audit-attempts/*", Class: Append, Reason: "rejected or failed commit attempts, keyed by event id"},
	// Resource satellites: intent-bearing heads/metadata versus derived state.
	{Pattern: "tenants/*/resources/*/current-object-library-*/**", Class: Intent, Reason: "object library metadata, sources and archive state edited by operators"},
	{Pattern: "tenants/*/resources/*/current-dns-domain-groups*/**", Class: Intent, Reason: "DNS domain groups are operator intent"},
	{Pattern: "tenants/*/resources/*/current-dns-rule-sources*/**", Class: Intent, Reason: "DNS rule sources are operator intent"},
	{Pattern: "tenants/*/resources/*/current-egress-registration*/**", Class: Intent, Reason: "egress registration metadata is operator intent"},
	{Pattern: "tenants/*/resources/*/current-compilation-inputs*/**", Class: Local, Reason: "compilation inputs and generation fence are derived per site"},
	{Pattern: "tenants/*/resources/*/current-device-policy-*/**", Class: Local, Reason: "device policy owner/target seal and registration jobs are signed under the local writer epoch; each site derives them itself"},
	{Pattern: "tenants/*/resources/*/current-policy-preparation*/**", Class: Local, Reason: "policy preparation candidates are admission scratch state"},
	{Pattern: "tenants/*/resources/*/current-egress-plan-index*/**", Class: Local, Reason: "plan index is derived from the locally published plan"},
	{Pattern: "tenants/*/resources/**", Class: Local, Reason: "unplaced resource satellite", Undecided: true},

	// ---- Append: immutable commit evidence ----
	{Pattern: "tenants/*/work/*-release", Class: Local, Reason: "compiled release manifest is signed by the local writer epoch and rebuilt per site"},
	{Pattern: "tenants/*/work/*", Class: Append, Reason: "immutable work record; id is a digest of tenant and idempotency key, so two sites never share one for different content"},
	{Pattern: "tenants/*/audit/*", Class: Append, Reason: "immutable audit record keyed by work id"},
	{Pattern: "audit-projection/*/*", Class: Append, Reason: "audit projection keyed by event id"},

	// ---- Intent: policy packages, inventory facts confirmed by operators ----
	{Pattern: "tenants/*/policy-packages/**", Class: Intent, Reason: "policy package drafts, metadata and archived revisions are operator content"},
	{Pattern: "tenants/*/inventory/ingress-subjects/**", Class: Intent, Reason: "operator-confirmed ingress subjects"},
	{Pattern: "tenants/*/inventory/subject-aliases/**", Class: Intent, Reason: "operator-entered aliases"},
	{Pattern: "tenants/*/inventory/registered-clients/**", Class: Intent, Reason: "registered client identity links"},
	{Pattern: "tenants/*/inventory/subject-alias-operations/**", Class: Local, Reason: "alias operation records", Undecided: true},
	// Node enrollment is split into replicable facts and local derivatives. The
	// enrollment record (node identity, scope, receipt public key, certificate
	// fingerprints, retirement flag) and its certificate index are facts both
	// sites must agree on, so they replicate as intent; the record keeps the
	// issuing site's authority id, and the peer recognises it only through a
	// replicated site-trust record. Nothing in them is a signature under a site's
	// epoch: the epoch-bound seals and permits derived from an enrollment stay
	// local and are rebuilt by each site from the record.
	{Pattern: "tenants/*/inventory/node-enrollments/**", Class: Intent, Reason: "enrollment facts: node identity, receipt key, certificate fingerprints and retirement state are shared by both sites"},
	{Pattern: "tenants/*/inventory/node-retirements/**", Class: Intent, Reason: "immutable retirement receipt, written in the same transaction as the disabled enrollment it explains"},
	{Pattern: "tenants/*/inventory/node-rebinds/**", Class: Local, Reason: "this site's own seal over a peer-issued enrollment, bound to its writer epoch; derived from the replicated enrollment facts"},
	{Pattern: "tenants/*/inventory/wireguard-census/**", Class: Local, Reason: "census is an observation of what this site's nodes reported"},
	{Pattern: "tenants/*/inventory/pf-scope-retirement-work/**", Class: Local, Reason: "work queue"},
	{Pattern: "tenants/*/device-policy-targets/**", Class: Local, Reason: "target registration jobs and node seals are bound to the local epoch; each site derives them itself"},
	{Pattern: "tenants/*/object-library-archive-head", Class: Local, Reason: "archive head is a per-site pointer", Undecided: true},

	// ---- Node-scoped keys ----
	// Node commands, plans, receipts, observations and installation state are
	// serialized at the node: the node accepts only a higher version. They are
	// not replicated by this engine.
	{Pattern: "tenants/*/nodes/*/namespaces/*/device-policy*/**", Class: Intent, Reason: "per-node device policy workspace is operator-edited intent"},
	{Pattern: "tenants/*/nodes/*/namespaces/*/egress-switch/*/*/history/*", Class: Append, Reason: "authorized egress switch history, one entry per node sequence"},
	{Pattern: "tenants/*/nodes/*/namespaces/*/egress-switch/*/*/alerts/*", Class: Append, Reason: "egress switch alerts, one entry per node sequence"},
	{Pattern: "tenants/*/nodes/*/namespaces/*/egress-switch/**", Class: Local, Reason: "latest observation and conflict marker of a group; derivable from the merged history"},
	{Pattern: "tenants/*/nodes/*/namespaces/*/egress/directives/**", Class: Local, Reason: "operator directive per node is a node-serialized artifact"},
	{Pattern: "tenants/*/nodes/*/namespaces/*/interface-confirmations/**", Class: Local, Reason: "interface confirmation", Undecided: true},
	{Pattern: "tenants/*/nodes/*/namespaces/*/**", Class: Local, Reason: "node-scoped plans, assignments, receipts, observations and installation state"},
	{Pattern: "tenants/*/nodes/**", Class: Local, Reason: "node fence, target and sandbox state"},
	{Pattern: "tenants/*/routed-operations/**", Class: Local, Reason: "routed operation records follow the node plan version"},
	{Pattern: "tenants/*/routed-receipts/**", Class: Local, Reason: "receipts are verified against the local authority id and epoch chain; cross-site display of receipt history is a separate append-record decision"},
	{Pattern: "tenants/*/block-operations/**", Class: Local, Reason: "block operation records follow the node plan version"},
	{Pattern: "tenants/*/node-operations/**", Class: Local, Reason: "node operation state"},

	// Site trust: the operator's decision to accept the peer site's authority.
	{Pattern: "site-trust/*", Class: Intent, Reason: "operator-written trust record for a peer site's authority; replicated so both sites accept each other"},

	// ---- Root-level run state ----
	{Pattern: "mesh-routing-owner/**", Class: Local, Reason: "mesh routing owner marker", Undecided: true},
	{Pattern: "native-import/**", Class: Local, Reason: "import queue is keyed by the local writer epoch"},
	{Pattern: "node-enrollment-certificates/*", Class: Intent, Reason: "immutable certificate digest index entry of an enrollment; a digest names one enrollment, so both sites can only agree"},
	{Pattern: "rule-source-refresh/**", Class: Local, Reason: "refresh lease and per-source scheduling state"},
	{Pattern: "runtime/**", Class: Local, Reason: "waiters and other process run state"},
}

// RecoveryRules classifies the recovery-authority etcd. Everything there is
// the site's own authority chain: the writer head, epochs and successors that
// issue the write fence, the reservations and evidence of an epoch change, the
// per-node recovery rounds, takeover state and identity checkpoints. Replicating
// any of it would let one site fork or overwrite the other's authority, so the
// whole space is Local by construction and the list exists to make that visible.
var RecoveryRules = []Rule{
	{Pattern: "**", Class: Local, Reason: "recovery authority is per-site: writer head, epochs, successors, reserved epochs, recovery evidence, node recovery and route recovery rounds, node takeover and identity checkpoints"},
}
