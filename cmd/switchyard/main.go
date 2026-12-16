// Command switchyard runs the control plane and its local tools.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"switchyard/internal/observability"
	"time"
	"unicode/utf8"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

type location struct {
	Field string `json:"field"`
	Index int    `json:"index"`
}

type diagnostic struct {
	Code          domain.IntentDiagnosticCode `json:"code"`
	RuleID        string                      `json:"ruleId"`
	RelatedRuleID string                      `json:"relatedRuleId,omitempty"`
	Fields        []string                    `json:"fields"`
	Locations     []location                  `json:"locations,omitempty"`
}

type step struct {
	GroupID  string `json:"groupId"`
	MemberID string `json:"memberId"`
}

type addressSource struct {
	Prefix         string   `json:"prefix"`
	Direct         bool     `json:"direct"`
	DirectPrefixes []string `json:"directPrefixes"`
	GroupPaths     [][]step `json:"groupPaths"`
}

type ruleSource struct {
	RuleID       string          `json:"ruleId"`
	Order        int64           `json:"order"`
	Sources      []addressSource `json:"sources"`
	Destinations []addressSource `json:"destinations"`
}

type result struct {
	Mode          string       `json:"mode"`
	Installable   bool         `json:"installable"`
	Notice        string       `json:"notice"`
	TenantID      string       `json:"tenantId"`
	SchemaVersion string       `json:"schemaVersion"`
	Snapshot      snapshot     `json:"snapshot"`
	Rules         []ruleSource `json:"rules"`
	Diagnostics   []diagnostic `json:"diagnostics"`
}

type snapshot struct {
	Version string `json:"version"`
	Digest  string `json:"sha256"`
}

func main() {
	if err := runProgram(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runProgram(args []string) error {
	shutdown, err := observability.ConfigureTracing(context.Background())
	if err != nil {
		return fmt.Errorf("configure tracing: %w", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		_ = shutdown(ctx)
	}()
	return run(args, os.Stdout)
}

func run(args []string, out io.Writer) error {
	if len(args) != 0 && args[0] == "node-enroll" {
		return runNodeEnroll(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-enrollment-agent" {
		return runNodeEnrollmentAgent(args[1:])
	}
	if len(args) != 0 {
		if err := checkNodePlatform(args[0]); err != nil {
			return err
		}
	}
	if len(args) != 0 && args[0] == "evaluate" {
		return runEvaluate(args[1:], out)
	}
	if len(args) != 0 && args[0] == "compare" {
		return runCompare(args[1:], out)
	}
	if len(args) != 0 && args[0] == "diff" {
		return runDiff(args[1:], out)
	}
	if len(args) != 0 && args[0] == "compile" {
		return runCompile(args[1:], out)
	}
	if len(args) != 0 && args[0] == "freeze-openwrt-policy-capabilities" {
		return runFreezeOpenWrtPolicyCapabilities(args[1:], out)
	}
	if len(args) != 0 && args[0] == "compile-opnsense-policy" {
		return runCompileOPNsensePolicy(args[1:], out)
	}
	if len(args) != 0 && args[0] == "freeze-opnsense-policy-capabilities" {
		return runFreezeOPNsensePolicyCapabilities(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-opnsense-policy" {
		return runNodeOPNsensePolicy(args[1:], out)
	}
	if len(args) != 0 && args[0] == "compile-openwrt-policy" {
		return runCompileOpenWrtPolicy(args[1:], out)
	}
	if len(args) != 0 && args[0] == "explain-plan" {
		return runExplainPlan(args[1:], out)
	}
	if len(args) != 0 && args[0] == "project-route-plan" {
		return runProjectRoutePlan(args[1:], out)
	}
	if len(args) != 0 {
		switch args[0] {
		case "assign-route-stages", "issue-route-stage", "claim-route-stage", "record-route-stage-receipt":
			return runRouteStageAuthority(args[0], args[1:], out)
		}
	}
	if len(args) != 0 && args[0] == "import-rule-sources" {
		return runImportRuleSources(args[1:], out)
	}
	if len(args) != 0 && args[0] == "import-native-policy" {
		return runImportNativePolicy(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-prepare" {
		return runNodePrepare(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-binding-apply" {
		return runNodeBindingApply(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-binding-watch" {
		return runNodeBindingWatch(args[1:], out)
	}
	if len(args) != 0 && args[0] == "record-binding-receipt" {
		return runRecordBindingReceipt(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-linux-inventory" {
		return runNodeLinuxInventory(args[1:], out)
	}
	if len(args) != 0 && (args[0] == "node-apply" || args[0] == "node-inspect") {
		return runNodeOperation(args[0], args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-stage-takeover" {
		return runNodeTakeover(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-route-inspect" {
		return runNodeRouteInspect(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-wireguard-inspect" {
		return runNodeWireGuardInspect(args[1:], out)
	}
	if len(args) != 0 && args[0] == "serve" {
		return runServe(args[1:])
	}
	if len(args) != 0 && args[0] == "init-admin" {
		return runInitAdmin(args[1:], os.Stdin, out)
	}
	if len(args) != 0 && args[0] == "site-trust" {
		return runSiteTrust(args[1:], out)
	}
	if len(args) != 0 && args[0] == "disable-account" {
		return runDisableAccount(args[1:])
	}
	if len(args) != 0 && args[0] == "reset-account-password" {
		return runResetAccount(args[1:], os.Stdin, out)
	}
	if len(args) != 0 && args[0] == "maintenance" {
		return runMaintenance(args[1:])
	}
	if len(args) != 0 && args[0] == "etcd-backup" {
		return runETCDBackup(args[1:], out)
	}
	if len(args) != 0 && (args[0] == "checkpoint-authority" || args[0] == "audit-restore" || args[0] == "read-restored-release") {
		return runAuthorityCheckpoint(args[0], args[1:], out)
	}
	if len(args) != 0 && (args[0] == "checkpoint-identity" || args[0] == "audit-identity-restore") {
		return runIdentityCheckpoint(args[0], args[1:], out)
	}
	if len(args) != 0 && (args[0] == "node-routed-inspect-recovery" || args[0] == "node-opnsense-inspect-recovery") {
		return runNodeRouteRecovery(args[0], args[1:], out)
	}
	if len(args) != 0 && (args[0] == "node-routed-stage-takeover" || args[0] == "node-opnsense-stage-takeover") {
		return runNodeRouteTakeover(args[0], args[1:], out)
	}
	if len(args) != 0 {
		switch args[0] {
		case "prepare-node-recovery", "record-node-recovery", "confirm-node-recovery",
			"prepare-route-recovery", "record-route-recovery", "confirm-route-recovery":
			return runNodeRecovery(args[0], args[1:], out)
		}
	}
	if len(args) != 0 {
		switch args[0] {
		case "reserve-recovered-authority", "prepare-recovered-grants", "stage-recovered-grant-ledger", "stage-recovered-grant-fences",
			"prepare-node-takeover", "record-node-takeover", "record-route-takeover", "confirm-node-takeover", "stage-recovered-writer", "activate-recovered-authority":
			return runRecoveryReservation(args[0], args[1:], out)
		}
	}
	if len(args) != 0 && args[0] == "authorize" {
		return runAuthorize(args[1:], out)
	}
	if len(args) != 0 && (args[0] == "authorize-block" || args[0] == "authorize-routed" || args[0] == "authorize-opnsense" || args[0] == "authorize-binding") {
		return runAuthorizeNodePlan(args[0], args[1:])
	}
	if len(args) != 0 && args[0] == "node-routed-plan" {
		return runNodeRoutedPlan(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-routed-watch" {
		return runNodeRoutedWatch(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-egress-switch-watch" {
		return runNodeEgressSwitchWatch(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-egress-shadow" {
		return runNodeEgressShadow(args[1:], out)
	}
	if len(args) != 0 && (args[0] == "node-routed-observe" || args[0] == "node-routed-resume") {
		return runNodeRoutedObservation(args[0], args[1:], out)
	}
	if len(args) != 0 && args[0] == "record-routed-receipt" {
		return runRecordRoutedReceipt(args[1:], out)
	}
	if len(args) != 0 && args[0] == "record-opnsense-receipt" {
		return runRecordOPNsenseReceipt(args[1:], out)
	}
	if len(args) != 0 && args[0] == "record-opnsense-readiness" {
		return runRecordOPNsenseReadiness(args[1:], out)
	}
	if len(args) != 0 && (args[0] == "node-routed-prepare" || args[0] == "node-routed-apply") {
		return runNodeRoutedOperation(args[0], args[1:], out)
	}
	if len(args) != 0 && (args[0] == "node-routed-prepare-egress" || args[0] == "node-routed-prepare-return" ||
		args[0] == "node-routed-protect-ingress" || args[0] == "node-routed-activate-ingress") {
		return runNodeRoutedPrepareStage(args[0], args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-routed-follow-stages" {
		return runNodeRoutedFollowStages(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-routed-recover-activation" {
		return runNodeRoutedRecoverActivation(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-routed-restore-offline" {
		return runNodeRoutedRestoreOffline(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-opnsense-change-guard" {
		return runNodeOPNsenseChangeGuard(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-routed-change-guard" {
		return runNodeRoutedChangeGuard(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-openwrt-inspect" {
		return runNodeOpenWrtInspect(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-openwrt-dns-gate" {
		return runNodeDNSGate(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-openwrt-inventory" {
		return runNodeOpenWrtInventory(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-openwrt-lease-prepare" {
		return runNodeOpenWrtLeasePrepare(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-openwrt-plan" {
		return runNodeOpenWrtPlan(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-openwrt-prepare" {
		return runNodeOpenWrtPrepare(args[1:], out)
	}

	if len(args) != 0 && args[0] == "node-openwrt-apply" {
		return runNodeOpenWrtApply(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-openwrt-watch" {
		return runNodeOpenWrtWatch(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-openwrt-follow" {
		return runNodeOpenWrtFollow(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-openwrt-report" {
		return runNodeOpenWrtReport(args[1:])
	}
	if len(args) != 0 && args[0] == "node-opnsense-inspect" {
		return runNodeOPNsenseInspect(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-opnsense-inventory" {
		return runNodeOPNsenseInventory(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-inventory-inspect" {
		return runNodeInventoryInspect(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-opnsense-plan" {
		return runNodeOPNsensePlan(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-opnsense-prepare" {
		return runNodeOPNsensePrepare(args[1:], out)
	}
	if len(args) != 0 && (args[0] == "node-opnsense-prepare-egress" || args[0] == "node-opnsense-prepare-return" ||
		args[0] == "node-opnsense-protect-ingress" || args[0] == "node-opnsense-activate-ingress") {
		return runNodeOPNsensePrepareStage(args[0], args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-opnsense-follow-stages" {
		return runNodeOPNsenseFollowStages(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-opnsense-apply" {
		return runNodeOPNsenseApply(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-opnsense-observe" {
		return runNodeOPNsenseObserve(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-opnsense-report" {
		return runNodeOPNsenseReport(args[1:])
	}
	if len(args) != 0 && args[0] == "node-opnsense-watch" {
		return runNodeOPNsenseWatch(args[1:], out)
	}
	if len(args) != 0 && args[0] == "node-opnsense-follow" {
		return runNodeOPNsenseFollow(args[1:], out)
	}
	if len(args) != 0 && args[0] == "register-compilation-inputs" {
		return runRegisterCompilationInputs(args[1:])
	}
	if len(args) != 0 && args[0] == "register-object-library-sources" {
		return runRegisterObjectLibrarySources(args[1:])
	}
	if len(args) != 0 && args[0] == "refresh-rule-source" {
		return runRefreshRuleSource(args[1:])
	}
	if len(args) != 0 && args[0] == "confirm-rule-source" {
		return runConfirmRuleSource(args[1:])
	}
	if len(args) != 0 && args[0] == "rule-source-refresh-status" {
		return runRuleSourceRefreshStatus(args[1:])
	}
	if len(args) != 0 && args[0] == "register-ingress-subject" {
		return runRegisterIngressSubject(args[1:])
	}
	if len(args) != 0 && (args[0] == "confirm-interface-identity" || args[0] == "inspect-interface-identity") {
		return runInventoryInterfaceIdentity(args[0], args[1:], out)
	}
	if len(args) != 0 && args[0] == "provision-authority" {
		return runProvisionAuthority(args[1:])
	}
	if len(args) == 0 || args[0] != "analyze" {
		return errors.New("usage: switchyard {analyze|evaluate|compare|diff|compile|explain-plan|project-route-plan|node-prepare|node-apply|node-binding-apply|node-binding-watch|record-binding-receipt|node-inspect|node-linux-inventory|" +
			"node-route-inspect|node-routed-plan|node-routed-prepare|node-routed-prepare-egress|node-routed-prepare-return|node-routed-protect-ingress|node-routed-activate-ingress|node-routed-follow-stages|node-routed-recover-activation|node-routed-restore-offline|node-routed-change-guard|node-routed-apply|record-routed-receipt|" +
			"node-openwrt-inspect|node-openwrt-dns-gate|node-openwrt-inventory|node-openwrt-lease-prepare|node-openwrt-plan|node-openwrt-prepare|node-openwrt-apply|node-openwrt-watch|" +
			"node-opnsense-inspect|node-opnsense-inventory|node-opnsense-plan|node-opnsense-prepare|node-opnsense-prepare-egress|node-opnsense-prepare-return|node-opnsense-protect-ingress|node-opnsense-activate-ingress|node-opnsense-follow-stages|node-opnsense-change-guard|node-opnsense-apply|node-opnsense-observe|node-opnsense-report|" +
			"node-openwrt-report|node-openwrt-follow|node-opnsense-follow|record-opnsense-receipt|record-opnsense-readiness|init-admin|disable-account|site-trust|reset-account-password|" +
			"provision-authority|maintenance|etcd-backup|checkpoint-authority|audit-restore|read-restored-release|authorize|authorize-block|authorize-binding|authorize-routed|authorize-opnsense|" +
			"assign-route-stages|issue-route-stage|claim-route-stage|record-route-stage-receipt|register-ingress-subject|confirm-interface-identity|inspect-interface-identity|serve} [options]")
	}
	flags := flag.NewFlagSet("analyze", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	tenant := flags.String("tenant", "", "")
	version := flags.String("version", "", "")
	path := flags.String("file", "", "")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || !validArgument(*tenant) || !validArgument(*version) || strings.TrimSpace(*path) == "" {
		return errors.New("usage: switchyard analyze --tenant TENANT --version VERSION --file PATH")
	}
	analysis, err := loadIntent(*tenant, *version, *path)
	if err != nil {
		return err
	}
	output := result{
		Mode: "offline-intent-analysis", Installable: false,
		Notice:   "Local analysis only; diagnostics are incomplete and do not establish path safety, authorization, or installation readiness.",
		TenantID: analysis.Resolved.TenantID, SchemaVersion: analysis.SchemaVersion,
		Snapshot: snapshot{Version: analysis.Input.Version, Digest: analysis.Input.Digest},
		Rules:    make([]ruleSource, 0, len(analysis.Resolved.AddressSources)), Diagnostics: make([]diagnostic, 0, len(analysis.Diagnostics)),
	}
	for _, rule := range analysis.Resolved.AddressSources {
		output.Rules = append(output.Rules, ruleSource{RuleID: rule.RuleID, Order: rule.Order, Sources: addressSources(rule.Sources), Destinations: addressSources(rule.Destinations)})
	}
	for _, item := range analysis.Diagnostics {
		d := diagnostic{Code: item.Code, RuleID: item.RuleID, RelatedRuleID: item.RelatedRuleID, Fields: item.Fields}
		for _, pos := range item.Locations {
			d.Locations = append(d.Locations, location{Field: pos.Field, Index: pos.Index})
		}
		output.Diagnostics = append(output.Diagnostics, d)
	}
	if err := json.NewEncoder(out).Encode(output); err != nil {
		return errors.New("cannot write analysis output")
	}
	return nil
}

func loadIntent(tenant, version, path string) (domain.IntentAnalysis, error) {
	snapshot, err := loadIntentSnapshot(version, path)
	if err != nil {
		return domain.IntentAnalysis{}, err
	}
	analysis, err := compiler.AnalyzeIntentSnapshot(tenant, snapshot)
	if err != nil {
		// Do not echo untrusted input or paths, which may contain secrets.
		return domain.IntentAnalysis{}, errors.New("invalid intent snapshot or tenant mismatch")
	}
	return analysis, nil
}

// loadIntentSnapshot freezes the exact bounded bytes to be hashed and analyzed.
func loadIntentSnapshot(version, path string) (domain.Snapshot, error) {
	file, err := openIntentFile(path)
	if err != nil {
		return domain.Snapshot{}, errors.New("cannot open intent file")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return domain.Snapshot{}, errors.New("intent file must be a regular file")
	}
	if info.Size() > compiler.MaxIntentSnapshotBytes {
		return domain.Snapshot{}, errors.New("intent file exceeds size limit")
	}
	data, err := io.ReadAll(io.LimitReader(file, compiler.MaxIntentSnapshotBytes+1))
	if err != nil {
		return domain.Snapshot{}, errors.New("cannot read intent file")
	}
	if len(data) > compiler.MaxIntentSnapshotBytes {
		return domain.Snapshot{}, errors.New("intent file exceeds size limit")
	}
	digest := sha256.Sum256(data)
	return domain.Snapshot{
		Kind: domain.SnapshotIntent, Version: version, Digest: hex.EncodeToString(digest[:]), Content: data,
	}, nil
}

func validArgument(s string) bool {
	return len(s) > 0 && len(s) <= 1024 && utf8.ValidString(s) && strings.TrimSpace(s) != ""
}

func addressSources(input []domain.PolicyAddressSource) []addressSource {
	output := make([]addressSource, 0, len(input))
	for _, origin := range input {
		item := addressSource{Prefix: origin.Prefix.String(), Direct: origin.Direct, DirectPrefixes: make([]string, 0, len(origin.DirectPrefixes)), GroupPaths: make([][]step, 0, len(origin.GroupSources))}
		for _, prefix := range origin.DirectPrefixes {
			item.DirectPrefixes = append(item.DirectPrefixes, prefix.String())
		}
		for _, source := range origin.GroupSources {
			path := make([]step, 0, len(source.Path))
			for _, s := range source.Path {
				path = append(path, step{GroupID: s.GroupID, MemberID: s.MemberID})
			}
			item.GroupPaths = append(item.GroupPaths, path)
		}
		output = append(output, item)
	}
	return output
}
