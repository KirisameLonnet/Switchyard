//go:build linux

package openwrt

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"time"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
	"switchyard/internal/platform/shadowmode"
)

var ErrFW4Reload = errors.New("OpenWrt native fw4 reload failed")
var ErrFW4Readback = errors.New("OpenWrt active fw4 chain does not match the managed block plan")
var ErrFW4BindingConflict = errors.New("OpenWrt netifd L3 device changed for the managed interface")
var ErrFW4DeclarationConflict = errors.New("OpenWrt managed fw4 declaration changed")

const nativeFW4State = "/var/run/fw4.state"

type FW4BlockChange struct {
	Plan                 domain.OpenWrtForwardBlockPlan `json:"plan"`
	OriginalFragment     []byte                         `json:"originalFragment"`
	OriginalActiveDigest string                         `json:"originalActiveSha256"`
}

func (c FW4BlockChange) Valid() bool {
	decoded, err := hex.DecodeString(c.OriginalActiveDigest)
	return c.Plan.Valid() && len(c.OriginalFragment) > 0 && len(c.OriginalFragment) <= maxFW4Fragment &&
		observationDigest(c.OriginalFragment) == c.Plan.Expected.DefinitionsDigest &&
		err == nil && len(decoded) == 32 && hex.EncodeToString(decoded) == c.OriginalActiveDigest
}

func (c FW4BlockChange) originalClassifier(chain string) bool {
	return bytes.HasSuffix(c.OriginalFragment, []byte("\nchain "+chain+"_cls { }\n"))
}

func (c FW4BlockChange) ownsClassifier(chain string) bool {
	return c.Plan.NeutralClassifier || c.originalClassifier(chain)
}

func PrepareFW4BlockChange(ctx context.Context, plan domain.OpenWrtForwardBlockPlan) (FW4BlockChange, error) {
	var empty FW4BlockChange
	prepared, err := PrepareFW4ForwardBlock(ctx, plan)
	if err != nil {
		return empty, err
	}
	chain := prepared.Observed.Chain
	dir, err := openFW4FragmentDirectory()
	if err != nil {
		return empty, err
	}
	defer dir.Close()
	original, _, err := readFW4Fragment(int(dir.Fd()), fw4DefinitionsFilename(chain))
	if err != nil || observationDigest(original) != plan.Expected.DefinitionsDigest ||
		prepared.CandidateDefinitionsDigest == plan.Expected.DefinitionsDigest {
		return empty, errors.Join(ErrChanged, err)
	}
	raw, err := readActiveFW4Chain(ctx, chain)
	if err != nil || observationDigest(raw) != prepared.Observed.ActiveChainDigest {
		return empty, errors.Join(ErrChanged, err)
	}
	_, active, err := parseManagedFW4Chain(raw, chain)
	if err != nil {
		return empty, err
	}
	change := FW4BlockChange{Plan: plan, OriginalFragment: original, OriginalActiveDigest: active}
	if change.ownsClassifier(chain) {
		present, err := observeNeutralFW4Classifier(ctx, chain+"_cls")
		if err != nil || present != change.originalClassifier(chain) {
			return empty, errors.Join(ErrFW4FragmentConflict, err)
		}
	}
	return change, nil
}

// ActivateFW4BlockChange writes only the leased declaration. The caller holds
// the local mutation lock, with the exact change already in its durable log.
func ActivateFW4BlockChange(ctx context.Context, change FW4BlockChange, authorize func() error) (FW4ForwardObservation, error) {
	var empty FW4ForwardObservation
	if ctx == nil || !change.Valid() || authorize == nil || os.Geteuid() != 0 {
		return empty, ErrFW4BlockPlan
	}
	current, err := ObserveFW4ForwardLease(ctx, change.Plan.Lease)
	if err != nil || priorFW4BlockState(current) != change.Plan.Expected {
		return empty, errors.Join(ErrChanged, err)
	}
	dir, err := openFW4FragmentDirectory()
	if err != nil {
		return empty, err
	}
	defer dir.Close()
	if err := authorize(); err != nil {
		return empty, err
	}
	if change.Plan.PreviousReceiptDigest != "" {
		fresh, err := ObserveFW4ForwardLease(ctx, change.Plan.Lease)
		if err != nil || priorFW4BlockState(fresh) != change.Plan.Expected {
			return empty, errors.Join(ErrChanged, err)
		}
	}
	if change.ownsClassifier(current.Chain) {
		present, err := observeNeutralFW4Classifier(ctx, current.Chain+"_cls")
		if err != nil || present != change.originalClassifier(current.Chain) {
			return empty, errors.Join(ErrFW4FragmentConflict, err)
		}
	}
	name := fw4DefinitionsFilename(current.Chain)
	if err := swapFW4Fragment(int(dir.Fd()), name, change.OriginalFragment, compiler.RenderOpenWrtFW4Block(change.Plan)); err != nil {
		return empty, err
	}
	if err := reloadFW4(ctx); err != nil {
		return empty, err
	}
	return ObserveInstalledFW4Block(ctx, change.Plan)
}

func ObserveInstalledFW4Block(ctx context.Context, plan domain.OpenWrtForwardBlockPlan) (FW4ForwardObservation, error) {
	var empty FW4ForwardObservation
	fragment := compiler.RenderOpenWrtFW4Block(plan)
	if len(fragment) == 0 {
		return empty, ErrFW4BlockPlan
	}
	current, err := ObserveFW4ForwardLease(ctx, plan.Lease)
	if err != nil {
		return empty, err
	}
	if current.Network.L3Device != plan.Expected.L3Device {
		return empty, errors.Join(ErrFW4Readback, ErrFW4BindingConflict)
	}
	if current.JumpDigest != plan.Expected.JumpDigest || current.DefinitionsDigest != observationDigest(fragment) {
		return empty, errors.Join(ErrFW4Readback, ErrFW4DeclarationConflict)
	}
	raw, err := readActiveFW4Chain(ctx, current.Chain)
	if err != nil || observationDigest(raw) != current.ActiveChainDigest {
		return empty, errors.Join(ErrChanged, err)
	}
	dump, _, err := parseManagedFW4Chain(raw, current.Chain)
	if err != nil || !matchesFW4BlockPlan(dump, plan) {
		return empty, ErrFW4Readback
	}
	if plan.NeutralClassifier {
		present, err := observeNeutralFW4Classifier(ctx, current.Chain+"_cls")
		if err != nil || !present {
			return empty, errors.Join(ErrFW4Readback, err)
		}
	}
	return current, nil
}

func matchesFW4BlockPlan(dump fw4ChainDump, plan domain.OpenWrtForwardBlockPlan) bool {
	if len(dump.Entries) != len(plan.SourcePrefixes)+2 {
		return false
	}
	for i, prefix := range plan.SourcePrefixes {
		rule := dump.Entries[i+2].Rule
		if rule.Comment != "switchyard:"+plan.Lease.LeaseID+":block:"+strconv.Itoa(i) ||
			!expectedFW4BlockExpressions(rule.Expr, plan.Expected.L3Device, prefix) {
			return false
		}
	}
	return true
}

// RestoreFW4BlockChange applies the inverse to the one owned declaration. A
// different set of bytes can belong to an operator and must remain in place.
func RestoreFW4BlockChange(ctx context.Context, change FW4BlockChange) error {
	if ctx == nil || !change.Valid() || os.Geteuid() != 0 {
		return ErrFW4BlockPlan
	}
	if _, err := os.Lstat("/etc/openwrt_release"); err != nil {
		return ErrPlatform
	}
	if _, err := readSupportedRelease(ctx); err != nil {
		return err
	}
	chain := "swy_" + change.Plan.Lease.LeaseID
	if _, err := readUCIDigest(ctx, "firewall"); err != nil {
		return err
	}
	decl, err := nativeQuery(ctx, "/bin/ubus", "call", "uci", "get", `{"config":"firewall","type":"include"}`)
	if err != nil || !validFW4Includes(decl, chain+"_defs", chain+"_forward") {
		return errors.Join(ErrFW4FragmentConflict, err)
	}
	dir, err := openFW4FragmentDirectory()
	if err != nil {
		return err
	}
	defer dir.Close()
	name := fw4DefinitionsFilename(chain)
	jump, _, err := readFW4Fragment(int(dir.Fd()), chain+"_forward.nft")
	if err != nil || observationDigest(jump) != change.Plan.Expected.JumpDigest {
		return errors.Join(ErrFW4FragmentConflict, err)
	}
	current, _, err := readFW4Fragment(int(dir.Fd()), name)
	if err != nil {
		return err
	}
	if change.ownsClassifier(chain) {
		if _, err := observeNeutralFW4Classifier(ctx, chain+"_cls"); err != nil {
			return err
		}
	}
	if change.Plan.PreviousReceiptDigest != "" {
		// A reload replaces active fw4 rules. Refuse it when an external
		// editor changed the managed chain or its attachment.
		forward, err := readActiveFW4Chain(ctx, "forward")
		if err != nil {
			return err
		}
		if !startsWithFW4Jump(forward, chain, "switchyard:"+change.Plan.Lease.LeaseID+":forward") {
			return ErrFW4FragmentConflict
		}
		active, err := readActiveFW4Chain(ctx, chain)
		if err != nil {
			return err
		}
		dump, digest, err := parseManagedFW4Chain(active, chain)
		if err != nil || digest != change.OriginalActiveDigest && !matchesFW4BlockPlan(dump, change.Plan) {
			return errors.Join(ErrFW4FragmentConflict, err)
		}
	}
	if bytes.Equal(current, change.OriginalFragment) {
		if _, err := os.Lstat(nativeFW4State); err == nil && nativeFW4OriginalActive(ctx, change, chain) {
			return nil
		}
	} else if err := swapFW4Fragment(int(dir.Fd()), name, compiler.RenderOpenWrtFW4Block(change.Plan), change.OriginalFragment); err != nil {
		return err
	}
	if err := recoverFW4Reload(ctx); err != nil {
		return err
	}
	final, _, err := readFW4Fragment(int(dir.Fd()), name)
	if err != nil || !bytes.Equal(final, change.OriginalFragment) || !nativeFW4OriginalActive(ctx, change, chain) {
		return errors.Join(ErrFW4Readback, err)
	}
	return nil
}

func nativeFW4OriginalActive(ctx context.Context, change FW4BlockChange, chain string) bool {
	raw, err := readActiveFW4Chain(ctx, chain)
	if err != nil {
		return false
	}
	_, digest, err := parseManagedFW4Chain(raw, chain)
	if err != nil || digest != change.OriginalActiveDigest {
		return false
	}
	if change.ownsClassifier(chain) {
		present, err := observeNeutralFW4Classifier(ctx, chain+"_cls")
		return err == nil && present == change.originalClassifier(chain)
	}
	return true
}

func observeNeutralFW4Classifier(ctx context.Context, name string) (bool, error) {
	raw, err := nativeQuery(ctx, "/usr/sbin/nft", "--stateless", "-j", "list", "table", "inet", "fw4")
	if err != nil {
		return false, err
	}
	var dump fw4ChainDump
	if json.Unmarshal(raw, &dump) != nil || len(dump.Entries) < 2 {
		return false, ErrFW4Readback
	}
	present := false
	for _, row := range dump.Entries {
		if row.Rule != nil && row.Rule.Chain == name {
			return false, ErrFW4FragmentConflict
		}
		if chain := row.Chain; chain != nil && chain.Name == name {
			if present || chain.Family != "inet" || chain.Table != "fw4" || chain.Hook != "" || chain.Priority != nil {
				return false, ErrFW4FragmentConflict
			}
			present = true
		}
	}
	return present, nil
}

func parseManagedFW4Chain(raw []byte, name string) (fw4ChainDump, string, error) {
	var dump fw4ChainDump
	if !validFW4ManagedChain(raw, name) || json.Unmarshal(raw, &dump) != nil || len(dump.Entries) > 4098 {
		return dump, "", ErrFW4Readback
	}
	for _, row := range dump.Entries[2:] {
		if row.Chain != nil || row.Rule == nil || row.Rule.Family != "inet" || row.Rule.Table != "fw4" || row.Rule.Chain != name {
			return dump, "", ErrFW4Readback
		}
	}
	// The decoded entries retain rule order and expressions. nft's dynamic
	// handles can change across native reloads of an independent UCI edit.
	stable, err := json.Marshal(dump)
	if err != nil {
		return dump, "", ErrFW4Readback
	}
	return dump, observationDigest(stable), nil
}

func expectedFW4BlockExpressions(raw []json.RawMessage, device string, source netip.Prefix) bool {
	var address any = source.Addr().String()
	if source.Bits() != source.Addr().BitLen() {
		address = map[string]any{"prefix": map[string]any{"addr": address, "len": float64(source.Bits())}}
	}
	family := "ip"
	if source.Addr().Is6() {
		family = "ip6"
	}
	want := []map[string]any{
		fw4Match(fw4Meta("iifname"), device),
		fw4Match(fw4Payload(family, "saddr"), address),
		{"counter": nil}, {"drop": nil},
	}
	return len(raw) == len(want) && matchFW4Expressions(raw, want)
}

func matchFW4Expressions(raw []json.RawMessage, want []map[string]any) bool {
	if len(raw) != len(want) {
		return false
	}
	for i, expression := range raw {
		var value map[string]any
		if json.Unmarshal(expression, &value) != nil || !reflect.DeepEqual(value, want[i]) {
			return false
		}
	}
	return true
}

func fw4DefinitionsFilename(chain string) string { return chain + "_defs.nft" }

func readActiveFW4Chain(ctx context.Context, chain string) ([]byte, error) {
	return nativeQuery(ctx, "/usr/sbin/nft", "--stateless", "-j", "list", "chain", "inet", "fw4", chain)
}

func reloadFW4(ctx context.Context) error {
	return runFW4(ctx, "reload")
}

func recoverFW4Reload(ctx context.Context) error {
	err := reloadFW4(ctx)
	if !errors.Is(err, ErrFW4Reload) {
		return err
	}
	// The vendor reload removes its state before the native nft transaction.
	// After an interruption, its supported start path rebuilds that state
	// without first stopping the firewall or flushing independent rules.
	if _, statErr := os.Lstat(nativeFW4State); !errors.Is(statErr, os.ErrNotExist) {
		return err
	}
	if startErr := runFW4(ctx, "start"); startErr != nil {
		return errors.Join(err, startErr)
	}
	return nil
}

func runFW4(ctx context.Context, action string) error {
	// A reload or restart rewrites native firewall state, so it passes the write
	// gate; shadow mode refuses it before fw4 runs.
	if err := shadowmode.Write(); err != nil {
		return errors.Join(ErrFW4Reload, err)
	}
	bounded, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(bounded, "/sbin/fw4", action)
	cmd.Dir = "/"
	cmd.Env = []string{"LC_ALL=C", "PATH=/sbin:/bin:/usr/sbin:/usr/bin"}
	cmd.Stdout, cmd.Stderr = &boundedObservation{}, &boundedObservation{}
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return errors.Join(ErrFW4Reload, err, bounded.Err())
	}
	return nil
}
