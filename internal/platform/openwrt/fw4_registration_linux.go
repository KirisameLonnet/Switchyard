//go:build linux

package openwrt

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/google/uuid"
	"golang.org/x/sys/unix"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

const FW4RegistrationVersion = "switchyard.openwrt-fw4-registration.v1"

var ErrFW4Registration = errors.New("OpenWrt fw4 registration cannot be bound to the observed native state")
var ErrFW4RegistrationCollision = errors.New("OpenWrt fw4 registration would reuse an existing native name, file or forward position")

type FW4RegistrationRequest struct {
	Scope domain.NodeRecoveryScope   `json:"scope"`
	Lease domain.OpenWrtForwardLease `json:"lease"`
}

type FW4RegistrationInclude struct {
	Section  string `json:"section"`
	Path     string `json:"path"`
	Position string `json:"position"`
	Chain    string `json:"chain,omitempty"`
	Content  string `json:"content"`
}

type FW4RegistrationBaseline struct {
	Device              string `json:"l3Device"`
	NetworkDigest       string `json:"networkSha256"`
	FirewallDigest      string `json:"firewallSha256"`
	FirewallModelDigest string `json:"firewallModelSha256"`
	GeneratedDigest     string `json:"fw4GeneratedSha256"`
	ActiveModelDigest   string `json:"fw4ActiveModelSha256"`
}

type FW4Registration struct {
	Version         string                    `json:"schemaVersion"`
	Request         FW4RegistrationRequest    `json:"request"`
	Nonce           string                    `json:"nonce"`
	Before          FW4RegistrationBaseline   `json:"before"`
	Includes        [2]FW4RegistrationInclude `json:"includes"`
	CandidateDigest string                    `json:"fw4CandidateSha256"`
}

func (r FW4RegistrationRequest) valid() bool {
	return r.Lease.Valid() && compiler.ValidOpenWrtForwardScope(r.Scope)
}

func (r FW4Registration) valid() bool {
	nonce, err := uuid.Parse(r.Nonce)
	if r.Version != FW4RegistrationVersion || !r.Request.valid() || err != nil || nonce.Version() != 4 || nonce.String() != r.Nonce ||
		r.Includes != fw4RegistrationIncludes(r.Request, r.Nonce) || !nativeIdentifier(r.Before.Device) ||
		len(r.Before.Device) > 15 || r.Before.Device == "." || r.Before.Device == ".." {
		return false
	}
	for _, digest := range []string{r.Before.NetworkDigest, r.Before.FirewallDigest, r.Before.FirewallModelDigest,
		r.Before.GeneratedDigest, r.Before.ActiveModelDigest, r.CandidateDigest} {
		decoded, err := hex.DecodeString(digest)
		if err != nil || len(decoded) != 32 || hex.EncodeToString(decoded) != digest {
			return false
		}
	}
	return true
}

func fw4RegistrationMarker(request FW4RegistrationRequest, nonce string) string {
	// Including the scope and interface prevents rebinding a prepared
	// attachment to a different node, tenant or netifd section.
	raw, _ := json.Marshal(struct {
		Version string
		Request FW4RegistrationRequest
		Nonce   string
	}{FW4RegistrationVersion, request, nonce})
	return "switchyard:" + request.Lease.LeaseID + ":registration:" + observationDigest(raw)
}

func fw4RegistrationIncludes(request FW4RegistrationRequest, nonce string) [2]FW4RegistrationInclude {
	lease := request.Lease
	base := "swy_" + lease.LeaseID
	definitions := base + "_defs"
	jump := base + "_forward"
	return [2]FW4RegistrationInclude{
		{Section: definitions, Path: fw4LeaseDirectory + "/" + definitions + ".nft", Position: "table-pre",
			Content: fmt.Sprintf("chain %s {\n\tcomment %q;\n}\n", base, fw4RegistrationMarker(request, nonce))},
		{Section: jump, Path: fw4LeaseDirectory + "/" + jump + ".nft", Position: "chain-pre", Chain: "forward",
			Content: fmt.Sprintf("jump %s comment %q\n", base, "switchyard:"+lease.LeaseID+":forward")},
	}
}

// PrepareFW4Registration validates a neutral native registration in a private
// UCI draft without touching shared staging, declarations or active rules.
func PrepareFW4Registration(ctx context.Context, request FW4RegistrationRequest) (FW4Registration, error) {
	if ctx == nil || !request.valid() {
		return FW4Registration{}, ErrFW4Registration
	}
	if _, err := os.Lstat("/etc/openwrt_release"); err != nil {
		return FW4Registration{}, ErrPlatform
	}
	nonce, err := uuid.NewRandom()
	if err != nil {
		return FW4Registration{}, err
	}
	draft := FW4Registration{Version: FW4RegistrationVersion, Request: request, Nonce: nonce.String(),
		Includes: fw4RegistrationIncludes(request, nonce.String())}
	return checkFW4RegistrationCandidate(ctx, draft)
}

// RecheckFW4Registration checks a saved proposal immediately before the
// native operator applies it. It neither reserves names nor changes UCI.
func RecheckFW4Registration(ctx context.Context, prepared FW4Registration) error {
	if ctx == nil || !prepared.valid() {
		return ErrFW4Registration
	}
	if _, err := os.Lstat("/etc/openwrt_release"); err != nil {
		return ErrPlatform
	}
	fresh, err := checkFW4RegistrationCandidate(ctx, prepared)
	if err != nil {
		return err
	}
	if fresh != prepared {
		return fmt.Errorf("%w: native baseline no longer matches the saved proposal", ErrFW4Registration)
	}
	return nil
}

func checkFW4RegistrationCandidate(ctx context.Context, draft FW4Registration) (FW4Registration, error) {
	baseline, candidate, err := readFW4RegistrationBaseline(ctx, draft)
	if err != nil {
		return FW4Registration{}, err
	}
	draft.Before, draft.CandidateDigest = baseline, observationDigest(candidate)
	if err := checkFW4RegistrationDraft(ctx, draft); err != nil {
		return FW4Registration{}, err
	}
	if err := checkFW4Candidate(ctx, candidate); err != nil {
		return FW4Registration{}, err
	}
	fresh, rendered, err := readFW4RegistrationBaseline(ctx, draft)
	if err != nil || baseline != fresh || !bytes.Equal(candidate, rendered) {
		return FW4Registration{}, errors.Join(ErrChanged, err)
	}
	return draft, nil
}

func readFW4RegistrationBaseline(ctx context.Context, draft FW4Registration) (FW4RegistrationBaseline, []byte, error) {
	var empty FW4RegistrationBaseline
	native, err := readObservation(ctx)
	if err != nil {
		return empty, nil, err
	}
	network := availableLeaseInterface(native, draft.Request.Lease.NetworkInterface)
	if network.L3Device == "" {
		return empty, nil, ErrFW4Lease
	}
	if err := checkFW4Offload(ctx); err != nil {
		return empty, nil, err
	}
	if err := freeFW4RegistrationFiles(draft.Includes); err != nil {
		return empty, nil, err
	}
	firewall, err := fw4RegistrationFirewallModel(ctx, draft, false)
	if err != nil {
		return empty, nil, err
	}
	generated, err := nativeQuery(ctx, "/sbin/fw4", "print")
	if err != nil || observationDigest(generated) != native.FW4GeneratedDigest {
		return empty, nil, errors.Join(ErrChanged, err)
	}
	candidate, err := buildFW4RegistrationCandidate(generated, draft.Includes)
	if err != nil {
		return empty, nil, err
	}
	active, err := fw4RegistrationActiveModel(ctx, draft, false)
	if err != nil {
		return empty, nil, err
	}
	return FW4RegistrationBaseline{Device: network.L3Device, NetworkDigest: native.NetworkConfigDigest,
		FirewallDigest: native.FirewallConfigDigest, FirewallModelDigest: firewall,
		GeneratedDigest: native.FW4GeneratedDigest, ActiveModelDigest: active}, candidate, nil
}

func freeFW4RegistrationFiles(includes [2]FW4RegistrationInclude) error {
	etc, err := unix.Open("/etc", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return ErrFW4Registration
	}
	defer unix.Close(etc)
	parent := etc
	for _, name := range []string{"switchyard", "fw4.d"} {
		var stat unix.Stat_t
		err := unix.Fstatat(parent, name, &stat, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		owned, err := openFW4Owned(parent, name, unix.S_IFDIR)
		if err != nil {
			return ErrFW4RegistrationCollision
		}
		defer owned.Close()
		parent = int(owned.Fd())
	}
	for _, include := range includes {
		var stat unix.Stat_t
		if err := unix.Fstatat(parent, include.Section+".nft", &stat, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
			return ErrFW4RegistrationCollision
		}
	}
	return nil
}

func buildFW4RegistrationCandidate(generated []byte, includes [2]FW4RegistrationInclude) ([]byte, error) {
	rendered := string(generated)
	for _, include := range includes {
		if strings.Contains(rendered, include.Path) {
			return nil, ErrFW4RegistrationCollision
		}
	}
	before, prepends, after, err := splitFW4RegistrationTablePrepends(rendered)
	if err != nil {
		return nil, ErrFW4Registration
	}
	if prepends == "" {
		prepends = "\n"
	}
	header, body, found := strings.Cut(after, fw4RegistrationForward)
	hook, rules, hasHook := strings.Cut(body, "\n\n")
	const hookPrefix = "\t\ttype filter hook forward priority filter; policy "
	if !found || !hasHook || (hook != hookPrefix+"accept;" && hook != hookPrefix+"drop;") {
		return nil, ErrFW4Registration
	}
	if !strings.HasPrefix(rules, "\t\tct state vmap ") {
		// Existing early includes can affect first-jump order. An operator
		// must resolve that conflict through native configuration first.
		return nil, ErrFW4RegistrationCollision
	}
	candidate := before + prepends + includes[0].Content + header + fw4RegistrationForward + hook + "\n\n" + includes[1].Content + rules
	if len(candidate) > observationLimit {
		return nil, ErrFW4Registration
	}
	return []byte(candidate), nil
}

const (
	fw4RegistrationTable        = "\ntable inet fw4 {\n"
	fw4RegistrationTablePrepend = "\n\tinclude \"/etc/nftables.d/*.nft\"\n"
	fw4RegistrationFilter       = "\n\n\t#\n\t# Filter rules\n\t#\n"
	fw4RegistrationForward      = "\n\tchain forward {\n"
)

// fw4 on the supported image prints table-pre includes in a single section
// after the wildcard include and prefixes it with one newline when nonempty.
func splitFW4RegistrationTablePrepends(rendered string) (before, prepends, after string, err error) {
	if strings.Count(rendered, fw4RegistrationTable) != 1 || strings.Count(rendered, fw4RegistrationTablePrepend) != 1 ||
		strings.Count(rendered, fw4RegistrationFilter) != 1 || strings.Count(rendered, fw4RegistrationForward) != 1 {
		return "", "", "", ErrFW4Registration
	}
	start, tail, _ := strings.Cut(rendered, fw4RegistrationTablePrepend)
	if !strings.Contains(start, fw4RegistrationTable) {
		return "", "", "", ErrFW4Registration
	}
	section, end, found := strings.Cut(tail, fw4RegistrationFilter)
	if !found || section != "" && !strings.HasPrefix(section, "\n\tinclude \"") {
		return "", "", "", ErrFW4Registration
	}
	return start + fw4RegistrationTablePrepend, section, fw4RegistrationFilter + end, nil
}
