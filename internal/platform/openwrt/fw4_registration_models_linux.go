//go:build linux

package openwrt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"

	"switchyard/internal/compiler"
)

// ObserveFW4Registration obtains a compiler-ready capability only after the
// exact neutral attachment is active and every previously observed native
// firewall declaration and rule is preserved.
func ObserveFW4Registration(ctx context.Context, prepared FW4Registration) (compiler.OpenWrtForwardCapabilities, error) {
	var empty compiler.OpenWrtForwardCapabilities
	if ctx == nil || !prepared.valid() {
		return empty, ErrFW4Registration
	}
	if _, err := os.Lstat("/etc/openwrt_release"); err != nil {
		return empty, ErrPlatform
	}
	first, err := readInstalledFW4Registration(ctx, prepared)
	if err != nil {
		return empty, err
	}
	second, err := readInstalledFW4Registration(ctx, prepared)
	if err != nil || !reflect.DeepEqual(first, second) {
		return empty, errors.Join(ErrChanged, err)
	}
	scope := prepared.Request.Scope
	return compiler.OpenWrtForwardCapabilities{Schema: compiler.OpenWrtForwardCapabilitiesSchema,
		Nodes: []compiler.OpenWrtForwardCapability{{NodeID: scope.NodeID, NamespaceID: scope.NamespaceID, OwnerTenant: scope.TenantID,
			System: second.Native.Version, Distribution: second.Native.Distribution, Target: second.Native.Target, Lease: prepared.Request.Lease, Expected: priorFW4BlockState(second)}}}, nil
}

func readInstalledFW4Registration(ctx context.Context, prepared FW4Registration) (FW4ForwardObservation, error) {
	var empty FW4ForwardObservation
	observed, err := readFW4ForwardLease(ctx, prepared.Request.Lease)
	if err != nil {
		return empty, err
	}
	if observed.Network.L3Device != prepared.Before.Device || observed.Native.NetworkConfigDigest != prepared.Before.NetworkDigest {
		return empty, fmt.Errorf("%w: committed network declaration or netifd device changed", ErrFW4Registration)
	}
	if observed.DefinitionsDigest != observationDigest([]byte(prepared.Includes[0].Content)) ||
		observed.JumpDigest != observationDigest([]byte(prepared.Includes[1].Content)) {
		return empty, fmt.Errorf("%w: installed fragments differ from the original preparation", ErrFW4Registration)
	}
	firewall, err := fw4RegistrationFirewallModel(ctx, prepared, true)
	if err != nil || firewall != prepared.Before.FirewallModelDigest {
		return empty, errors.Join(fmt.Errorf("%w: other committed UCI firewall declarations changed", ErrFW4Registration), err)
	}
	generated, err := nativeQuery(ctx, "/sbin/fw4", "print")
	if err != nil || observationDigest(generated) != observed.Native.FW4GeneratedDigest {
		return empty, errors.Join(ErrChanged, err)
	}
	baseline, err := removeFW4RegistrationIncludes(generated, prepared.Includes)
	if err != nil || observationDigest(baseline) != prepared.Before.GeneratedDigest {
		return empty, errors.Join(fmt.Errorf("%w: other native fw4 generated rules changed", ErrFW4Registration), err)
	}
	candidate, err := buildFW4RegistrationCandidate(baseline, prepared.Includes)
	if err != nil || observationDigest(candidate) != prepared.CandidateDigest {
		return empty, fmt.Errorf("%w: native candidate digest does not match the original preparation", ErrFW4Registration)
	}
	active, err := fw4RegistrationActiveModel(ctx, prepared, true)
	if err != nil || active != prepared.Before.ActiveModelDigest {
		return empty, errors.Join(fmt.Errorf("%w: other active fw4 objects or rule order changed", ErrFW4Registration), err)
	}
	return observed, nil
}

func removeFW4RegistrationIncludes(generated []byte, includes [2]FW4RegistrationInclude) ([]byte, error) {
	rendered := string(generated)
	for _, include := range includes {
		if strings.Count(rendered, include.Path) != 1 {
			return nil, ErrFW4Registration
		}
	}
	before, prepends, after, err := splitFW4RegistrationTablePrepends(rendered)
	if err != nil {
		return nil, err
	}
	definition := "\tinclude \"" + includes[0].Path + "\"\n"
	prepends, found := strings.CutSuffix(prepends, definition)
	if !found {
		return nil, ErrFW4Registration
	}
	if prepends == "\n" {
		prepends = ""
	}
	head, forward, found := strings.Cut(after, fw4RegistrationForward)
	hook, rules, hasHook := strings.Cut(forward, "\n\n")
	jump := "\t\tinclude \"" + includes[1].Path + "\"\n"
	rules, isFirst := strings.CutPrefix(rules, jump)
	if !found || !hasHook || !isFirst {
		return nil, ErrFW4Registration
	}
	return []byte(before + prepends + head + fw4RegistrationForward + hook + "\n\n" + rules), nil
}

func fw4RegistrationFirewallModel(ctx context.Context, prepared FW4Registration, installed bool) (string, error) {
	raw, err := nativeQuery(ctx, "/bin/ubus", "call", "uci", "get", `{"config":"firewall"}`)
	if err != nil {
		return "", err
	}
	return fw4RegistrationFirewallDigest(raw, prepared.Includes, installed)
}

func fw4RegistrationFirewallDigest(raw []byte, includes [2]FW4RegistrationInclude, installed bool) (string, error) {
	var reply struct {
		Values map[string]map[string]json.RawMessage `json:"values"`
	}
	if json.Unmarshal(raw, &reply) != nil || len(reply.Values) == 0 || len(reply.Values) > 4096 {
		return "", ErrFW4Registration
	}
	type section struct {
		order int
		row   map[string]json.RawMessage
	}
	sections := make([]section, 0, len(reply.Values))
	seen := make(map[int]bool, len(reply.Values))
	if installed && !validFW4Includes(raw, includes[0].Section, includes[1].Section) {
		return "", ErrFW4Registration
	}
	for name, row := range reply.Values {
		var index int
		var declaredName, kind, path string
		if json.Unmarshal(row[".index"], &index) != nil || index < 0 || seen[index] ||
			json.Unmarshal(row[".name"], &declaredName) != nil || declaredName != name ||
			json.Unmarshal(row[".type"], &kind) != nil || kind == "" {
			return "", ErrFW4Registration
		}
		seen[index] = true
		if name == includes[0].Section || name == includes[1].Section {
			if !installed {
				return "", ErrFW4RegistrationCollision
			}
			continue
		}
		if kind == "include" && len(row["path"]) != 0 &&
			(json.Unmarshal(row["path"], &path) != nil || path == includes[0].Path || path == includes[1].Path) {
			return "", ErrFW4RegistrationCollision
		}
		delete(row, ".index")
		sections = append(sections, section{order: index, row: row})
	}
	sort.Slice(sections, func(i, j int) bool { return sections[i].order < sections[j].order })
	projected := make([]map[string]json.RawMessage, len(sections))
	for i, section := range sections {
		projected[i] = section.row
	}
	encoded, err := json.Marshal(projected)
	if err != nil {
		return "", ErrFW4Registration
	}
	return observationDigest(encoded), nil
}

func fw4RegistrationActiveModel(ctx context.Context, prepared FW4Registration, installed bool) (string, error) {
	raw, err := nativeQuery(ctx, "/usr/sbin/nft", "--stateless", "-j", "list", "table", "inet", "fw4")
	if err != nil {
		return "", err
	}
	return fw4RegistrationActiveDigest(raw, prepared, installed)
}

func fw4RegistrationActiveDigest(raw []byte, prepared FW4Registration, installed bool) (string, error) {
	var dump struct {
		Entries []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(raw, &dump) != nil || len(dump.Entries) < 2 {
		return "", ErrFW4Registration
	}
	lease := prepared.Request.Lease.LeaseID
	chain := "swy_" + lease
	anchor := "switchyard:" + lease + ":forward"
	comment := fw4RegistrationMarker(prepared.Request, prepared.Nonce)
	projected := make([]map[string]json.RawMessage, 0, len(dump.Entries))
	chains, jumps := 0, 0
	for _, row := range dump.Entries {
		if len(row) != 1 {
			return "", ErrFW4Registration
		}
		var entry struct{ Name, Chain, Comment, Family, Table, Hook string }
		if value, found := row["chain"]; found {
			if json.Unmarshal(value, &entry) != nil {
				return "", ErrFW4Registration
			}
			if entry.Name == chain {
				if !installed || entry.Comment != comment || entry.Family != "inet" || entry.Table != "fw4" || entry.Hook != "" {
					return "", ErrFW4RegistrationCollision
				}
				chains++
				continue
			}
		}
		if value, found := row["rule"]; found {
			if json.Unmarshal(value, &entry) != nil {
				return "", ErrFW4Registration
			}
			if entry.Chain == chain {
				return "", ErrFW4RegistrationCollision
			}
			if entry.Comment == anchor {
				if !installed || entry.Chain != "forward" || entry.Family != "inet" || entry.Table != "fw4" {
					return "", ErrFW4RegistrationCollision
				}
				jumps++
				continue
			}
		}
		for name, value := range row {
			// Handles are kernel allocation identities and can change on
			// fw4 reload. Preserve object placement, order and expressions.
			var fields map[string]json.RawMessage
			if json.Unmarshal(value, &fields) != nil || fields == nil {
				return "", ErrFW4Registration
			}
			delete(fields, "handle")
			encoded, err := json.Marshal(fields)
			if err != nil {
				return "", ErrFW4Registration
			}
			projected = append(projected, map[string]json.RawMessage{name: encoded})
		}
	}
	if installed && (chains != 1 || jumps != 1) {
		return "", ErrFW4Registration
	}
	encoded, err := json.Marshal(projected)
	if err != nil {
		return "", ErrFW4Registration
	}
	return observationDigest(encoded), nil
}
