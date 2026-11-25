package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"switchyard/internal/compiler"
	"switchyard/internal/domain"
)

const maxEgressStates = 4096

type singleArgument struct {
	value string
	set   bool
}

func (a *singleArgument) String() string { return a.value }
func (a *singleArgument) Set(value string) error {
	if a.set || !validArgument(value) {
		return errors.New("invalid argument")
	}
	a.value, a.set = value, true
	return nil
}

type egressArgument struct {
	states map[string]bool
	value  bool
}

func (a *egressArgument) String() string { return "" }
func (a *egressArgument) Set(id string) error {
	if !validArgument(id) || strings.TrimSpace(id) != id || len(a.states) >= maxEgressStates {
		return errors.New("invalid egress state")
	}
	if _, exists := a.states[id]; exists {
		return errors.New("duplicate egress state")
	}
	a.states[id] = a.value
	return nil
}

type evaluationResult struct {
	Mode          string   `json:"mode"`
	Installable   bool     `json:"installable"`
	Notice        string   `json:"notice"`
	TenantID      string   `json:"tenantId"`
	Snapshot      snapshot `json:"snapshot"`
	Status        string   `json:"status"`
	RuleID        string   `json:"ruleId,omitempty"`
	Default       *bool    `json:"default,omitempty"`
	Reason        string   `json:"reason"`
	Egress        string   `json:"egress,omitempty"`
	UnknownEgress string   `json:"unknownEgress,omitempty"`
	Tried         []string `json:"tried"`
}

func runEvaluate(args []string, out io.Writer) error {
	usage := errors.New("usage: switchyard evaluate --tenant TENANT --version VERSION --file PATH --src IP --dst IP [--protocol NUMBER] [--port NUMBER] [--available EGRESS] [--unavailable EGRESS]")
	flags := flag.NewFlagSet("evaluate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var tenant, version, file, src, dst, protocol, port singleArgument
	flags.Var(&tenant, "tenant", "")
	flags.Var(&version, "version", "")
	flags.Var(&file, "file", "")
	flags.Var(&src, "src", "")
	flags.Var(&dst, "dst", "")
	flags.Var(&protocol, "protocol", "")
	flags.Var(&port, "port", "")
	states := make(map[string]bool)
	flags.Var(&egressArgument{states: states, value: true}, "available", "")
	flags.Var(&egressArgument{states: states, value: false}, "unavailable", "")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !tenant.set || !version.set || !file.set || !src.set || !dst.set {
		return usage
	}
	flow, err := parsePacketFlow(src, dst, protocol, port)
	if err != nil {
		return err
	}
	analysis, err := loadIntent(tenant.value, version.value, file.value)
	if err != nil {
		return err
	}
	output := evaluationResult{
		Mode: "offline-policy-evaluation", Installable: false,
		Notice:   "Local evaluation assumes the policy is already bound to the subject and uses user-supplied egress states; it does not verify reachability, ACLs, authorization, or installation safety.",
		TenantID: analysis.Resolved.TenantID, Snapshot: snapshot{Version: analysis.Input.Version, Digest: analysis.Input.Digest},
		Tried: make([]string, 0),
	}
	decision, err := compiler.EvaluatePolicy(analysis.Resolved.Policy, flow, states)
	if err != nil {
		var unknown *compiler.UnknownEgressError
		output.Status = "unknown"
		if errors.As(err, &unknown) {
			output.Reason, output.RuleID, output.Default = "egress-availability-unknown", unknown.RuleID, &unknown.Default
			output.UnknownEgress = unknown.Target
			output.Tried = append(output.Tried, unknown.Tried...)
		} else {
			// Unknown match fields cannot be interpreted as a non-match.
			// Never echo raw evaluator errors or untrusted identifiers.
			output.Reason = "match-or-flow-indeterminate"
		}
	} else {
		output.RuleID, output.Default = decision.RuleID, &decision.Default
		output.Reason, output.Egress = string(decision.Reason), decision.Egress
		output.Tried = append(output.Tried, decision.Tried...)
		if decision.Action == domain.ActionRoute {
			output.Status = "routed"
		} else {
			output.Status = "blocked"
		}
	}
	if err := json.NewEncoder(out).Encode(output); err != nil {
		return errors.New("cannot write evaluation output")
	}
	return nil
}

func parsePacketFlow(src, dst, protocol, port singleArgument) (domain.Flow, error) {
	source, sourceErr := netip.ParseAddr(src.value)
	destination, destinationErr := netip.ParseAddr(dst.value)
	if sourceErr != nil || destinationErr != nil || source.Zone() != "" || destination.Zone() != "" || source.Is4In6() || destination.Is4In6() || source.BitLen() != destination.BitLen() {
		return domain.Flow{}, errors.New("invalid flow addresses")
	}
	flow := domain.Flow{Source: source, Destination: destination}
	if protocol.set {
		n, err := parseDecimal(protocol.value, 8)
		if err != nil {
			return domain.Flow{}, errors.New("invalid flow protocol")
		}
		value := uint8(n)
		flow.Protocol = &value
	}
	if port.set {
		n, err := parseDecimal(port.value, 16)
		if err != nil || flow.Protocol == nil || (*flow.Protocol != 6 && *flow.Protocol != 17 && *flow.Protocol != 132) {
			return domain.Flow{}, errors.New("invalid flow port or protocol")
		}
		value := uint16(n)
		flow.DestinationPort = &value
	}
	return flow, nil
}

func parseDecimal(value string, bits int) (uint64, error) {
	if value == "" {
		return 0, errors.New("empty number")
	}
	for _, ch := range value {
		if ch < '0' || ch > '9' {
			return 0, errors.New("invalid number")
		}
	}
	return strconv.ParseUint(value, 10, bits)
}
